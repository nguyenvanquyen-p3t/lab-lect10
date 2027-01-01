"""A group client with a persistent TCP listener and its own local path keys."""

import hmac
import os
import queue
import signal
import socket
import socketserver
import threading
import time

from crypto_utils import DECRYPT_ERRORS, decode, fingerprint, open_packet, seal
from lkh import path
from transport import Peer, TCPServer, read


class GroupClient:
    def __init__(self, cid, individual_key, address, control, events):
        self.cid, self.individual_key, self.address, self.control, self.events = cid, individual_key, address, control, events
        self.keys = {}
        self.active = False
        self.epoch = 0
        self.received = []
        self.last_test = None
        self.lock = threading.RLock()
        self.operation_lock = threading.Lock()
        self.stop = threading.Event()
        self.waiters = {}
        self.sequence = 0
        self.connected = False

    def log(self, text):
        self.events.put({"time": time.monotonic(), "source": self.cid, "text": text})

    def install(self, records):
        for item in records:
            node = item["Node_ID"]
            if node not in path(self.cid):
                continue
            previous = self.keys.get(node)
            if previous is None or item["Version"] > previous["version"]:
                key = decode(item["New_KEK"])
                if len(key) != 32:
                    raise ValueError("Invalid AES-256 key.")
                self.keys[node] = {"key": key, "version": item["Version"]}

    def connect(self):
        self.connection = socket.create_connection(self.address, timeout=4)
        self.connection.settimeout(4)
        self.peer = Peer(self.connection)
        self.stream = self.connection.makefile("rb")
        self.peer.send({"type": "HELLO", "member": self.cid})
        self.channel = read(self.stream)["channel"]
        header = {"kind": "AUTH", "member": self.cid, "channel": self.channel}
        self.peer.send({"packet": seal(self.individual_key, {"member": self.cid, "channel": self.channel}, header)})
        response = read(self.stream)
        header = {"kind": "WELCOME", "member": self.cid, "channel": self.channel}
        welcome = open_packet(self.individual_key, response["packet"], header)
        self.install(welcome["keys"])
        self.active, self.epoch, self.connected = welcome["active"], welcome["epoch"], True
        self.connection.settimeout(None)
        self.reader = threading.Thread(target=self.listen, daemon=True)
        self.reader.start()
        self.log(f"TCP listener ready; active={self.active}; local path keys={list(self.keys)}")

    def apply_rekey(self, event):
        with self.lock:
            if event["epoch"] <= self.epoch:
                return
            updated = []
            for block in event["blocks"]:
                header = block["header"]
                held = self.keys.get(header["UNDER_NODE_ID"])
                if held is None or held["version"] != header["UNDER_VERSION"]:
                    continue
                try:
                    data = open_packet(held["key"], block["packet"], header)
                    self.install(data["keys"])
                    updated.extend(item["Node_ID"] for item in data["keys"])
                except DECRYPT_ERRORS:
                    self.log("REKEY block rejected: AES-GCM tag mismatch")
            self.epoch = event["epoch"]
            self.active = self.cid in event["active"]
            self.log(f"{event['reason']} epoch {self.epoch}: updated {sorted(set(updated))}; active={self.active}; old keys retained if revoked")

    def decrypt(self, frame):
        with self.lock:
            held = self.keys.get(0)
            result = {"member": self.cid, "message_id": frame["header"]["id"],
                      "root_version": held["version"] if held else None,
                      "message_root_version": frame["header"]["root_version"]}
            if held is None:
                return {**result, "success": False, "text": None, "reason": "Chưa có khóa gốc."}
            try:
                payload = open_packet(held["key"], frame["packet"], frame["header"])
                return {**result, "success": True, "text": payload["text"], "reason": "AES-GCM giải mã và kiểm tra tag thành công."}
            except DECRYPT_ERRORS:
                return {**result, "success": False, "text": None, "reason": "Khóa gốc không giải mã được bản tin (InvalidTag)."}

    def listen(self):
        try:
            while not self.stop.is_set():
                event = read(self.stream)
                kind = event.get("type")
                if kind == "REKEY":
                    self.apply_rekey(event)
                elif kind == "BOOTSTRAP":
                    header = event["header"]
                    data = open_packet(self.individual_key, event["packet"], header)
                    with self.lock:
                        if header["member"] == self.cid and header["epoch"] >= self.epoch:
                            self.install(data["keys"])
                            self.epoch, self.active = header["epoch"], True
                elif kind == "DATA":
                    result = self.decrypt(event)
                    with self.lock:
                        self.received.append(result)
                        self.received = self.received[-20:]
                    self.log(f"M{result['message_id']} {'DECRYPTED' if result['success'] else 'CANNOT DECRYPT'}; held root v{result['root_version']}, message root v{result['message_root_version']}")
                elif kind == "RESPONSE":
                    seq = event["seq"]
                    header = {"kind": "RESPONSE", "member": self.cid, "channel": self.channel, "seq": seq}
                    result = open_packet(self.individual_key, event["packet"], header)
                    with self.lock:
                        waiter = self.waiters.get(seq)
                    if waiter:
                        waiter.put(result)
        except (OSError, ValueError, KeyError, TypeError, *DECRYPT_ERRORS):
            self.connected = False
        finally:
            with self.lock:
                for waiter in self.waiters.values():
                    waiter.put({"error": "Kết nối Key Server đã đóng."})

    def command(self, operation, **fields):
        with self.operation_lock:
            with self.lock:
                self.sequence += 1
                seq = self.sequence
                waiter = queue.Queue()
                self.waiters[seq] = waiter
            try:
                header = {"kind": "REQUEST", "member": self.cid, "channel": self.channel, "seq": seq}
                self.peer.send({"seq": seq, "packet": seal(self.individual_key, {"operation": operation, **fields}, header)})
                result = waiter.get(timeout=8)
                if "error" in result:
                    raise ValueError(result["error"])
                return result
            finally:
                with self.lock:
                    self.waiters.pop(seq, None)

    def state(self):
        with self.lock:
            return {"id": self.cid, "pid": os.getpid(), "active": self.active, "connected": self.connected,
                    "epoch": self.epoch, "keys": [{"node": node, "version": item["version"],
                                                   "fingerprint": fingerprint(item["key"])} for node, item in self.keys.items()],
                    "received": list(self.received), "last_test": self.last_test}


class ControlHandler(socketserver.StreamRequestHandler):
    def handle(self):
        client = self.server.client
        self.request.settimeout(10)
        try:
            data = read(self.rfile)
            token = data.get("control", "")
            if not isinstance(token, str) or not hmac.compare_digest(token, client.control):
                raise ValueError("Không có quyền điều khiển client.")
            kind = data.get("action")
            if kind == "STATE":
                result = client.state()
            elif kind == "SHUTDOWN":
                client.stop.set()
                result = {"ok": True}
            elif kind == "TEST":
                result = client.decrypt(data["frame"])
                with client.lock:
                    client.last_test = result
                client.log(f"VERIFY M{result['message_id']}: {'CAN' if result['success'] else 'CANNOT'} decrypt using local keys")
            elif kind in ("JOIN", "LEAVE"):
                result = client.command(kind)
            elif kind == "PUBLISH":
                result = client.command("PUBLISH", action=data.get("policy_action"), text=data.get("text"))
            else:
                raise ValueError("Lệnh điều khiển không hợp lệ.")
        except (OSError, ValueError, KeyError, TypeError, queue.Empty) as error:
            result = {"error": str(error)}
        try:
            Peer(self.request).send(result)
        except OSError:
            pass


def run_client(cid, individual_key, address, control, ready, events):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    client = GroupClient(cid, individual_key, address, control, events)
    try:
        client.connect()
        server = TCPServer(("127.0.0.1", 0), ControlHandler)
    except (OSError, ValueError, KeyError, *DECRYPT_ERRORS) as error:
        ready.send({"error": str(error)})
        ready.close()
        return
    server.client = client
    server.timeout = 0.1
    ready.send({"address": server.server_address, "pid": os.getpid()})
    ready.close()
    try:
        while not client.stop.is_set():
            server.handle_request()
    finally:
        client.stop.set()
        try:
            client.connection.shutdown(socket.SHUT_RDWR)
            client.connection.close()
        except OSError:
            pass
        client.reader.join(timeout=1)
        client.stream.close()
        server.server_close()
