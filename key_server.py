"""Key Server: LKH group membership, encrypted rekey fan-out and ABAC enforcement."""

import hmac
import os
import secrets
import signal
import socket
import socketserver
import threading
import time

from crypto_utils import DECRYPT_ERRORS, open_packet, seal
from lkh import KeyTree, MEMBERS, ROLES, leaf, path
from policy import evaluate, minutes
from transport import Peer, TCPServer, read


class KeyServer:
    def __init__(self, individual_keys, control, events):
        self.individual_keys, self.control, self.events = individual_keys, control, events
        self.tree = KeyTree()
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.peers = {}
        self.clock = "09:00"
        self.messages = []
        self.next_message = 1
        self.last_decision = None

    def log(self, text):
        self.events.put({"time": time.monotonic(), "source": "KEY_SERVER", "text": text})

    def state(self):
        with self.lock:
            return {"role": "KEY_SERVER", "pid": os.getpid(), "tree": self.tree.state(),
                    "members": [{"id": cid, "role": ROLES[cid], "active": cid in self.tree.active,
                                 "connected": cid in self.peers, "leaf": leaf(cid), "path": path(cid)} for cid in MEMBERS],
                    "clock": self.clock, "messages": list(self.messages), "last_decision": self.last_decision}

    def admin(self, message):
        token = message.get("control", "")
        if not isinstance(token, str) or not hmac.compare_digest(token, self.control):
            raise ValueError("Không có quyền quản trị Key Server.")
        if message["action"] == "STATE":
            return self.state()
        if message["action"] == "TIME":
            minutes(message["time"])
            with self.lock:
                self.clock = message["time"]
            return {"ok": True}
        if message["action"] == "SHUTDOWN":
            self.stop.set()
            return {"ok": True}
        raise ValueError("Lệnh quản trị không hợp lệ.")

    def broadcast(self, event):
        # One group ciphertext/rekey frame, replicated onto TCP links. Include
        # inactive listeners to prove confidentiality even if they see the bytes.
        for cid, peer in list(self.peers.items()):
            try:
                peer.send(event)
            except OSError:
                if self.peers.get(cid) is peer:
                    del self.peers[cid]

    def command(self, cid, payload):
        with self.lock:
            operation = payload.get("operation")
            if operation in ("JOIN", "LEAVE"):
                event = self.tree.change(cid, operation == "JOIN")
                self.log(f"{operation} {cid}: rotate {event['rotated']}; {event['block_count']} encrypted blocks <= {event['bound']} (h={self.tree.height})")
                for block in event["blocks"]:
                    header = block["header"]
                    self.log(f"REKEY K{header['REKEY_NODE_ID']} under child K{header['UNDER_NODE_ID']} v{header['UNDER_VERSION']}")
                self.broadcast(event)
                if operation == "JOIN":
                    # New member's private bootstrap is separate from group rekey blocks.
                    header = {"kind": "BOOTSTRAP", "member": cid, "epoch": self.tree.epoch}
                    self.peers[cid].send({"type": "BOOTSTRAP", "header": header,
                                          "packet": seal(self.individual_keys[cid], {"keys": self.tree.records(cid)}, header)})
                    self.log(f"BOOTSTRAP {cid}: private leaf/path keys sent under its individual key")
                return {"operation": operation, "member": cid, "block_count": event["block_count"],
                        "bound": event["bound"], "epoch": self.tree.epoch}
            if operation != "PUBLISH":
                raise ValueError("Thao tác nhóm không hợp lệ.")
            action, text = payload.get("action"), payload.get("text")
            if not isinstance(action, str) or not isinstance(text, str) or not 1 <= len(text.strip()) <= 200:
                raise ValueError("Bản tin cần 1–200 ký tự và Action dạng chuỗi.")
            decision = {"subject": cid, **evaluate(ROLES[cid], action, self.clock, cid in self.tree.active)}
            self.last_decision = decision
            self.log(f"ABAC {'ALLOW' if decision['allowed'] else 'DENY'}: Subject={cid}, Role={ROLES[cid]}, Action={action}, Time={self.clock}; checks={decision['checks']}")
            if not decision["allowed"]:
                return {"operation": "PUBLISH", "allowed": False, "decision": decision}
            mid = self.next_message
            self.next_message += 1
            header = {"kind": "MULTICAST", "id": mid, "sender": cid, "action": action,
                      "time": self.clock, "epoch": self.tree.epoch, "root_version": self.tree.versions[0]}
            frame = {"type": "DATA", "header": header,
                     "packet": seal(self.tree.keys[0], {"text": text.strip()}, header)}
            self.messages.append({"id": mid, "sender": cid, "time": self.clock, "text": text.strip(),
                                  "root_version": self.tree.versions[0], "frame": frame})
            self.messages = self.messages[-20:]
            self.log(f"MULTICAST M{mid}: AES-256-GCM encrypted ONCE under K0 v{self.tree.versions[0]}; fan-out to {len(self.peers)} listeners")
            self.broadcast(frame)
            return {"operation": "PUBLISH", "allowed": True, "decision": decision, "message_id": mid,
                    "root_version": self.tree.versions[0]}


class GroupHandler(socketserver.StreamRequestHandler):
    def handle(self):
        service = self.server.service
        peer = Peer(self.request)
        cid = None
        try:
            self.request.settimeout(4)
            first = read(self.rfile)
            if first.get("type") == "ADMIN":
                peer.send(service.admin(first))
                return
            cid = first.get("member")
            if first.get("type") != "HELLO" or cid not in MEMBERS:
                raise ValueError("Client không hợp lệ.")
            channel = secrets.token_hex(16)
            peer.send({"type": "CHALLENGE", "channel": channel})
            auth = read(self.rfile)
            auth_header = {"kind": "AUTH", "member": cid, "channel": channel}
            proof = open_packet(service.individual_keys[cid], auth["packet"], auth_header)
            if proof != {"member": cid, "channel": channel}:
                raise ValueError("Không xác thực được client.")
            self.request.settimeout(None)
            with service.lock:
                if cid in service.peers:
                    raise ValueError("Client đã có kết nối.")
                service.peers[cid] = peer
                header = {"kind": "WELCOME", "member": cid, "channel": channel}
                welcome = {"keys": service.tree.records(cid) if cid in service.tree.active else [],
                           "active": cid in service.tree.active, "epoch": service.tree.epoch}
                peer.send({"type": "WELCOME", "packet": seal(service.individual_keys[cid], welcome, header)})
            service.log(f"{cid} TCP authenticated; role={ROLES[cid]}, active={welcome['active']}")
            expected = 1
            while not service.stop.is_set():
                message = read(self.rfile)
                seq = message.get("seq")
                header = {"kind": "REQUEST", "member": cid, "channel": channel, "seq": seq}
                payload = open_packet(service.individual_keys[cid], message["packet"], header)
                if type(seq) is not int or seq != expected:
                    raise ValueError("Sai thứ tự request.")
                expected += 1
                try:
                    result = service.command(cid, payload)
                except ValueError as error:
                    result = {"error": str(error)}
                response_header = {"kind": "RESPONSE", "member": cid, "channel": channel, "seq": seq}
                peer.send({"type": "RESPONSE", "seq": seq,
                           "packet": seal(service.individual_keys[cid], result, response_header)})
        except (OSError, ValueError, KeyError, TypeError, *DECRYPT_ERRORS):
            try:
                peer.send({"error": "Kết nối hoặc thông điệp không hợp lệ."})
            except OSError:
                pass
        finally:
            if cid:
                with service.lock:
                    if service.peers.get(cid) is peer:
                        del service.peers[cid]


def run_key_server(individual_keys, control, ready, events):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    service = KeyServer(individual_keys, control, events)
    server = TCPServer(("127.0.0.1", 0), GroupHandler)
    server.service = service
    server.timeout = 0.1
    ready.send({"address": server.server_address, "pid": os.getpid()})
    ready.close()
    service.log("LKH initialized: capacity N=8, height h=3; C3 outside, seven active members")
    try:
        while not service.stop.is_set():
            server.handle_request()
    finally:
        with service.lock:
            for peer in service.peers.values():
                try:
                    peer.connection.shutdown(socket.SHUT_RDWR)
                    peer.connection.close()
                except OSError:
                    pass
        server.server_close()
