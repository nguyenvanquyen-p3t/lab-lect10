"""Web controller: start one Key Server and eight separate TCP client processes."""

import multiprocessing
import queue
import secrets
import threading
import time

from client import run_client
from key_server import run_key_server
from lkh import MEMBERS
from transport import rpc


class EventLog:
    def __init__(self, events, console=False):
        self.queue, self.console = events, console
        self.started = time.monotonic()
        self.events = []
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.collect, daemon=True)
        self.thread.start()

    def collect(self):
        while not self.stop.is_set():
            try:
                event = self.queue.get(timeout=0.1)
            except queue.Empty:
                continue
            with self.lock:
                self.events.append(event)
                self.events = self.events[-1500:]
            if self.console:
                print(f"{event['time'] - self.started:.3f}s [{event['source']}] {event['text']}", flush=True)

    def snapshot(self):
        with self.lock:
            return [{"time": round(e["time"] - self.started, 3), "source": e["source"], "text": e["text"]}
                    for e in sorted(self.events, key=lambda e: e["time"])[-300:]]

    def close(self):
        self.stop.set()
        self.thread.join(timeout=1)


class Lab:
    def __init__(self, console=False):
        self.context = multiprocessing.get_context("spawn")
        self.event_queue = self.context.Queue()
        self.log = EventLog(self.event_queue, console)
        self.processes, self.addresses, self.controls = {}, {}, {}
        self.last_result = None
        self.verifications = []
        try:
            self.start_all()
        except Exception:
            self.close()
            raise

    def spawn(self, name, target, args):
        parent, child = self.context.Pipe(duplex=False)
        process = self.context.Process(target=target, args=(*args, child, self.event_queue),
                                       name=f"Lab10-{name}", daemon=True)
        process.start()
        self.processes[name] = process
        child.close()
        try:
            if not parent.poll(12):
                raise OSError(f"Process {name} did not start.")
            ready = parent.recv()
        except EOFError as error:
            raise OSError(f"Process {name} could not start.") from error
        finally:
            parent.close()
        if "error" in ready:
            raise OSError(ready["error"])
        self.addresses[name] = tuple(ready["address"])

    def start_all(self):
        keys = {cid: secrets.token_bytes(32) for cid in MEMBERS}
        self.controls = {name: secrets.token_hex(32) for name in ("KEY_SERVER", *MEMBERS)}
        self.spawn("KEY_SERVER", run_key_server, (keys, self.controls["KEY_SERVER"]))
        for cid in MEMBERS:
            self.spawn(cid, run_client, (cid, keys[cid], self.addresses["KEY_SERVER"], self.controls[cid]))

    def control(self, name, action, **fields):
        if name not in self.addresses:
            raise ValueError("Client phải là C1–C8.")
        return rpc(self.addresses[name], {"type": "ADMIN", "action": action,
                                          "control": self.controls[name], **fields})

    def membership(self, cid, joining):
        self.last_result = self.control(cid, "JOIN" if joining else "LEAVE")
        return self.last_result

    def publish(self, cid, text, clock="09:00", action="multicast"):
        if cid not in MEMBERS:
            raise ValueError("Publisher phải là C1–C8.")
        self.control("KEY_SERVER", "TIME", time=clock)
        self.last_result = self.control(cid, "PUBLISH", policy_action=action, text=text)
        return self.last_result

    def verify(self, cid, message_id, label="Kiểm tra thủ công"):
        if cid not in MEMBERS or type(message_id) is not int:
            raise ValueError("Client hoặc mã bản tin không hợp lệ.")
        messages = self.control("KEY_SERVER", "STATE")["messages"]
        message = next((message for message in messages if message["id"] == message_id), None)
        if message is None:
            raise ValueError("Bản tin không tồn tại trong lịch sử hiện tại.")
        result = self.control(cid, "TEST", frame=message["frame"])
        self.last_result = {"operation": "VERIFY", "label": label, **result}
        self.verifications.append(self.last_result)
        self.verifications = self.verifications[-12:]
        return self.last_result

    def demo(self):
        self.reset()
        self.publish("C1", "M1: Bản tin trước khi C3 tham gia")
        joined = self.membership("C3", True)
        past = self.verify("C3", 1, "Join: C3 không đọc được bản tin cũ")
        self.publish("C1", "M2: Bản tin khi C3 và C7 cùng ở trong nhóm")
        left = self.membership("C7", False)
        self.publish("C1", "M3: Bản tin mới sau khi C7 rời nhóm")
        future = self.verify("C7", 3, "Leave: C7 giữ khóa cũ vẫn không đọc được bản tin mới")
        self.last_result = {"operation": "DEMO", "passed": not past["success"] and not future["success"],
                            "join_blocks": joined["block_count"], "leave_blocks": left["block_count"],
                            "leave_bound": left["bound"]}
        return self.last_result

    def state(self):
        server = self.control("KEY_SERVER", "STATE")
        server["address"] = f"{self.addresses['KEY_SERVER'][0]}:{self.addresses['KEY_SERVER'][1]}"
        clients = []
        for cid in MEMBERS:
            client = self.control(cid, "STATE")
            client["address"] = f"{self.addresses[cid][0]}:{self.addresses[cid][1]}"
            clients.append(client)
        return {"server": server, "clients": clients, "events": self.log.snapshot(),
                "last_result": self.last_result, "verifications": list(self.verifications)}

    def stop_processes(self):
        for name in (*MEMBERS, "KEY_SERVER"):
            process = self.processes.get(name)
            if process is None:
                continue
            if process.is_alive() and name in self.addresses:
                try:
                    self.control(name, "SHUTDOWN")
                except (OSError, ValueError):
                    pass
            process.join(timeout=2)
            if process.is_alive():
                process.terminate()
                process.join(timeout=2)

    def reset(self):
        self.stop_processes()
        self.processes.clear()
        self.addresses.clear()
        self.last_result = None
        self.verifications.clear()
        self.start_all()

    def close(self):
        self.stop_processes()
        self.log.close()
        self.event_queue.close()
        self.event_queue.join_thread()
