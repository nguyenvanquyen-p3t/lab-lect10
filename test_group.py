"""Run python -m unittest -v. Includes real processes and persistent TCP listeners."""

import copy
import json
import multiprocessing
import os
import queue
import random
import secrets
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from client import GroupClient
from crypto_utils import DECRYPT_ERRORS, decode, encode, open_packet, seal
from key_server import KeyServer
from lab import Lab
from lkh import KeyTree, MEMBERS, path
from policy import evaluate, minutes
from server import create_server


class CryptoPolicyTests(unittest.TestCase):
    def test_aes_256_gcm_round_trip_random_nonce_and_tag(self):
        key, header = secrets.token_bytes(32), {"id": 1, "kind": "MULTICAST"}
        payload = {"text": "Xin chào nhóm"}
        a, b = seal(key, payload, header), seal(key, payload, header)
        self.assertEqual(open_packet(key, a, header), payload)
        self.assertEqual(len(decode(a["nonce"])), 12)
        self.assertNotEqual(a["nonce"], b["nonce"])
        self.assertNotEqual(a["ciphertext"], b["ciphertext"])
        self.assertEqual(len(decode(a["ciphertext"])), len(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()) + 16)

    def test_gcm_rejects_changed_key_ciphertext_and_header(self):
        key, header = secrets.token_bytes(32), {"id": 1}
        packet = seal(key, {"text": "secret"}, header)
        with self.assertRaises(DECRYPT_ERRORS):
            open_packet(secrets.token_bytes(32), packet, header)
        with self.assertRaises(DECRYPT_ERRORS):
            open_packet(key, packet, {"id": 2})
        changed = bytearray(decode(packet["ciphertext"]))
        changed[0] ^= 1
        with self.assertRaises(DECRYPT_ERRORS):
            open_packet(key, {**packet, "ciphertext": encode(changed)}, header)

    def test_abac_role_action_membership_and_time_boundaries(self):
        for clock, allowed in (("07:59", False), ("08:00", True), ("09:00", True), ("18:00", True), ("18:01", False)):
            with self.subTest(clock=clock):
                self.assertEqual(evaluate("Publisher", "multicast", clock, True)["allowed"], allowed)
        self.assertFalse(evaluate("Subscriber", "multicast", "09:00", True)["allowed"])
        self.assertFalse(evaluate("Publisher", "delete", "09:00", True)["allowed"])
        self.assertFalse(evaluate("Publisher", "multicast", "09:00", False)["allowed"])
        for clock in (None, "8:00", "25:00", "18:60", "09:00:00"):
            with self.subTest(clock=clock), self.assertRaises(ValueError):
                minutes(clock)

    def test_policy_denies_before_encryption_and_ignores_claimed_role_time(self):
        server = KeyServer({cid: secrets.token_bytes(32) for cid in MEMBERS}, "admin", queue.Queue())
        with patch("key_server.seal", side_effect=AssertionError("Must not encrypt denied multicast")):
            result = server.command("C2", {"operation": "PUBLISH", "action": "multicast", "text": "No", "role": "Publisher"})
            self.assertFalse(result["allowed"])
            server.clock = "18:01"
            result = server.command("C1", {"operation": "PUBLISH", "action": "multicast", "text": "No", "time": "09:00"})
            self.assertFalse(result["allowed"])
        self.assertFalse(server.messages)
        self.assertEqual(server.next_message, 1)


class LKHTests(unittest.TestCase):
    def setUp(self):
        self.tree = KeyTree()
        events = queue.Queue()
        self.clients = {cid: GroupClient(cid, secrets.token_bytes(32), (), "admin", events) for cid in MEMBERS}
        for cid in self.tree.active:
            self.clients[cid].install(self.tree.records(cid))
            self.clients[cid].active = True

    def apply(self, cid, joining):
        event = self.tree.change(cid, joining)
        for client in self.clients.values():
            client.apply_rekey(event)
        if joining:
            self.clients[cid].install(self.tree.records(cid))
        return event

    def assert_active_keys(self):
        for cid in self.tree.active:
            client = self.clients[cid]
            self.assertEqual(set(client.keys), set(path(cid)))
            for node in path(cid):
                self.assertEqual(client.keys[node]["key"], self.tree.keys[node])
                self.assertEqual(client.keys[node]["version"], self.tree.versions[node])

    def frame(self, mid=1):
        header = {"id": mid, "root_version": self.tree.versions[0], "epoch": self.tree.epoch}
        return {"type": "DATA", "header": header, "packet": seal(self.tree.keys[0], {"text": "secret"}, header)}

    def test_eight_slots_height_three_and_four_path_keys(self):
        self.assertEqual(self.tree.height, 3)
        self.assertEqual(len(self.tree.keys), 15)
        self.assertEqual(len(self.tree.active), 7)
        self.assertNotIn("C3", self.tree.active)
        for cid in MEMBERS:
            self.assertEqual(len(path(cid)), 4)
            self.assertEqual(path(cid)[-1], 0)
        self.assert_active_keys()

    def test_join_three_child_encrypted_arrays_and_only_path_rotates(self):
        old = dict(self.tree.keys)
        event = self.apply("C3", True)
        self.assertEqual(event["block_count"], 3)
        self.assertEqual(event["rotated"], [4, 1, 0])
        self.assertEqual([b["header"]["UNDER_NODE_ID"] for b in event["blocks"]], [10, 3, 2])
        for node in self.tree.keys:
            self.assertEqual(self.tree.keys[node] != old[node], node in path("C3"))
        arrays = [open_packet(old[b["header"]["UNDER_NODE_ID"]], b["packet"], b["header"])["keys"] for b in event["blocks"]]
        self.assertEqual([len(array) for array in arrays], [3, 2, 1])
        self.assert_active_keys()

    def test_new_member_cannot_decrypt_past_recorded_ciphertext(self):
        past = self.frame()
        self.assertTrue(self.clients["C1"].decrypt(past)["success"])
        self.apply("C3", True)
        self.assertFalse(self.clients["C3"].decrypt(past)["success"])
        self.assertTrue(self.clients["C3"].decrypt(self.frame(2))["success"])

    def test_leave_blocks_exclude_revoked_leaf_and_active_clients_update_bottom_up(self):
        self.apply("C3", True)
        old_root = self.clients["C7"].keys[0]["key"]
        event = self.apply("C7", False)
        self.assertEqual(event["block_count"], 5)
        self.assertLessEqual(event["block_count"], 2 * self.tree.height)
        self.assertNotIn(13, [b["header"]["UNDER_NODE_ID"] for b in event["blocks"]])
        self.assertEqual(self.clients["C7"].keys[0]["key"], old_root)
        self.assertNotEqual(old_root, self.tree.keys[0])
        self.assertFalse(self.clients["C7"].decrypt(self.frame())["success"])
        self.assert_active_keys()

    def test_rekey_replay_cannot_roll_back_keys(self):
        old_event = self.apply("C3", True)
        self.apply("C7", False)
        root = self.clients["C1"].keys[0].copy()
        self.clients["C1"].apply_rekey(old_event)
        self.assertEqual(self.clients["C1"].keys[0], root)

    def test_many_join_leave_sequences_preserve_keys_and_block_bounds(self):
        rng = random.Random(10)
        for _ in range(60):
            cid = rng.choice(MEMBERS)
            joining = cid not in self.tree.active
            event = self.apply(cid, joining)
            self.assertLessEqual(event["block_count"], 3 if joining else 6)
            self.assert_active_keys()
            for inactive in set(MEMBERS) - self.tree.active:
                if 0 in self.clients[inactive].keys:
                    self.assertNotEqual(self.clients[inactive].keys[0]["key"], self.tree.keys[0])

    def test_empty_group_then_join_bootstrap(self):
        for cid in list(self.tree.active):
            self.apply(cid, False)
        self.assertFalse(self.tree.active)
        event = self.apply("C1", True)
        self.assertEqual(event["block_count"], 0)
        self.assert_active_keys()

    def test_invalid_membership_does_not_rotate_keys(self):
        before = dict(self.tree.keys)
        for cid, joining in (("C1", True), ("C3", False), ("C9", True)):
            with self.assertRaises(ValueError):
                self.tree.change(cid, joining)
        self.assertEqual(self.tree.keys, before)


class ProcessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = Lab()

    @classmethod
    def tearDownClass(cls):
        cls.lab.close()
        assert all(not p.is_alive() for p in cls.lab.processes.values())

    def setUp(self):
        self.lab.reset()

    def test_nine_distinct_processes_and_persistent_tcp_clients(self):
        state = self.lab.state()
        pids = [state["server"]["pid"]] + [c["pid"] for c in state["clients"]]
        self.assertEqual(len(set(pids)), 9)
        self.assertNotIn(os.getpid(), pids)
        self.assertTrue(all(c["connected"] for c in state["clients"]))
        self.assertTrue(all(m["connected"] for m in state["server"]["members"]))
        self.assertEqual([len(c["keys"]) for c in state["clients"]], [4, 4, 0, 4, 4, 4, 4, 4])

    def test_full_demo_proves_both_secrecy_requirements(self):
        result = self.lab.demo()
        self.assertTrue(result["passed"])
        self.assertEqual((result["join_blocks"], result["leave_blocks"], result["leave_bound"]), (3, 5, 6))
        self.assertFalse(self.lab.verify("C3", 1)["success"])
        self.assertTrue(self.lab.verify("C3", 3)["success"])
        self.assertFalse(self.lab.verify("C7", 3)["success"])
        self.assertTrue(self.lab.verify("C7", 2)["success"])  # Revoked member truly retains its old root.
        state = self.lab.state()
        self.assertEqual(state["clients"][6]["received"][-1]["message_id"], 3)
        self.assertFalse(state["clients"][6]["received"][-1]["success"])

    def test_abac_denials_and_inclusive_time_window_over_sockets(self):
        for cid, clock, action in (("C2", "09:00", "multicast"), ("C1", "07:59", "multicast"),
                                   ("C1", "18:01", "multicast"), ("C1", "09:00", "delete"), ("C3", "09:00", "multicast")):
            with self.subTest(cid=cid, clock=clock, action=action):
                self.assertFalse(self.lab.publish(cid, "Denied", clock, action)["allowed"])
        self.assertFalse(self.lab.control("KEY_SERVER", "STATE")["messages"])
        self.assertTrue(self.lab.publish("C1", "At opening", "08:00")["allowed"])
        self.assertTrue(self.lab.publish("C1", "At closing", "18:00")["allowed"])

    def test_client_listener_updates_keys_without_polling(self):
        self.lab.membership("C3", True)
        self.lab.membership("C7", False)
        time.sleep(0.15)  # No polling is needed to drive client key updates.
        state = self.lab.state()
        root = state["server"]["tree"]["root_fingerprint"]
        for client in state["clients"]:
            key = next(k for k in client["keys"] if k["node"] == 0)
            self.assertEqual(key["fingerprint"] == root, client["active"])
        self.assertTrue(self.lab.publish("C3", "New publisher")["allowed"])

    def test_tampered_multicast_fails_actual_gcm_on_active_client(self):
        self.lab.publish("C1", "Secret")
        frame = copy.deepcopy(self.lab.control("KEY_SERVER", "STATE")["messages"][0]["frame"])
        ciphertext = bytearray(decode(frame["packet"]["ciphertext"]))
        ciphertext[0] ^= 1
        frame["packet"]["ciphertext"] = encode(ciphertext)
        self.assertFalse(self.lab.control("C1", "TEST", frame=frame)["success"])

    def test_reset_changes_keys_and_public_state_hides_raw_keys(self):
        self.lab.publish("C1", "Old data")
        old = self.lab.control("KEY_SERVER", "STATE")
        self.lab.reset()
        state = self.lab.state()
        self.assertFalse(state["server"]["messages"])
        self.assertNotEqual(state["server"]["tree"]["root_fingerprint"], old["tree"]["root_fingerprint"])
        self.assertFalse(self.lab.control("C1", "TEST", frame=old["messages"][0]["frame"])["success"])
        for forbidden in ('"New_KEK"', '"individual_key"', '"control"'):
            self.assertNotIn(forbidden, json.dumps(state))


class HTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(port=0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        cls.server.lab.close()

    def post(self, data):
        with urlopen(Request(self.base + "/api/action", data=json.dumps(data).encode(),
                             headers={"Content-Type": "application/json"})) as response:
            return json.load(response)["state"]

    def test_static_files_and_membership_publish_verify_api(self):
        for route in ("/", "/static/style.css", "/static/app.js", "/design_report.md", "/sample_trace.log", "/api/state", "/api/log"):
            with urlopen(self.base + route) as response:
                self.assertEqual(response.status, 200)
                self.assertTrue(response.read())
        self.post({"action": "publish", "sender": "C1", "text": "Before", "time": "09:00"})
        state = self.post({"action": "join", "member": "C3"})
        self.assertEqual(state["last_result"]["block_count"], 3)
        state = self.post({"action": "verify", "member": "C3", "message_id": 1})
        self.assertFalse(state["last_result"]["success"])
        self.post({"action": "leave", "member": "C7"})
        self.post({"action": "publish", "sender": "C1", "text": "After", "time": "09:00"})
        state = self.post({"action": "verify", "member": "C7", "message_id": 2})
        self.assertFalse(state["last_result"]["success"])

    def test_invalid_http_inputs(self):
        for data in ([], {"action": "bad"}, {"action": "join", "member": "C9"},
                     {"action": "publish", "sender": "C1", "time": "25:00", "text": "Bad"},
                     {"action": "verify", "member": "C1", "message_id": True}):
            with self.subTest(data=data), self.assertRaises(HTTPError) as error:
                self.post(data)
            self.assertEqual(error.exception.code, 400)
            error.exception.close()
        with self.assertRaises(HTTPError) as error:
            urlopen(self.base + "/missing")
        self.assertEqual(error.exception.code, 404)
        error.exception.close()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    unittest.main()
