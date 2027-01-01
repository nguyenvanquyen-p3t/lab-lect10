"""A fixed eight-slot binary LKH tree. Only ancestors of Join/Leave are rotated."""

import secrets

from crypto_utils import encode, fingerprint, seal

MEMBERS = tuple(f"C{i}" for i in range(1, 9))
ROLES = {cid: "Publisher" if cid in ("C1", "C3") else "Subscriber" for cid in MEMBERS}


def leaf(cid):
    if cid not in MEMBERS:
        raise ValueError("Client phải là C1–C8.")
    return 7 + MEMBERS.index(cid)


def path(cid):
    node = leaf(cid)
    result = [node]
    while node:
        node = (node - 1) // 2
        result.append(node)
    return result


class KeyTree:
    def __init__(self):
        self.keys = {node: secrets.token_bytes(32) for node in range(15)}
        self.versions = {node: 0 for node in range(15)}
        self.active = set(MEMBERS) - {"C3"}
        self.height = 3
        self.epoch = 0
        self.last_rekey = None

    def records(self, cid):
        return [{"Node_ID": node, "New_KEK": encode(self.keys[node]), "Version": self.versions[node]}
                for node in path(cid)]

    def occupied(self, subtree):
        return any(subtree in path(cid) for cid in self.active)

    def rotate(self, node):
        self.keys[node] = secrets.token_bytes(32)
        self.versions[node] += 1

    def block(self, reason, target, under, targets):
        header = {"MSG_TYPE": reason, "REKEY_NODE_ID": target, "UNDER_NODE_ID": under,
                  "UNDER_VERSION": self.versions[under], "EPOCH": self.epoch}
        payload = {"keys": [{"Node_ID": node, "New_KEK": encode(self.keys[node]), "Version": self.versions[node]}
                            for node in targets]}
        return {"header": header, "packet": seal(self.keys[under], payload, header)}

    def change(self, cid, joining):
        nodes = path(cid)
        if joining and cid in self.active:
            raise ValueError("Client đã ở trong nhóm.")
        if not joining and cid not in self.active:
            raise ValueError("Client chưa ở trong nhóm.")
        ancestors = nodes[1:]
        if joining:
            self.active.add(cid)
        else:
            self.active.remove(cid)
        self.epoch += 1
        for node in nodes:
            self.rotate(node)
        blocks = []
        reason = "JOIN" if joining else "LEAVE"
        if joining:
            # Partition existing members into sibling subtrees. Each encrypted ARRAY
            # contains all new ancestor keys needed by that subtree: <= h blocks.
            for index, parent in enumerate(ancestors):
                child = nodes[index]
                sibling = child + 1 if child % 2 else child - 1
                if self.occupied(sibling):
                    blocks.append(self.block(reason, parent, sibling, ancestors[index:]))
        else:
            # Bottom-up: remaining children learn their parent, then use that new
            # parent key to decrypt the next level. Never encrypt to the revoked leaf.
            for parent in ancestors:
                for child in (2 * parent + 1, 2 * parent + 2):
                    if self.occupied(child):
                        blocks.append(self.block(reason, parent, child, [parent]))
        event = {"type": "REKEY", "reason": reason, "member": cid, "epoch": self.epoch,
                 "active": sorted(self.active), "rotated": ancestors, "blocks": blocks,
                 "block_count": len(blocks), "bound": self.height if joining else 2 * self.height}
        self.last_rekey = event
        return event

    def state(self):
        return {"capacity": 8, "height": self.height, "epoch": self.epoch, "active": sorted(self.active),
                "root_version": self.versions[0], "root_fingerprint": fingerprint(self.keys[0]),
                "nodes": [{"id": node, "version": self.versions[node], "fingerprint": fingerprint(self.keys[node]),
                           "occupied": self.occupied(node), "member": MEMBERS[node - 7] if node >= 7 else None}
                          for node in range(15)], "last_rekey": self.last_rekey}
