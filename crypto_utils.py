"""AES-256-GCM envelopes for group data, rekey blocks and private bootstrap."""

import base64
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encode(data):
    return base64.b64encode(data).decode("ascii")


def decode(text):
    return base64.b64decode(text, validate=True)


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:8]


def seal(key, payload, header):
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key.")
    nonce = secrets.token_bytes(12)
    encrypted = AESGCM(key).encrypt(nonce, canonical(payload), canonical(header))
    return {"nonce": encode(nonce), "ciphertext": encode(encrypted)}


def open_packet(key, packet, header):
    plaintext = AESGCM(key).decrypt(decode(packet["nonce"]), decode(packet["ciphertext"]), canonical(header))
    return json.loads(plaintext)


DECRYPT_ERRORS = (InvalidTag, ValueError, TypeError, KeyError, UnicodeError)
