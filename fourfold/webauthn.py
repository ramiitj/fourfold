# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Passkeys. A passkey belongs to the consent screen where the person approves a
mandate, not to each producer. The screen's operator (an attester) checks the
passkey and signs a B entry that vouches for the mandate key."""
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .cose import b64u, sha256

USER_PRESENT, USER_VERIFIED = 0x01, 0x04


def challenge(mandate_id: bytes) -> bytes:
    return sha256(b"fourfold/0.1 mandate" + mandate_id)


class SoftPasskey:
    """A software authenticator for tests. Real ones live in phones and security keys."""

    def __init__(self, rp_id):
        self.rp_id, self._sk, self.count = rp_id, ec.generate_private_key(ec.SECP256R1()), 0
        self.pub = self._sk.public_key()

    def approve(self, chal, origin, verified=True):
        self.count += 1
        flags = USER_PRESENT | (USER_VERIFIED if verified else 0)
        auth = sha256(self.rp_id.encode()) + bytes([flags]) + self.count.to_bytes(4, "big")
        client = json.dumps({"type": "webauthn.get", "challenge": b64u(chal), "origin": origin}).encode()
        return auth, client, self._sk.sign(auth + sha256(client), ec.ECDSA(hashes.SHA256()))


def verify_assertion(pub, assertion, chal, rp_id, origin) -> bool:
    auth, client, sig = assertion
    try:
        c = json.loads(client)
        if c["type"] != "webauthn.get" or c["challenge"] != b64u(chal) or c["origin"] != origin:
            return False
        if auth[:32] != sha256(rp_id.encode()) or not auth[32] & USER_PRESENT or not auth[32] & USER_VERIFIED:
            return False
        pub.verify(sig, auth + sha256(client), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, KeyError, ValueError, IndexError):
        return False
