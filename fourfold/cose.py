# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Keys, COSE_Sign1 (RFC 9052) and field commitments."""
import base64
import hashlib
import json
import os

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ED25519 = -19                      # COSE algorithm "Ed25519", RFC 9864
ALG, CONTENT_TYPE, KID, CWT = 1, 3, 4, 15
ISS, SUB, IAT, CNF = 1, 2, 6, 8    # CWT claims


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64u(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def thumbprint(pub: bytes) -> bytes:
    """JWK SHA-256 thumbprint of an Ed25519 key (RFC 8037, Appendix A.3)."""
    return sha256(json.dumps({"crv": "Ed25519", "kty": "OKP", "x": b64u(pub)}, separators=(",", ":")).encode())


def self_issuer(pub: bytes) -> str:
    """Issuer name for a key that has no web origin (RFC 9278 thumbprint URI)."""
    return "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + b64u(thumbprint(pub))


class Key:
    def __init__(self, seed: bytes | None = None):
        self._sk = Ed25519PrivateKey.from_private_bytes(seed or os.urandom(32))
        self.pub = self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.kid = thumbprint(self.pub)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)


def verify_raw(pub: bytes, data: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def _tbs(protected: bytes, payload: bytes) -> bytes:
    return cbor2.dumps(["Signature1", protected, b"", payload])


def sign1(key: Key, protected: dict, payload: bytes, unprotected=None, detached=False) -> bytes:
    p = cbor2.dumps(protected)
    sig = key.sign(_tbs(p, payload))
    return cbor2.dumps(cbor2.CBORTag(18, [p, unprotected or {}, None if detached else payload, sig]))


def parse1(data: bytes):
    """Return (protected bytes, protected map, unprotected map, payload, signature)."""
    try:
        tag = cbor2.loads(data)
        if tag.tag != 18:
            raise ValueError
        p, u, payload, sig = tag.value
        header = cbor2.loads(p)
        if not isinstance(header, dict) or not isinstance(sig, bytes):
            raise ValueError
        return p, header, u, payload, sig
    except Exception as e:
        raise ValueError("not a COSE_Sign1 message") from e


def verify1(pub: bytes, data: bytes, detached_payload: bytes | None = None) -> bool:
    p, _, _, payload, sig = parse1(data)
    body = detached_payload if payload is None else payload
    return body is not None and verify_raw(pub, _tbs(p, body), sig)


# Field commitments. The payload of every entry is a CBOR map
# {field name: SHA-256(opening)}, and an opening is CBOR [salt, name, value].
# The signature covers the commitments, so a witness can verify it before any
# field is revealed.

def commit(fields: dict, rng=os.urandom):
    openings = {n: cbor2.dumps([rng(16), n, v]) for n, v in fields.items()}
    return cbor2.dumps({n: sha256(o) for n, o in openings.items()}), openings


def open_fields(payload: bytes, openings) -> dict:
    """Check openings against a payload and return {name: value}."""
    commitments = cbor2.loads(payload)
    out = {}
    for o in openings:
        salt, name, value = cbor2.loads(o)
        if len(salt) < 16 or commitments.get(name) != sha256(o):
            raise ValueError(f"field '{name}' does not match its commitment")
        out[name] = value
    return out
