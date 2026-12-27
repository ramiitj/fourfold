# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""HTTP Message Signatures (RFC 9421, Ed25519) with the Web Bot Auth profile.

Enough to sign and check an agent's request. The verifier accepts exactly the
components this profile covers, in this order.
"""
import base64
import hashlib
import re

from .cose import b64u, thumbprint, verify_raw

COVERED = ("@method", "@authority", "@path", "content-digest", 'signature-agent";key="sig1')


def content_digest(body: bytes) -> str:
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def _base(req, params):
    agent = re.fullmatch(r'sig1=("https://[^"]+")', req["headers"]["signature-agent"])
    values = (req["method"], req["authority"], req["path"], req["headers"]["content-digest"], agent and agent[1])
    if agent is None:
        raise ValueError("signature-agent")
    return "\n".join([f'"{n}": {v}' for n, v in zip(COVERED, values)] + [f'"@signature-params": {params}']).encode()


def sign_request(key, agent_origin, method, authority, path, body: bytes, now, ttl=120):
    req = {"method": method, "authority": authority, "path": path, "body": body,
           "headers": {"content-digest": content_digest(body), "signature-agent": f'sig1="{agent_origin}"'}}
    comps = " ".join(f'"{c}"' for c in COVERED)
    params = f'({comps});created={int(now)};expires={int(now) + ttl};keyid="{b64u(key.kid)}";tag="web-bot-auth"'
    req["headers"]["signature-input"] = "sig1=" + params
    req["headers"]["signature"] = "sig1=:" + base64.b64encode(key.sign(_base(req, params))).decode() + ":"
    return req


def verify_request(req, pub, now) -> bool:
    try:
        h = req["headers"]
        if h["content-digest"] != content_digest(req["body"]):
            return False
        params = h["signature-input"].removeprefix("sig1=")
        m = re.fullmatch(r'\(([^)]*)\);created=(\d+);expires=(\d+);keyid="([^"]+)";tag="web-bot-auth"', params)
        if not m or m[1] != " ".join(f'"{c}"' for c in COVERED) or m[4] != b64u(thumbprint(pub)):
            return False
        if not int(m[2]) - 5 <= now <= int(m[3]):
            return False
        return verify_raw(pub, _base(req, params), base64.b64decode(h["signature"][6:-1]))
    except (KeyError, ValueError):
        return False
