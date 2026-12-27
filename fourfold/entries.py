# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""The Fourfold entry: a SCITT signed statement (RFC 9943) with ten types.

T terms       producer         M mandate   consumer
B binding     attester         C confirmation  consumer
V revocation  consumer         A action    consumer, or its agent
R response    producer         O outcome   carrier or producer
W verdict     witness          D finding   adjudicator
K key sighting and P registration policy are housekeeping entries of the witness.
"""
import os

import cbor2

from .cose import ALG, CNF, CONTENT_TYPE, CWT, ED25519, IAT, ISS, KID, SUB, commit, open_fields, parse1, self_issuer, sha256, sign1, thumbprint, verify1

VERSION = "0.1"
TYPES = set("TMBCVAROWDKP")
MEDIA_TYPE = "application/fourfold-entry+cbor"


class Entry:
    """A signed entry, plus the openings its signer holds."""

    def __init__(self, raw: bytes, openings=None):
        self.raw = raw
        _, h, self.unprotected, self.payload, _ = parse1(raw)
        try:
            claims, ff = h[CWT], h["ff"]
            self.kid, self.iss, self.sub, self.iat = h[KID], claims[ISS], claims[SUB], claims[IAT]
            self.cnf = claims.get(CNF, {}).get(1, {}).get(-2)
            self.version, self.type, self.prev, self.nonce = ff["v"], ff["type"], ff["prev"], ff["nonce"]
            self.ckpt = ff.get("ckpt")
        except (KeyError, TypeError, AttributeError) as e:
            raise ValueError(f"missing header: {e}") from e
        if h.get(CONTENT_TYPE) != MEDIA_TYPE or h.get(ALG) != ED25519 or self.version != VERSION or self.type not in TYPES:
            raise ValueError("unsupported entry")
        self.openings = openings or {}

    @property
    def id(self) -> bytes:
        return sha256(self.raw)

    def reveal(self, *names):
        """The openings for the named fields; all of them if none are named."""
        return [self.openings[n] for n in (names or self.openings)]

    def read(self, openings) -> dict:
        return open_fields(self.payload, openings)

    def value(self, name):
        return cbor2.loads(self.openings[name])[2]

    def signed_by(self, pub) -> bool:
        return thumbprint(pub) == self.kid and verify1(pub, self.raw)


def make_entry(key, etype, sub, fields, iat, prev=None, origin=None, ckpt=None, rng=os.urandom) -> Entry:
    claims = {ISS: origin or self_issuer(key.pub), SUB: sub, IAT: int(iat)}
    if origin is None:                                   # no web origin: carry the key itself
        claims[CNF] = {1: {1: 1, -1: 6, -2: key.pub}}
    protected = {ALG: ED25519, CONTENT_TYPE: MEDIA_TYPE, KID: key.kid, CWT: claims,
                 "ff": {"v": VERSION, "type": etype, "prev": prev, "nonce": rng(16), "ckpt": ckpt}}
    payload, openings = commit(fields, rng)
    return Entry(sign1(key, protected, payload), openings)
