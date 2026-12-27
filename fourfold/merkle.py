# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Append-only Merkle log: RFC 9162 proofs carried in RFC 9942 COSE receipts."""
import hashlib

import cbor2

from .cose import ALG, ED25519, KID, parse1, sign1, verify1

VDS, VDP, RFC9162_SHA256, INCLUSION = 395, 396, 1, -1


def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def _node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def _split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def _root(h):
    if not h:
        return hashlib.sha256(b"").digest()
    if len(h) == 1:
        return h[0]
    k = _split(len(h))
    return _node(_root(h[:k]), _root(h[k:]))


def _path(m, h):
    if len(h) <= 1:
        return []
    k = _split(len(h))
    return _path(m, h[:k]) + [_root(h[k:])] if m < k else _path(m - k, h[k:]) + [_root(h[:k])]


def _sub(m, h, whole):
    if m == len(h):
        return [] if whole else [_root(h)]
    k = _split(len(h))
    if m <= k:
        return _sub(m, h[:k], whole) + [_root(h[k:])]
    return _sub(m - k, h[k:], False) + [_root(h[:k])]


class Log:
    def __init__(self):
        self.hashes = []

    def append(self, data):
        self.hashes.append(leaf_hash(data))
        return len(self.hashes) - 1

    def __len__(self):
        return len(self.hashes)

    def root(self, size=None):
        return _root(self.hashes[:len(self) if size is None else size])

    def inclusion(self, index):
        return _path(index, self.hashes)

    def consistency(self, old, new=None):
        new = len(self) if new is None else new
        return [] if old in (0, new) else _sub(old, self.hashes[:new], True)


def root_from_inclusion(data, index, size, path):
    """Recompute the root from an entry and its proof; None if malformed."""
    if index >= size:
        return None
    fn, sn, r = index, size - 1, leaf_hash(data)
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = _node(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = _node(r, p)
        fn, sn = fn >> 1, sn >> 1
    return r if sn == 0 else None


def consistent(old, new, path, old_root, new_root):
    if old == new:
        return old_root == new_root and not path
    if not 0 < old < new:
        return False
    path = ([old_root] if old & (old - 1) == 0 else []) + list(path)
    if not path:
        return False
    fn, sn = old - 1, new - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = _node(c, fr), _node(c, sr)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = _node(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return sn == 0 and fr == old_root and sr == new_root


def make_receipt(key, log, index):
    proof = cbor2.dumps([len(log), index, log.inclusion(index)])
    return sign1(key, {ALG: ED25519, KID: key.kid, VDS: RFC9162_SHA256}, log.root(),
                 {VDP: {INCLUSION: [proof]}}, detached=True)


def check_receipt(pub, receipt, entry):
    """Return (tree size, root) if the receipt proves the entry is logged, else None."""
    try:
        _, header, unprotected, _, _ = parse1(receipt)
        if header.get(VDS) != RFC9162_SHA256:
            return None
        size, index, path = cbor2.loads(unprotected[VDP][INCLUSION][0])
        root = root_from_inclusion(entry, index, size, path)
        return (size, root) if root and verify1(pub, receipt, root) else None
    except (ValueError, KeyError, IndexError, TypeError):
        return None
