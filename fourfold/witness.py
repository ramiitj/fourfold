# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""The witness: verifies entries, checks actions, keeps the budget, writes the log.

It answers in two steps. A ticket (a signed W entry) comes back at once and is
what a producer gates on. The receipt (an RFC 9942 inclusion proof under a
co-signed checkpoint) follows by the time the ticket promises, and is what a
dispute relies on.
"""
import os
import time

import cbor2

from .cose import ALG, ED25519, KID, Key, b64u, parse1, sign1, verify1
from .entries import Entry, make_entry
from .merkle import Log, check_receipt, consistent, make_receipt
from .rules import CORE, check_mandate, check_terms, proposal_id

FRESH = 120                       # seconds
LATE = 24 * 3600                  # late filing window
MERGE = 600                       # a ticket's entries are logged within this time
HOLD = 7 * 86400                  # an unanswered reservation lapses after this
KEEP = 30 * 86400                 # ledger kept this long after the mandate expires

ACT = ("mandate_ref", "proposal_salt") + CORE


class Rejected(Exception):
    pass


class Unavailable(Exception):
    pass


class Directory:
    """Stands in for fetching https://<origin>/.well-known/ key sets over TLS."""

    def __init__(self):
        self.keys = {}

    def publish(self, origin, key, not_before=0):
        self.keys.setdefault(origin, {})[key.kid] = {"pub": key.pub, "not_before": not_before, "retired_at": None}

    def retire(self, origin, kid, at):
        self.keys[origin][kid]["retired_at"] = at

    def withdraw(self, origin, kid):
        del self.keys[origin][kid]

    def fetch(self, origin, kid):
        return self.keys.get(origin, {}).get(kid)


class Cosigner:
    """An independent organisation that signs a checkpoint only if the log has just grown."""

    def __init__(self, name, key=None):
        self.name, self.key, self.size, self.root = name, key or Key(), 0, None

    def sign(self, log_name, size, root, path, at):
        if self.root is not None and not consistent(self.size, size, path, self.root, root):
            raise Rejected(f"{self.name}: log is not consistent with the last checkpoint")
        self.size, self.root = size, root
        return sign1(self.key, {ALG: ED25519, KID: self.key.kid}, cbor2.dumps([log_name, size, root, at]))


class Witness:
    def __init__(self, origin, directory, clock=time.time, key=None, cosigners=(), rng=os.urandom):
        self.origin, self.directory, self.clock, self.rng = origin, directory, clock, rng
        self.key = key or Key()
        self.cosigners = list(cosigners)
        self.up = True
        self.log = Log()
        self.entries, self.meta, self.index = {}, {}, {}
        self.queue, self.nonces, self.sighted = [], set(), {}
        self.ledgers, self.yes, self.revoked, self.bindings = {}, {}, {}, {}
        self.checkpoint = None
        policy = make_entry(self.key, "P", "registration-policy", {"policy": "fourfold/0.1"}, clock(), origin=origin, rng=rng)
        self._queue(policy)

    # -- keys ---------------------------------------------------------------
    def _key(self, e):
        if e.cnf is not None:                            # self-certifying: the name is the key
            if not e.iss.endswith(b64u(e.kid)):
                raise Rejected("issuer does not match key")
            return e.cnf
        if (e.iss, e.kid) in self.sighted:
            info = self.sighted[e.iss, e.kid]
        else:
            info = self.directory.fetch(e.iss, e.kid)
            if info is None:
                raise Rejected("key not published by its origin")
            self.sighted[e.iss, e.kid] = info
            self._queue(make_entry(self.key, "K", e.iss, {"kid": e.kid, "pub": info["pub"], "seen": int(self.clock())},
                                   self.clock(), origin=self.origin, rng=self.rng))
        if e.iat < info["not_before"]:
            raise Rejected("key not yet valid")
        if info["retired_at"] is not None and e.iat >= info["retired_at"]:
            raise Rejected("key retired")
        return info["pub"]

    def _admit(self, e, late=False):
        if not self.up:
            raise Unavailable
        if e.unprotected:
            raise Rejected("unprotected header must be empty")
        if not e.signed_by(self._key(e)):
            raise Rejected("bad signature")
        age = self.clock() - e.iat
        if not (0 <= age <= LATE if late else abs(age) <= FRESH):
            raise Rejected("outside the time window")
        if (e.kid, e.nonce) in self.nonces:
            raise Rejected("replay")

    def _queue(self, e, **meta):
        self.entries[e.id], self.meta[e.id] = e, meta
        self.queue.append(e.id)

    def _accept(self, e, **meta):
        self.nonces.add((e.kid, e.nonce))
        self._queue(e, **meta)

    def _prev(self, e, *types):
        p = self.entries.get(e.prev)
        if p is None or p.type not in types:
            raise Rejected(f"{e.type} must follow a registered {' or '.join(types)}")
        return p

    @staticmethod
    def _read(e, openings, need):
        try:
            f = e.read(openings)
        except Exception as x:
            raise Rejected(str(x)) from x
        missing = [n for n in need if n not in f]
        if missing:
            raise Rejected("not disclosed: " + ", ".join(missing))
        return f

    def _verdict(self, e, fields):
        fields = dict(fields, log_by=int(self.clock()) + MERGE)
        w = make_entry(self.key, "W", e.sub, fields, self.clock(), prev=e.id, origin=self.origin, rng=self.rng)
        self._queue(w)
        return w

    # -- entries that set the scene -------------------------------------------
    def register(self, raw, openings=()):
        """T, M, B, C, V and D entries. Returns the entry id."""
        e = _parse(raw)
        self._admit(e)
        if e.type == "T":
            self._accept(e)
        elif e.type == "M":
            f = self._read(e, openings, ["authority", "operator", "answerable", "home_witness"])
            if e.cnf is None:
                raise Rejected("a mandate is signed by its own key")
            if f["authority"] not in ("person", "delegated", "autonomous") or (f["authority"] == "delegated") != bool(f["operator"]):
                raise Rejected("authority malformed")
            self._accept(e, **f)
        elif e.type == "B":
            f = self._read(e, openings, ["key", "method"])
            self._accept(e)
            self.bindings.setdefault(f["key"], []).append((e.iss, f["method"]))
        elif e.type == "C":
            m = self._prev(e, "M")
            f = self._read(e, openings, ["proposal", "decision"])
            if e.kid != m.kid:
                raise Rejected("only the mandate's signer can confirm")
            self._accept(e)
            self.yes[m.id, f["proposal"]] = f["decision"] == "yes"
        elif e.type == "V":
            m = self._prev(e, "M")
            if e.kid != m.kid:
                raise Rejected("only the mandate's signer can revoke")
            self._accept(e)
            self.revoked.setdefault(m.id, int(self.clock()))
        elif e.type == "D":
            self._prev(e, "A")
            self._accept(e)
        else:
            raise Rejected(f"{e.type} is not registered here")
        return e.id

    # -- actions --------------------------------------------------------------
    def check(self, raw, openings, mandate_openings, terms_openings=(), late_response=None):
        """Check an action against the mandate and the terms. Returns the ticket."""
        e = _parse(raw)
        if e.type != "A":
            raise Rejected("not an action")
        late = late_response is not None
        self._admit(e, late)
        if late:
            self._check_outage(e, late_response)
        if any(x.type == "A" and x.sub == e.sub for x in self.entries.values()):
            raise Rejected("exchange already has an action")
        act = self._read(e, openings, ACT)
        proposal = proposal_id(act["proposal_salt"], act)
        mid, _blind = act["mandate_ref"]                 # opened to the witness only
        m = self.entries.get(mid)
        if m is None or m.type != "M":
            raise Rejected("A must follow a registered M")
        info = self.meta[mid]
        if info["home_witness"] != self.origin:
            raise Rejected("not this mandate's home witness")
        if (e.iss != info["operator"]) if info["authority"] == "delegated" else (e.kid != m.kid):
            raise Rejected("signer is not the one the mandate names")
        policy = self._read(m, mandate_openings, ["policy"])["policy"]

        led = self.ledgers.setdefault(mid, {"currency": policy["currency"], "expires": policy["expires"], "held": {}, "spent": {}})
        reasons = check_mandate(policy, act, e.iat, self.committed(mid), self.yes.get((mid, proposal), False), self.revoked.get(mid))
        terms, terms_reasons, carriers = "not stated", [], []
        if e.prev is not None:
            t = self._prev(e, "T")
            offer = self._read(t, terms_openings, ["artefact", "policy"])
            terms_reasons = check_terms(offer, act, e.iat, t.iss)
            carriers = offer["policy"]["carriers"] if t.iss == act["producer"] else []
            terms = "outside" if terms_reasons else "within"
        if not reasons and act["amount"]:
            led["held"][e.id] = (act["amount"], e.iat)
        self.yes.pop((mid, proposal), None)       # a yes is used once
        self._accept(e, mandate=mid, act={k: act[k] for k in ("producer", "amount", "currency", "request_digest")},
                     operator=info["operator"], late=late, carriers=carriers)
        attested = any(iss != info["operator"] for iss, _ in self.bindings.get(m.kid, []))
        return self._verdict(e, {
            "mandate": "outside" if reasons else "within", "terms": terms, "authority": info["authority"],
            "answerable": info["answerable"], "assurance": "attested" if attested else "asserted", "late": late,
            "reasons": reasons + terms_reasons, "ledger_after": self.committed(mid)})

    def _check_outage(self, a, raw_response):
        r = _parse(raw_response[0])
        f = self._read(r, raw_response[1], ["witness_status"])
        if r.type != "R" or r.prev != a.id or not r.signed_by(self._key(r)) or f["witness_status"] != "unavailable" \
                or abs(r.iat - a.iat) > FRESH:
            raise Rejected("late filing needs the producer's signed note of the outage")

    # -- answers and outcomes ---------------------------------------------------
    def respond(self, raw, openings, late=False):
        """A producer's response. Returns a verdict that lists any mismatch."""
        e = _parse(raw)
        a = self.entries.get(e.prev)
        if e.type != "R" or a is None or a.type != "A":
            raise Rejected("R must follow a registered A")
        self._admit(e, late=late and self.meta[a.id].get("late", False))
        meta = self.meta[a.id]
        f = self._read(e, openings, ["request_digest", "status", "amount", "currency", "carrier"])
        if e.iss != meta["act"]["producer"]:
            raise Rejected("signer is not the producer")
        if "response" in meta:
            raise Rejected("action already has a response")
        flags = []
        if f["request_digest"] != meta["act"]["request_digest"]:
            flags.append("request differs")
        if f["status"] == "accepted" and (f["amount"], f["currency"]) != (meta["act"]["amount"], meta["act"]["currency"]):
            flags.append("amount differs")
        led = self.ledgers[meta["mandate"]]
        if f["status"] == "refused":
            led["held"].pop(a.id, None)                  # nothing happened, so nothing is committed
        self._accept(e)
        meta["response"] = f
        return self._verdict(e, {"flags": flags, "ledger_after": self.committed(meta["mandate"])})

    def settle(self, raw, openings):
        """An outcome from the carrier the producer named, or from the producer itself."""
        e = _parse(raw)
        self._admit(e)
        a = self._prev(e, "A")
        meta = self.meta[a.id]
        f = self._read(e, openings, ["status", "amount", "currency"])
        if type(f["amount"]) is not int or f["amount"] < 0:
            raise Rejected("amount malformed")
        r = meta.get("response")
        if e.iss not in {meta["act"]["producer"], *meta["carriers"], (r or {}).get("carrier")}:
            raise Rejected("signer is not a carrier the producer named")
        led, flags = self.ledgers[meta["mandate"]], []
        same = f["currency"] == led["currency"]
        if f["status"] in ("settled", "refunded") and f["amount"] and not same:
            flags.append("currency differs")
        elif f["status"] == "settled":
            held = led["held"].pop(a.id, None)
            led["spent"][a.id] = led["spent"].get(a.id, 0) + f["amount"]
            if not r or r["status"] != "accepted":
                flags.append("settled without an accepted response")
            if led["spent"][a.id] > (r or meta["act"])["amount"]:
                flags.append("more settled than accepted")
            if held is None and led["spent"][a.id] > 0:
                flags.append("settled without a reservation")
        elif f["status"] == "refunded":
            if f["amount"] > led["spent"].get(a.id, 0):
                raise Rejected("refund is larger than what was settled")
            led["spent"][a.id] -= f["amount"]
        elif f["status"] == "failed":
            led["held"].pop(a.id, None)
        elif f["status"] != "delivered":
            raise Rejected("unknown status")
        self._accept(e)
        meta.setdefault("outcomes", []).append(f)
        return self._verdict(e, {"flags": flags, "ledger_after": self.committed(meta["mandate"])})

    def report_unregistered(self, raw_action, raw_response):
        """A producer reports an action whose agent never registered it."""
        a, r = _parse(raw_action), _parse(raw_response)
        if a.id in self.entries:
            raise Rejected("action is registered")
        if a.type != "A" or r.type != "R" or r.prev != a.id or not a.signed_by(self._key(a)):
            raise Rejected("report does not match")
        self._admit(r)
        self._accept(r)
        return self._verdict(r, {"flags": ["action not registered"], "agent": a.iss})

    # -- ledger -----------------------------------------------------------------
    def committed(self, mid):
        led = self.ledgers[mid]
        return sum(a for a, _ in led["held"].values()) + sum(led["spent"].values())

    def sweep(self):
        now = self.clock()
        for mid in list(self.ledgers):
            led = self.ledgers[mid]
            led["held"] = {k: v for k, v in led["held"].items() if now - v[1] <= HOLD}
            if now > led["expires"] + KEEP:
                del self.ledgers[mid]

    # -- log --------------------------------------------------------------------
    def publish(self):
        """Merge queued entries, then have the co-signers sign the new checkpoint."""
        for i in self.queue:
            self.index[i] = self.log.append(self.entries[i].raw)
        self.queue = []
        at, size, root = int(self.clock()), len(self.log), self.log.root()
        sigs = [c.sign(self.origin, size, root, self.log.consistency(c.size), at) for c in self.cosigners]
        self.checkpoint = {"log": self.origin, "size": size, "root": root, "at": at, "cosignatures": sigs}
        return self.checkpoint

    def receipt(self, entry_id):
        """The inclusion receipt, or None while the entry waits to be merged."""
        if entry_id not in self.entries:
            raise KeyError(entry_id)
        i = self.index.get(entry_id)
        return None if i is None else make_receipt(self.key, self.log, i)


def _parse(raw):
    try:
        return Entry(raw)
    except ValueError as e:
        raise Rejected(str(e)) from e


def verify_logged(entry_raw, receipt, checkpoint, witness_pub, cosigner_pubs, need=2):
    """What a dispute checks: the entry is in the log, under a checkpoint that
    at least `need` independent organisations co-signed."""
    got = check_receipt(witness_pub, receipt, entry_raw)
    if got is None or got != (checkpoint["size"], checkpoint["root"]):
        return False
    body = cbor2.dumps([checkpoint["log"], checkpoint["size"], checkpoint["root"], checkpoint["at"]])
    good = set()
    for sig in checkpoint["cosignatures"]:
        payload = parse1(sig)[3]
        for pub in cosigner_pubs:
            if payload == body and verify1(pub, sig):
                good.add(pub)
    return len(good) >= need
