# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Builds a small world with every player in it, on a clock the tests control."""
import hashlib
import hmac

from fourfold.cose import Key
from fourfold.players import Attester, Carrier, Consumer, Operator, Producer
from fourfold.webauthn import SoftPasskey, challenge
from fourfold.witness import Cosigner, Directory, Witness

START = 1798329600                          # 2026-12-27 00:00 UTC
SEEN = ("mandate", "terms", "authority", "answerable", "assurance", "late")   # what a producer is shown of a ticket
HIDDEN_FROM_PRODUCER = ("mandate_ref", "proposal_salt")


class Seeded:
    """Repeatable bytes, so the test vectors come out the same every run. Never use this for real keys."""

    def __init__(self, seed):
        self.seed, self.n = seed.encode(), 0

    def __call__(self, size):
        out = b""
        while len(out) < size:
            self.n += 1
            out += hmac.new(self.seed, self.n.to_bytes(8, "big"), hashlib.sha256).digest()
        return out[:size]


class Clock:
    def __init__(self):
        self.now = START

    def __call__(self):
        return self.now

    def skip(self, **k):
        self.now += k.get("s", 0) + 60 * k.get("m", 0) + 3600 * k.get("h", 0) + 86400 * k.get("d", 0)


class World:
    def __init__(self, seed="world", gate=None):
        self.rng, self.clock, self.dir = Seeded(seed), Clock(), Directory()
        k = lambda: Key(self.rng(32))
        base = (self.dir, self.clock)
        self.cosigners = [Cosigner("cosigner-a", k()), Cosigner("cosigner-b", k())]
        self.witness = Witness("https://witness.example", *base, k(), self.cosigners, self.rng)
        self.operator = Operator("https://agent.example", *base, k(), self.rng)
        self.carrier = Carrier("https://pay.example", *base, k(), self.rng)
        self.attester = Attester("https://wallet.example", *base, k(), self.rng)
        self.producer = self.new_producer("https://studio.example", gate)
        self.k = k

    def new_producer(self, origin, gate=None):
        return Producer(origin, self.dir, self.clock, Key(self.rng(32)), self.rng, gate=gate,
                        trusted={self.witness.origin: self.witness.key.pub})

    def consumer(self, authority="delegated", vouch=False, answerable="self", home=None, **policy):
        c = Consumer(self.dir, self.clock, authority, self.operator if authority == "delegated" else None, answerable, self.rng, self.k())
        m = c.write_mandate(home or self.witness.origin, **policy)
        self.witness.register(m.raw, m.reveal("authority", "operator", "answerable", "home_witness"))
        if vouch:
            self.vouch(c)
        return c

    def vouch(self, c, method=None):
        if (method or ("host" if c.authority == "autonomous" else "passkey")) == "host":
            b = self.attester.vouch(c.mandate, method="host")
        else:
            pk = SoftPasskey("wallet.example")
            b = self.attester.vouch(c.mandate, pk.pub, pk.approve(challenge(c.mandate.id), self.attester.origin))
        self.witness.register(b.raw, b.reveal())
        return b

    def offer(self, artefact, grants, producer=None, **k):
        t = (producer or self.producer).offer(artefact, grants, **k)
        self.witness.register(t.raw)
        return t

    def check(self, c, a, t=None, **k):
        return self.witness.check(a.raw, a.reveal(), c.mandate.reveal("policy"), t.reveal("artefact", "policy") if t else (), **k)

    def exchange(self, c, artefact, cls="buy", amount=0, terms=None, producer=None, yes=False, body=b"{}", delivered=None,
                 carrier=None, settle=None, **p):
        """One whole exchange. Returns a dict with everything that was signed and what it said."""
        producer = producer or self.producer
        pr = c.propose(cls, producer.origin, artefact, amount, body=body, **p)
        if yes:
            y = c.confirm(pr)
            self.witness.register(y.raw, y.reveal())
        a = c.act(pr, terms)
        w = self.check(c, a, terms)
        shown = a.reveal(*[n for n in a.openings if n not in HIDDEN_FROM_PRODUCER])
        d = producer.decide(a, shown, w, w.reveal(*SEEN))
        r = producer.respond(a, shown, d, body, delivered if d[0] == "accepted" else None, carrier and carrier.origin)
        rv = self.witness.respond(r.raw, r.reveal())
        out = {"action": a, "ticket": w, "decision": d, "response": r, "response_verdict": rv}
        if d[0] == "accepted" and carrier:
            o = carrier.outcome(a, settle or ("settled" if amount else "delivered"), amount)
            out["outcome"], out["outcome_verdict"] = o, self.witness.settle(o.raw, o.reveal())
        return out


def opened(e):
    return {n: e.value(n) for n in e.openings}
