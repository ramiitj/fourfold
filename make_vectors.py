# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Writes vectors/vectors.json: fixed bytes that any implementation can check itself against."""
import json

from fourfold.cose import Key
from fourfold.entries import make_entry
from world import SEEN, World

H = lambda b: b.hex()


def build():
    w = World("fourfold vectors 0.1")
    c = w.consumer(vouch=False, limit=60000, ask_above=20000, purposes=["travel"], data=["name"])
    t = w.offer("fare:HYD-DEL", [{"class": "buy", "purposes": ["travel"], "price": None, "currency": "INR"}], carriers=[w.carrier.origin])
    small = w.exchange(c, "fare:HYD-DEL", amount=18500, terms=t, purpose="travel", data=["name"], carrier=w.carrier)
    big = w.exchange(c, "fare:HYD-DEL", amount=40000, terms=t, purpose="travel")
    yes = w.exchange(c, "fare:HYD-DEL", amount=40000, terms=t, purpose="travel", yes=True, carrier=w.carrier)
    train = w.exchange(c, "fare:HYD-DEL", amount=100, terms=t, purpose="train")
    cp = w.witness.publish()
    keys = {H(k.kid): H(k.pub) for k in (w.witness.key, w.operator.key, w.producer.key, w.carrier.key, w.attester.key)}

    def entry(name, e, ok=True, raw=None, openings=None):
        return {"name": name, "check": "entry", "expect": ok, "entry": H(raw or e.raw), "openings": [H(o) for o in (e.reveal() if openings is None else openings)]}

    def logged(name, e, ok=True, receipt=None, checkpoint=cp):
        return {"name": name, "check": "logged", "expect": ok, "entry": H(e.raw), "receipt": H(receipt or w.witness.receipt(e.id)),
                "checkpoint": {"log": checkpoint["log"], "size": checkpoint["size"], "root": H(checkpoint["root"]), "at": checkpoint["at"],
                               "cosignatures": [H(x) for x in checkpoint["cosignatures"]]}}

    def verdict(name, x, used, confirmed):
        return {"name": name, "check": "verdict", "action": H(x["action"].raw), "action_openings": [H(o) for o in x["action"].reveal()],
                "policy": H(c.mandate.openings["policy"]), "terms": H(t.raw), "terms_openings": [H(o) for o in t.reveal("artefact", "policy")],
                "used_before": used, "confirmed": confirmed,
                "expect": {k: x["ticket"].value(k) for k in ("mandate", "terms", "reasons")}}

    out = [entry("terms", t), entry("mandate", c.mandate)]
    out += [entry(k, small[k]) for k in ("action", "ticket", "response", "outcome")]
    out.append(entry("ticket with only the fields a producer sees", small["ticket"], openings=small["ticket"].reveal(*SEEN)))
    flip = bytearray(small["action"].raw)
    flip[-1] ^= 1
    out.append(entry("action with one bit of the signature changed", small["action"], False, bytes(flip)))
    out.append(entry("response with another entry's opening", small["response"], False, openings=small["outcome"].reveal("status")))
    stranger = make_entry(Key(w.rng(32)), "T", "x", {"artefact": 1}, w.clock(), origin=w.producer.origin, rng=w.rng)
    out.append(entry("terms signed with a key the origin never published", stranger, False))
    out += [logged(f"{k} is in the log", yes[k]) for k in ("action", "ticket", "response", "outcome")]
    out.append(logged("receipt for a different entry", yes["action"], False, w.witness.receipt(yes["ticket"].id)))
    out.append(logged("only one co-signature", yes["action"], False, checkpoint=dict(cp, cosignatures=cp["cosignatures"][:1])))
    out.append(logged("the same co-signature twice", yes["action"], False, checkpoint=dict(cp, cosignatures=cp["cosignatures"][:1] * 2)))
    out += [verdict("18,500 is inside", small, 0, False), verdict("40,000 more needs a yes", big, 18500, False),
            verdict("40,000 more with a yes", yes, 18500, True), verdict("training was never offered", train, 58500, False)]
    return {"draft": "0.1", "note": "Keys and salts are generated from a fixed seed. Do not reuse them.", "published_keys": keys,
            "witness": H(w.witness.key.pub), "cosigners": [H(k.key.pub) for k in w.cosigners], "vectors": out}


if __name__ == "__main__":
    v = build()
    with open("vectors/vectors.json", "w") as f:
        json.dump(v, f, indent=1, ensure_ascii=False)
    print(len(v["vectors"]), "vectors written")
