# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Runs every Fourfold test and writes results.json and results.md.

  python run_tests.py            all tests
  python run_tests.py FF-07      one test
"""
import json
import platform
import random
import sys
import threading
import time
import urllib.error
import urllib.request

import cbor2

from fourfold.cose import Key, b64u, parse1, sha256, unb64u, verify1, verify_raw
from fourfold.dispute import presume
from fourfold.entries import Entry, make_entry
from fourfold.httpsig import verify_request
from fourfold.merkle import Log, check_receipt, consistent, leaf_hash, root_from_inclusion
from fourfold.server import make_server
from fourfold.webauthn import SoftPasskey, challenge, verify_assertion
from fourfold.witness import Rejected, Unavailable, Witness, verify_logged
from world import SEEN, World, opened

TESTS = []


def test(tid, group, title):
    return lambda fn: TESTS.append((tid, group, title, fn)) or fn


def rejects(fn, *a, why="", **k):
    try:
        fn(*a, **k)
    except Rejected as e:
        assert why in str(e), f"rejected for another reason: {e}"
        return str(e)
    raise AssertionError("was accepted")


def eq(got, want):
    assert got == want, f"got {got!r}, expected {want!r}"


FREE = [{"class": "access", "purposes": ["display"], "price": 0, "currency": "INR"}]


def sale(price, purposes=("display",)):
    return [{"class": "buy", "purposes": list(purposes), "price": price, "currency": "INR"}]


# ---- 1. Use cases ------------------------------------------------------------
U = "Use cases"


@test("UC-01", U, "A person buys an illustration from its maker")
def _():
    w = World()
    c = w.consumer("person", vouch=True, limit=5000, ask_above=5000)
    t = w.offer("art:monsoon", sale(1200), content=b"PNG", carriers=[w.carrier.origin])
    x = w.exchange(c, "art:monsoon", amount=1200, terms=t, delivered=b"PNG", carrier=w.carrier)
    v = opened(x["ticket"])
    eq((v["authority"], v["mandate"], v["terms"], x["decision"][0], x["outcome"].value("status")), ("person", "within", "within", "accepted", "settled"))
    eq(x["response"].value("delivered_digest"), t.value("artefact")["digest"])
    return "within, accepted, settled; file matches the offer"


@test("UC-02", U, "A person's agent books a flight, and asks before going over")
def _():
    w = World()
    c = w.consumer(vouch=True, limit=60000, ask_above=20000, purposes=["travel"])
    t = w.offer("fare:HYD-DEL", sale(None, ["travel"]), carriers=[w.carrier.origin])
    a = w.exchange(c, "fare:HYD-DEL", amount=48000, terms=t, purpose="travel")
    b = w.exchange(c, "fare:HYD-DEL", amount=48000, terms=t, purpose="travel", yes=True, carrier=w.carrier)
    eq((a["decision"][0], b["decision"][0]), ("refused", "accepted"))
    return f"without a yes: refused ({a['ticket'].value('reasons')[0]}); with a yes: accepted and settled"


@test("UC-03", U, "An agent with no human owner buys weather data")
def _():
    w = World(gate={"*": {"ticket": True, "accept": ["person", "delegated", "autonomous"], "assurance": "attested", "if_down": "refuse"}})
    c = w.consumer("autonomous", vouch=True, answerable="https://wallet.example", limit=500, ask_above=500)
    t = w.offer("api:weather", sale(5), carriers=[w.carrier.origin])
    x = w.exchange(c, "api:weather", amount=50, units=10, terms=t, carrier=w.carrier)
    v = opened(x["ticket"])
    eq((v["authority"], v["assurance"], x["decision"][0], x["outcome"].value("status")), ("autonomous", "attested", "accepted", "settled"))
    return f"accepted; the host {v['answerable']} answers for it"


@test("UC-04", U, "A news site allows quoting but not training")
def _():
    w = World()
    c = w.consumer(classes=["access"], purposes=[])
    t = w.offer("article:42", [{"class": "access", "purposes": ["display", "quote"], "price": 0, "currency": "INR"}], conditions=["credit the author"])
    ok = w.exchange(c, "article:42", "access", terms=t, purpose="quote")
    no = w.exchange(c, "article:42", "access", terms=t, purpose="train")
    eq((ok["decision"][0], no["decision"][0], no["ticket"].value("reasons")), ("accepted", "refused", ["use not offered"]))
    return "quote: accepted; train: refused, use not offered"


@test("UC-05", U, "A lab licenses a dataset for training")
def _():
    w = World()
    c = w.consumer(classes=["buy"], limit=90000, ask_above=90000, purposes=["train"])
    t = w.offer("data:speech-te", sale(75000, ["train"]), content=b"corpus", carriers=[w.carrier.origin])
    x = w.exchange(c, "data:speech-te", amount=75000, purpose="train", terms=t, delivered=b"corpus", carrier=w.carrier)
    eq((x["ticket"].value("terms"), x["outcome"].value("status")), ("within", "settled"))
    return "training use bought on the maker's terms"


@test("UC-06", U, "A consumer remixes a song and becomes a producer")
def _():
    w = World()
    remixer = w.new_producer("https://remixer.example")
    c = w.consumer("person", vouch=True, classes=["buy"], limit=1000, ask_above=1000, purposes=["remix"])
    t = w.offer("song:original", sale(300, ["remix"]), content=b"stems", carriers=[w.carrier.origin])
    x = w.exchange(c, "song:original", amount=300, purpose="remix", terms=t, delivered=b"stems", carrier=w.carrier)
    t2 = w.offer("song:remix", sale(100), producer=remixer, content=b"remix", derived_from=[["song:original", t.id, x["action"].id]])
    src = t2.value("derived_from")[0]
    assert src[1] in w.witness.entries and src[2] in w.witness.entries
    return "the remix's terms point to the original and to the licence that allowed it"


@test("UC-07", U, "A person is the producer: their own location data")
def _():
    w = World()
    me = w.new_producer("https://asha.example", {"*": {"ticket": True, "accept": ["delegated"], "assurance": "asserted", "if_down": "refuse"}})
    c = w.consumer(classes=["access"])
    t = w.offer("data:asha-location", [{"class": "access", "purposes": ["delivery"], "price": 0, "currency": "INR"}], producer=me, days=1)
    ok = w.exchange(c, "data:asha-location", "access", purpose="delivery", terms=t, producer=me)
    ads = w.exchange(c, "data:asha-location", "access", purpose="advertising", terms=t, producer=me)
    w.clock.skip(d=2)
    late = w.exchange(c, "data:asha-location", "access", purpose="delivery", terms=t, producer=me)
    eq((ok["decision"][0], ads["decision"][0], late["ticket"].value("reasons")), ("accepted", "refused", ["terms expired"]))
    return "delivery: accepted; advertising: refused; after a day: refused"


@test("UC-08", U, "One agent hires another to review code")
def _():
    w = World()
    c = w.consumer(classes=["hire"], limit=2000, ask_above=2000)
    t = w.offer("service:code-review", [{"class": "hire", "purposes": ["*"], "price": 800, "currency": "INR"}], carriers=[w.carrier.origin])
    x = w.exchange(c, "service:code-review", "hire", amount=800, terms=t, delivered=b"review", carrier=w.carrier)
    eq((x["decision"][0], x["outcome"].value("status")), ("accepted", "settled"))
    return "hired, delivered, settled"


@test("UC-09", U, "A coding agent installs a package, and it is not the one published")
def _():
    w = World()
    c = w.consumer(classes=["access"], purposes=["install"])
    t = w.offer("pkg:leftpad@2.0", [{"class": "access", "purposes": ["install"], "price": 0, "currency": "INR"}], content=b"good")
    x = w.exchange(c, "pkg:leftpad@2.0", "access", purpose="install", terms=t, delivered=b"tampered")
    p = presume(opened(x["ticket"]), opened(x["response"]), offered_digest=t.value("artefact")["digest"])
    eq(p, [("producer", "delivered something other than what was offered")])
    return "swap found from the two digests; points to the producer"


@test("UC-10", U, "A free public form: only the data the person allowed")
def _():
    w = World()
    c = w.consumer(classes=["submit"], data=["name", "address"])
    ok = w.exchange(c, "form:ration-card", "submit", data=["name", "address"])
    no = w.exchange(c, "form:ration-card", "submit", data=["name", "health"])
    eq((ok["decision"][0], ok["ticket"].value("terms"), no["ticket"].value("reasons")), ("accepted", "not stated", ["data not allowed"]))
    return "name and address: accepted; health: refused. No terms and no money needed"


# ---- 2. Core rules -------------------------------------------
I = "Core rules"


def simple(gate=None, **p):
    w = World(gate=gate)
    p = {"limit": 60000, "ask_above": 20000} | p
    c = w.consumer(**p)
    t = w.offer("x", sale(None), carriers=[w.carrier.origin])
    return w, c, t


@test("FF-01", I, "Four entries share one exchange and all are accepted")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=18500, terms=t, carrier=w.carrier)
    eq(len({x[k].sub for k in ("action", "ticket", "response", "outcome")}), 1)
    a = make_entry(w.operator.key, "A", x["action"].sub, {k: x["action"].value(k) for k in x["action"].openings}, w.clock(), t.id, w.operator.origin)
    why = rejects(w.check, c, a, t, why="already has an action")
    return f"one exchange id on all four; second action on it rejected: {why}"


@test("FF-02", I, "People, carriers and adjudicators all have verifiable keys")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=100, terms=t, carrier=w.carrier)
    court = w.carrier.__class__("https://ombuds.example", w.dir, w.clock)
    d = court.make("D", x["action"].sub, {"finding": "for the consumer"}, x["action"].id)
    w.witness.register(d.raw)
    kinds = sorted(e.type for e in w.witness.entries.values())
    m = c.mandate
    assert m.iss.startswith("urn:ietf:params:oauth:jwk-thumbprint") and m.cnf == c.key.pub
    return "accepted entry types: " + " ".join(sorted(set(kinds)))


@test("FF-03", I, "Late filing works for three hours, not for two days, and needs the producer's note")
def _():
    gate = {"*": {"ticket": True, "accept": ["delegated"], "assurance": "asserted", "if_down": "proceed"}}

    def outage(**skip):
        w, c, t = simple(gate)
        a = c.act(c.propose("buy", w.producer.origin, "x", 48000), t)
        w.witness.up = False
        try:
            w.check(c, a, t)
            raise AssertionError("witness answered")
        except Unavailable:
            pass
        r = w.producer.respond(a, a.reveal(), w.producer.decide(a, a.reveal(), down=True))
        w.clock.skip(**skip)
        w.witness.up = True
        return w, c, t, a, r
    w, c, t, a, r = outage(h=3)
    rejects(w.check, c, a, t, why="time window")
    rejects(w.check, c, a, t, late_response=(r.raw, []), why="not disclosed")
    v = w.check(c, a, t, late_response=(r.raw, r.reveal("witness_status")))
    w.witness.respond(r.raw, r.reveal(), late=True)
    eq((v.value("late"), v.value("mandate"), v.value("reasons")), (True, "outside", ["needed a yes first"]))
    w, c, t, a, r = outage(d=2)
    rejects(w.check, c, a, t, late_response=(r.raw, r.reveal("witness_status")), why="time window")
    return "after 3 h: filed, marked late and outside; after 2 days: rejected"


@test("FF-04", I, "A yes lifts the ask-first line, never the limit")
def _():
    w, c, t = simple()
    r = [w.exchange(c, "x", amount=n, yes=y, terms=t)["ticket"].value("reasons") for n, y in ((48000, False), (70000, True))]
    ok = w.exchange(c, "x", amount=48000, yes=True, terms=t)["ticket"].value("mandate")
    eq((r, ok), ([["needed a yes first"], ["over the limit"]], "within"))
    return "48,000 no yes: outside; 48,000 with yes: within; 70,000 with yes: outside"


@test("FF-05", I, "Two small purchases cannot slip past the line together")
def _():
    w, c, t = simple()
    v = [opened(w.exchange(c, "x", amount=12000, terms=t)["ticket"]) for _ in range(2)]
    eq([(x["mandate"], x["ledger_after"]) for x in v], [("within", 12000), ("outside", 12000)])
    return "first within (12,000 used); second outside"


@test("FF-06", I, "The producer never learns the mandate, the budget or the reasons")
def _():
    w, c, t = simple()
    p2 = w.new_producer("https://other.example")
    t2 = w.offer("y", sale(None), producer=p2)
    a, b = w.exchange(c, "x", amount=10, terms=t), w.exchange(c, "y", amount=10, terms=t2, producer=p2)
    for x in (a, b):
        seen = x["action"].raw + x["ticket"].raw + b"".join(x["ticket"].reveal(*SEEN)) + b"".join(
            v for k, v in x["action"].openings.items() if k not in ("mandate_ref", "proposal_salt"))
        assert c.mandate.id not in seen and c.key.kid not in seen and c.key.pub not in seen
        assert "ledger_after" not in x["ticket"].read(x["ticket"].reveal(*SEEN))
    ca, cb = (cbor2.loads(x["action"].payload)["mandate_ref"] for x in (a, b))
    assert ca != cb
    return "two producers, same mandate: nothing in what they hold links the two"


@test("FF-07", I, "A ticket comes at once; the co-signed receipt follows")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=100, terms=t)
    eq((x["decision"][0], w.witness.receipt(x["action"].id)), ("accepted", None))
    assert x["ticket"].value("log_by") - w.clock() == 600
    w.clock.skip(m=9)
    cp = w.witness.publish()
    pubs = [k.key.pub for k in w.cosigners]
    for k in ("action", "ticket", "response"):
        assert verify_logged(x[k].raw, w.witness.receipt(x[k].id), cp, w.witness.key.pub, pubs)
    one = dict(cp, cosignatures=cp["cosignatures"][:1])
    twice = dict(cp, cosignatures=cp["cosignatures"][:1] * 2)
    for bad in (one, twice):
        assert not verify_logged(x["action"].raw, w.witness.receipt(x["action"].id), bad, w.witness.key.pub, pubs)
    return "gate opened on the ticket; receipt verified 9 min later; one co-signature, or one used twice, is not enough"


@test("FF-08", I, "A refusal, a failure, a refund and a silence all give the budget back")
def _():
    led = lambda w, c: w.witness.committed(c.mandate.id)
    w, c, t = simple({"*": {"ticket": True, "accept": ["delegated"], "assurance": "attested", "if_down": "refuse"}})
    w.exchange(c, "x", amount=9000, terms=t)
    after = [led(w, c)]
    w, c, t = simple()
    w.exchange(c, "x", amount=9000, terms=t, carrier=w.carrier, settle="failed")
    after.append(led(w, c))
    x = w.exchange(c, "x", amount=9000, terms=t, carrier=w.carrier)
    eq(led(w, c), 9000)
    o = w.carrier.outcome(x["action"], "refunded", 4000)
    w.witness.settle(o.raw, o.reveal())
    eq(led(w, c), 5000)
    big = w.carrier.outcome(x["action"], "refunded", 6000)
    rejects(w.witness.settle, big.raw, big.reveal(), why="larger than")
    o = w.carrier.outcome(x["action"], "refunded", 5000)
    w.witness.settle(o.raw, o.reveal())
    after.append(led(w, c))
    w.exchange(c, "x", amount=9000, terms=t)
    w.clock.skip(d=8)
    w.witness.sweep()
    after.append(led(w, c))
    eq(after, [0, 0, 0, 0])
    return "budget back to 0 in all four; a refund above what was paid is rejected"


@test("FF-09", I, "Amounts are compared across the action, the response and the outcome")
def _():
    w, c, t = simple()
    a = c.act(c.propose("buy", w.producer.origin, "x", 500), t)
    v = w.check(c, a, t)
    d = w.producer.decide(a, a.reveal(), v, v.reveal(*SEEN))
    r = w.producer.respond(a, a.reveal(), d, b"changed", amount=700, carrier=w.carrier.origin)
    f1 = w.witness.respond(r.raw, r.reveal()).value("flags")
    o = w.carrier.outcome(a, "settled", 900)
    v2 = w.witness.settle(o.raw, o.reveal())
    eq((f1, v2.value("flags"), v2.value("ledger_after")), (["request differs", "amount differs"], ["more settled than accepted"], 900))
    eq(presume(opened(v), opened(r), opened(o)), [("carrier", "settled more than was accepted")])
    return "asked 500, accepted 700, settled 900: every step flagged"


@test("FF-10", I, "Only a carrier the producer named can report an outcome")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=9000, terms=t)
    o = w.operator.make("O", x["action"].sub, {"status": "failed", "amount": 0, "currency": "INR"}, x["action"].id)
    why = rejects(w.witness.settle, o.raw, o.reveal(), why="not a carrier")
    eq(w.witness.committed(c.mandate.id), 9000)
    return f"agent's fake 'failed' rejected ({why}); budget unchanged"


@test("FF-11", I, "The full policy must be shown, unaltered")
def _():
    w, c, t = simple()
    a = c.act(c.propose("buy", w.producer.origin, "x", 48000), t)
    rejects(w.witness.check, a.raw, a.reveal(), [], t.reveal("artefact", "policy"), why="not disclosed")
    salt, n, pol = cbor2.loads(c.mandate.openings["policy"])
    fake = cbor2.dumps([salt, n, dict(pol, ask_above=99999)])
    return rejects(w.witness.check, a.raw, a.reveal(), [fake], t.reveal("artefact", "policy"), why="does not match")


@test("FF-12", I, "A mandate key vouched for only by the agent's own operator stays 'asserted'")
def _():
    w, c, t = simple({"*": {"ticket": True, "accept": ["delegated"], "assurance": "attested", "if_down": "refuse"}})
    own = w.operator.make("B", "binding", {"key": c.key.kid, "method": "passkey"})
    w.witness.register(own.raw, own.reveal())
    a = w.exchange(c, "x", amount=100, terms=t)
    w.vouch(c)
    b = w.exchange(c, "x", amount=100, terms=t)
    eq([(x["ticket"].value("assurance"), x["decision"][0]) for x in (a, b)], [("asserted", "refused"), ("attested", "accepted")])
    return "operator's own word: asserted, refused; independent passkey check: attested, accepted"


@test("FF-13", I, "A passkey approval is tied to one mandate, one screen and a verified person")
def _():
    pk, other = SoftPasskey("wallet.example"), SoftPasskey("wallet.example")
    c, o = challenge(b"m1"), "https://wallet.example"
    good = pk.approve(c, o)
    assert verify_assertion(pk.pub, good, c, "wallet.example", o)
    bad = [verify_assertion(pk.pub, good, challenge(b"m2"), "wallet.example", o), verify_assertion(pk.pub, good, c, "evil.example", o),
           verify_assertion(pk.pub, pk.approve(c, "https://evil.example"), c, "wallet.example", o),
           verify_assertion(pk.pub, pk.approve(c, o, verified=False), c, "wallet.example", o), verify_assertion(other.pub, good, c, "wallet.example", o)]
    eq(bad, [False] * 5)
    return "valid approval passes; five altered ones fail"


@test("FF-14", I, "Revoking a mandate stops the next action")
def _():
    w, c, t = simple()
    a = w.exchange(c, "x", amount=10, terms=t)["ticket"].value("mandate")
    fake = w.operator.make("V", "mandate", {}, c.mandate.id)
    rejects(w.witness.register, fake.raw, why="only the mandate's signer")
    v = c.revoke()
    w.witness.register(v.raw)
    b = w.exchange(c, "x", amount=10, terms=t)
    eq((a, b["ticket"].value("reasons"), b["decision"][0]), ("within", ["mandate revoked"], "refused"))
    return "before: within; after: outside, refused; the operator cannot revoke for the person"


@test("FF-15", I, "An agent that skips the witness is reported by the producer")
def _():
    w, c, t = simple({"*": {"ticket": False}})
    a = c.act(c.propose("buy", w.producer.origin, "x", 30000), t)
    r = w.producer.respond(a, a.reveal(), w.producer.decide(a, a.reveal()))
    v = w.witness.report_unregistered(a.raw, r.raw)
    eq((v.value("flags"), v.value("agent")), (["action not registered"], "https://agent.example"))
    return "logged as 'action not registered' against https://agent.example"


@test("FF-16", I, "Every entry is a valid SCITT signed statement")
def _():
    w, c, t = simple()
    w.exchange(c, "x", amount=100, terms=t, carrier=w.carrier, yes=True)
    n = 0
    for e in w.witness.entries.values():
        _, h, u, _, _ = parse1(e.raw)
        assert cbor2.loads(e.raw).tag == 18 and u == {} and isinstance(h[4], bytes)
        assert isinstance(h[15][1], str) and isinstance(h[15][2], str)
        n += 1
    return f"{n} entries: COSE_Sign1, kid, issuer and subject in the protected header, empty unprotected header"


@test("FF-17", I, "A yes for one purchase cannot be used for another")
def _():
    w, c, t = simple()
    p = c.propose("buy", w.producer.origin, "x", 25000)
    y = c.confirm(p)
    w.witness.register(y.raw, y.reveal())
    a = c.act(dict(p, amount=48000), t)
    first = w.check(c, a, t).value("reasons")
    good = w.check(c, c.act(p, t), t).value("mandate")
    again = w.check(c, c.act(p, t), t).value("mandate")
    eq((first, good, again), (["needed a yes first"], "within", "outside"))
    return "same yes at a higher price: outside; for the real one: within; used twice: outside"


@test("FF-18", I, "Every rule in a mandate is enforced on its own")
def _():
    w = World()
    p2 = w.new_producer("https://other.example")
    c = w.consumer(classes=["buy", "submit"], producers=[w.producer.origin], purposes=["travel"], limit=100, ask_above=100,
                   ask_first=["submit"], data=["name"], expires=int(w.clock()) + 60)
    ok = dict(cls="buy", purpose="travel", amount=10)
    cases = [({}, []), ({"cls": "access"}, ["class not allowed"]), ({"producer": p2}, ["producer not allowed"]),
             ({"purpose": "resale"}, ["purpose not allowed"]), ({"data": ["health"]}, ["data not allowed"]),
             ({"currency": "USD"}, ["currency not allowed"]), ({"cls": "submit", "amount": 0}, ["needed a yes first"])]
    for change, want in cases:
        eq(w.exchange(c, "x", **(ok | change))["ticket"].value("reasons"), want)
    w.clock.skip(s=61)
    eq(w.exchange(c, "x", **ok)["ticket"].value("reasons"), ["mandate expired"])
    return "class, producer, purpose, data, currency, ask-first and expiry: each stops an action by itself"


# ---- 3. Attacks -------------------------------------------------------------------
X = "Attacks"


@test("AT-01", X, "Change any single byte of a signed entry")
def _():
    w, c, t = simple()
    n = 0
    for e in (c.mandate, t, w.exchange(c, "x", amount=10, terms=t)["ticket"]):
        pub = {c.mandate.id: c.key.pub, t.id: w.producer.key.pub}.get(e.id, w.witness.key.pub)
        for i in range(len(e.raw)):
            b = bytearray(e.raw)
            b[i] ^= 1
            try:
                ok = verify1(pub, bytes(b))
            except (ValueError, TypeError):
                ok = False
            assert not ok, f"byte {i} accepted"
            n += 1
    return f"{n} altered entries, 0 accepted"


@test("AT-02", X, "Replay an entry")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=100, terms=t, carrier=w.carrier)
    for fn, e, extra in ((w.witness.settle, x["outcome"], ()), (w.witness.register, t, ())):
        rejects(fn, e.raw, e.reveal(), *extra, why="replay")
    rejects(w.check, c, x["action"], t, why="replay")
    d = w.producer.decide(x["action"], x["action"].reveal(), x["ticket"], x["ticket"].reveal(*SEEN))
    eq(d[2], "ticket is stale or already used")
    return "action, terms, outcome and ticket: each works once"


@test("AT-03", X, "Use a key its origin never published, or has retired")
def _():
    w, c, t = simple()
    e = make_entry(Key(), "T", "z", {"artefact": 1}, w.clock(), origin=w.producer.origin)
    a = rejects(w.witness.register, e.raw, why="not published")
    w.dir.retire(w.producer.origin, w.producer.key.kid, w.clock() + 10)
    w.clock.skip(m=1)
    e = w.producer.offer("z", FREE)
    b = rejects(w.witness.register, e.raw, why="retired")
    return f"{a}; {b}"


@test("AT-04", X, "Delete a key to disown an old answer")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=100, terms=t)
    w.dir.withdraw(w.producer.origin, w.producer.key.kid)
    seen = [e for e in w.witness.entries.values() if e.type == "K" and e.sub == w.producer.origin][0]
    assert x["response"].signed_by(seen.value("pub"))
    return "the logged key sighting still proves who signed"


@test("AT-05", X, "Show two people two different logs")
def _():
    w, c, t = simple()
    w.exchange(c, "x", amount=100, terms=t)
    w.witness.publish()
    w.exchange(c, "x", amount=100, terms=t)
    w.witness.publish()
    w.witness.log.hashes[2] = leaf_hash(b"rewritten")
    w.exchange(c, "x", amount=100, terms=t)
    return "co-signer refuses: " + rejects(w.witness.publish, why="not consistent")


@test("AT-06", X, "Sign as someone else: another agent, another producer")
def _():
    w, c, t = simple()
    from fourfold.players import Operator
    rogue = Operator("https://rogue.example", w.dir, w.clock)
    p = c.propose("buy", w.producer.origin, "x", 10)
    a = rogue.make("A", "txn:r", dict(p, mandate_ref=[c.mandate.id, b"0" * 16]), t.id)
    r1 = rejects(w.check, c, a, t, why="not the one the mandate names")
    good = c.act(p, t)
    w.check(c, good, t)
    r = rogue.make("R", good.sub, {"request_digest": b"", "status": "refused", "amount": 0, "currency": "INR", "carrier": None}, good.id)
    r2 = rejects(w.witness.respond, r.raw, r.reveal(), why="not the producer")
    return f"{r1}; {r2}"


@test("AT-07", X, "Offer another producer's work, or act on the wrong terms")
def _():
    w, c, t = simple()
    p2 = w.new_producer("https://other.example")
    a = c.act(c.propose("buy", p2.origin, "x", 10), t)
    v = w.check(c, a, t).value("reasons")
    b = w.check(c, c.act(c.propose("buy", w.producer.origin, "y", 10), t), t).value("reasons")
    eq((v, b), (["terms are from another producer"], ["terms are for another artefact"]))
    return "both marked outside the terms"


@test("AT-08", X, "Pay less than the price, or order zero units")
def _():
    w = World()
    c = w.consumer(limit=5000, ask_above=5000)
    t = w.offer("art", sale(1000))
    x = w.exchange(c, "art", amount=1, terms=t)
    z = w.exchange(c, "art", amount=0, units=0, terms=t)
    eq((x["ticket"].value("reasons"), x["decision"][0]), (["price differs from the terms"], "refused"))
    eq((z["ticket"].value("reasons"), z["decision"][0]), (["units malformed"], "refused"))
    return "1 instead of 1,000: refused; zero units for nothing: refused"


@test("AT-09", X, "Negative, fractional or foreign amounts")
def _():
    w, c, t = simple()
    out = []
    for amount, cur in ((-5000, "INR"), (99.5, "INR"), (True, "INR"), (100, "USD")):
        a = c.act(c.propose("buy", w.producer.origin, "x", amount, cur), t)
        out.append(w.check(c, a, t).value("mandate"))
    eq(out, ["outside"] * 4)
    eq(w.witness.committed(c.mandate.id), 0)
    return "all outside; budget untouched"


@test("AT-10", X, "An agent no one answers for tries to commit money")
def _():
    g = {"ticket": True, "accept": ["autonomous"], "assurance": "asserted", "if_down": "refuse"}
    out = []
    for gate in (None, {"*": g}, {"*": dict(g, accept_unanswerable=True)}):
        w = World(gate=gate)
        c = w.consumer("autonomous", answerable="none", limit=500, ask_above=500)
        x = w.exchange(c, "x", amount=50)
        out.append(x["decision"][0] + (": " + x["decision"][2] if x["decision"][2] else ""))
    eq([o.split(":")[0] for o in out], ["refused", "refused", "accepted"])
    w = World(gate={"*": g})
    c = w.consumer("autonomous", answerable="none", limit=1)
    eq(presume(opened(w.exchange(c, "x", amount=50)["ticket"]))[0][0], "no one answerable")
    return "; ".join(out) + " (only when the producer opts in)"


@test("AT-11", X, "Alter the agent's web request after it is signed")
def _():
    w = World()
    req = w.operator.request("studio.example", "/buy", b'{"id":"x"}')
    k, now = w.operator.key.pub, w.clock()
    assert w.producer.check_request(req, w.operator.origin, w.operator.key.kid)
    bad = [dict(req, body=b'{"id":"y"}'), dict(req, path="/buy-all"), dict(req, method="PUT"), dict(req, authority="evil.example"),
           dict(req, headers=dict(req["headers"], **{"signature-agent": 'sig1="https://evil.example"'}))]
    eq([verify_request(b, k, now) for b in bad] + [verify_request(req, k, now + 999)], [False] * 6)
    return "original passes; altered body, path, method, host, agent, or an expired one: all fail"


@test("AT-12", X, "A stranger's ticket, or a ticket for another action")
def _():
    w, c, t = simple()
    x, y = w.exchange(c, "x", amount=10, terms=t), c.act(c.propose("buy", w.producer.origin, "x", 10), t)
    a = w.producer.decide(y, y.reveal(), x["ticket"], x["ticket"].reveal(*SEEN))
    fake = Witness("https://fake-witness.example", w.dir, w.clock)
    f = make_entry(fake.key, "W", y.sub, {k: x["ticket"].value(k) for k in SEEN}, w.clock(), y.id, fake.origin)
    b = w.producer.decide(y, y.reveal(), f, f.reveal(*SEEN))
    eq((a[0], b[0], a[1], b[1]), ("refused", "refused", "invalid", "invalid"))
    return "both refused"


# ---- 4. Properties --------------------------------------------------------------------
P = "Properties"


@test("PR-01", P, "Inclusion and consistency proofs, every log size to 64")
def _():
    log, roots, inc, con, bad = Log(), [Log().root()], 0, 0, 0
    for n in range(1, 65):
        log.append(bytes([n]))
        roots.append(log.root())
        for i in range(n):
            path = log.inclusion(i)
            eq(root_from_inclusion(bytes([i + 1]), i, n, path), roots[n])
            inc += 1
            assert root_from_inclusion(bytes([200]), i, n, path) != roots[n]
            bad += 1
        for m in range(1, n + 1):
            path = log.consistency(m)
            assert consistent(m, n, path, roots[m], roots[n])
            assert not consistent(m, n, path, sha256(b"no"), roots[n])
            con += 1
            bad += 1
    return f"{inc:,} inclusion and {con:,} consistency proofs hold; {bad:,} false ones fail"


@test("PR-02", P, "The budget matches a separate count over 3,000 random steps")
def _():
    r = random.Random(7)
    w, c, t = simple(limit=100000, ask_above=100000, expires=10 ** 11)
    model, live, over, n = {}, [], 0, 0
    for _ in range(3000):
        w.clock.skip(s=1)
        k = r.random()
        if k < .4 or not live:
            amt = r.randint(1, 9000)
            a = c.act(c.propose("buy", w.producer.origin, "x", amt), t)
            v = w.check(c, a, t).value("mandate")
            fits = sum(model.values()) + amt <= 100000
            eq(v, "within" if fits else "outside")
            if fits:
                model[a.id] = amt
                live.append((a, amt, "held"))
            else:
                over += 1
        else:
            a, amt, st = live.pop(r.randrange(len(live)))
            if st == "held" and k < .55:
                e = w.producer.respond(a, a.reveal(), ("refused", "seen", ""))
                w.witness.respond(e.raw, e.reveal())
                model[a.id] = 0
            elif st == "held":
                e = w.carrier.outcome(a, "settled", amt)
                w.witness.settle(e.raw, e.reveal())
                live.append((a, amt, "paid"))
            else:
                back = amt if r.random() < .8 else r.randint(1, amt)
                e = w.carrier.outcome(a, "refunded", back)
                w.witness.settle(e.raw, e.reveal())
                model[a.id] = amt - back
        eq(w.witness.committed(c.mandate.id), sum(model.values()))
        assert 0 <= sum(model.values()) <= 100000
        n += 1
    return f"{n:,} steps, 0 differences, never over the limit; {over:,} actions correctly stopped"


@test("PR-03", P, "Deleting the details leaves the log intact")
def _():
    w, c, t = simple()
    x = w.exchange(c, "x", amount=4321, terms=t)
    cp = w.witness.publish()
    a = x["action"]
    a.openings.clear()
    assert verify_logged(a.raw, w.witness.receipt(a.id), cp, w.witness.key.pub, [k.key.pub for k in w.cosigners])
    target = cbor2.loads(a.payload)["amount"]
    assert not any(sha256(cbor2.dumps([b"\0" * 16, "amount", g])) == target for g in range(10000))
    return "receipt still verifies; the amount cannot be guessed from its hash without the salt"


# ---- 5. Outside answers ------------------------------------------------------------------
O = "Outside answers"


@test("KA-01", O, "COSE working group example eddsa-sig-01")
def _():
    msg = bytes.fromhex("D28445A201270300A10442313154546869732069732074686520636F6E74656E742E58407142FD2FF96D56DB85BEE905A76BA1D0B7321A95C8C4D3607C5781932B7AFB8711497DFA751BF40B58B3BCC32300B1487F3DB34085EEF013BF08F4A44D6FEF0D")
    pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    assert verify1(pub, msg) and not verify1(pub, msg[:-1] + b"\x00")
    return "our COSE code verifies the group's published signature"


@test("KA-02", O, "RFC 9421 example B.2.6 (Ed25519)")
def _():
    base = ('"date": Tue, 20 Apr 2021 02:07:55 GMT\n"@method": POST\n"@path": /foo\n"@authority": example.com\n"content-type": application/json\n'
            '"content-length": 18\n"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"')
    import base64
    sig = base64.b64decode("wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==")
    assert verify_raw(unb64u("JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs"), base.encode(), sig)
    return "the RFC's published signature verifies"


@test("KA-03", O, "RFC 8037 key thumbprint")
def _():
    from fourfold.cose import thumbprint
    eq(b64u(thumbprint(unb64u("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"))), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
    return "matches Appendix A.3"


@test("KA-04", O, "Certificate Transparency test tree (8 leaves)")
def _():
    log = Log()
    for h in ("", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"):
        log.append(bytes.fromhex(h))
    eq(log.root().hex(), "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328")
    return "root hash matches the one Certificate Transparency code is tested with"


# ---- 6. Over the network --------------------------------------------------------------------
N = "Over HTTP"


@test("NT-01", N, "A whole exchange against a live witness server")
def _():
    w, c, t = simple()
    srv = make_server(w.witness)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_port}"
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(path, data=None):
        try:
            with op.open(urllib.request.Request(url + path, data), timeout=10) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()
    try:
        t2 = w.producer.offer("x", sale(None))
        s, h, _ = call("/entries", t2.raw)
        eq((s, call(h["Location"])[0]), (202, 204))
        a = c.act(c.propose("buy", w.producer.origin, "x", 100), t2)
        s, _, body = call("/fourfold/check", cbor2.dumps([a.raw, a.reveal(), c.mandate.reveal("policy"), t2.reveal("artefact", "policy")]))
        tk = Entry(*cbor2.loads(body))
        eq((s, tk.value("mandate"), tk.value("terms")), (200, "within", "within"))
        r = w.producer.respond(a, a.reveal(), w.producer.decide(a, a.reveal(), tk, tk.reveal(*SEEN)))
        eq(call("/fourfold/respond", cbor2.dumps([r.raw, r.reveal()]))[0], 200)
        with_lock = w.witness.publish()
        s, h2, rc = call(f"/entries/{a.id.hex()}")
        key = cbor2.loads(call("/.well-known/scitt-keys")[2])[0][-2]
        eq((s, h2["Content-Type"], check_receipt(key, rc, a.raw)), (200, "application/cose", (with_lock["size"], with_lock["root"])))
        codes = [call("/entries", b"junk")[0], call("/entries/" + "00" * 32)[0], call("/fourfold/publish", b"")[0]]
        w.witness.up = False
        codes.append(call("/entries", w.producer.offer("y", FREE).raw)[0])
        eq(codes, [400, 404, 404, 503])
    finally:
        srv.shutdown()
        srv.server_close()
    return "202, 204 while waiting, 200 with a valid receipt; bad input 400, unknown 404, outage 503"


@test("NT-02", N, "Time to a ticket")
def _():
    w, c, t = simple(limit=10 ** 9, ask_above=10 ** 9)
    ms = []
    for _ in range(300):
        a = c.act(c.propose("buy", w.producer.origin, "x", 10), t)
        s = time.perf_counter()
        w.check(c, a, t)
        ms.append((time.perf_counter() - s) * 1000)
    ms.sort()
    assert ms[284] < 1000
    return f"median {ms[150]:.1f} ms, 95th percentile {ms[284]:.1f} ms in one process, network excluded"


def main():
    only, rows = set(sys.argv[1:]), []
    for tid, group, title, fn in TESTS:
        if only and tid not in only:
            continue
        try:
            ok, detail = True, fn()
        except Exception as e:
            ok, detail = False, f"{type(e).__name__}: {e}"
        rows.append({"id": tid, "group": group, "title": title, "pass": ok, "result": detail})
        print(f"{'PASS' if ok else 'FAIL'}  {tid}  {title}\n        {detail}")
    good = sum(r["pass"] for r in rows)
    print(f"\n{good} of {len(rows)} passed")
    if not only:
        meta = {"draft": "0.1", "python": platform.python_version(), "passed": good, "total": len(rows), "tests": rows}
        with open("results.json", "w") as f:
            json.dump(meta, f, indent=1, ensure_ascii=False)
        with open("results.md", "w") as f:
            f.write(f"# Test results, draft 0.1\n\n{good} of {len(rows)} passed on Python {platform.python_version()}. Regenerate with `python run_tests.py`.\n")
            for g in dict.fromkeys(r["group"] for r in rows):
                f.write(f"\n## {g}\n\n| Test | What it does | Result | |\n| --- | --- | --- | --- |\n")
                for r in rows:
                    if r["group"] == g:
                        f.write(f"| {r['id']} | {r['title']} | {r['result']} | {'Pass' if r['pass'] else 'FAIL'} |\n")
    return 0 if good == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
