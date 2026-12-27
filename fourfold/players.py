# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Helpers for the players: producer, consumer (three kinds), carrier, and attester."""
import os

from .cose import Key, sha256
from .entries import Entry, make_entry
from .httpsig import sign_request, verify_request
from .rules import COMMITS, proposal_id
from .webauthn import challenge, verify_assertion
from .witness import FRESH


class Player:
    def __init__(self, origin, directory, clock, key=None, rng=os.urandom):
        self.origin, self.directory, self.clock, self.rng = origin, directory, clock, rng
        self.key = key or Key()
        if origin:
            directory.publish(origin, self.key)

    def make(self, etype, sub, fields, prev=None, key=None, origin="own"):
        return make_entry(key or self.key, etype, sub, fields, self.clock(), prev,
                          self.origin if origin == "own" else origin, rng=self.rng)


class Consumer(Player):
    """The one the mandate belongs to. `authority` is person, delegated or autonomous."""

    def __init__(self, directory, clock, authority, operator=None, answerable="self", rng=os.urandom, key=None):
        super().__init__(None, directory, clock, key, rng)
        self.authority, self.operator, self.answerable = authority, operator, answerable
        self.mandate = None

    def write_mandate(self, home, **p):
        policy = {"classes": ["access", "buy"], "producers": ["*"], "purposes": [], "limit": 0, "ask_above": 0, "currency": "INR",
                  "ask_first": [], "data": [], "expires": int(self.clock()) + 7 * 86400} | p
        self.mandate = self.make("M", "mandate", {
            "authority": self.authority, "operator": self.operator and self.operator.origin,
            "answerable": self.answerable, "home_witness": home, "policy": policy})
        return self.mandate

    def confirm(self, proposal, decision="yes"):
        return self.make("C", "mandate", {"proposal": proposal_id(proposal["proposal_salt"], proposal), "decision": decision}, self.mandate.id)

    def revoke(self):
        return self.make("V", "mandate", {}, self.mandate.id)

    def propose(self, cls, producer, artefact, amount=0, currency="INR", purpose="display", units=1, data=(), body=b"{}"):
        """The exact thing to be done. A person confirms this, before it is signed as an action."""
        core = {"class": cls, "purpose": purpose, "producer": producer, "artefact": artefact, "units": units, "amount": amount,
                "currency": currency, "data_shared": list(data), "request_digest": sha256(body)}
        core["proposal_salt"] = self.rng(16)
        return core

    def act(self, proposal, terms=None):
        """Sign the proposal. A delegated consumer's operator signs; otherwise the consumer does."""
        signer = self.operator if self.authority == "delegated" else self
        fields = dict(proposal, mandate_ref=[self.mandate.id, self.rng(16)], agent=signer.origin or "self")
        return signer.make("A", "txn:" + self.rng(12).hex(), fields, terms and terms.id)


class Operator(Player):
    """Runs an agent for someone else. Its key is its Web Bot Auth key."""

    def request(self, authority, path, body):
        return sign_request(self.key, self.origin, "POST", authority, path, body, self.clock())


class Producer(Player):
    def __init__(self, *a, gate=None, trusted=(), **k):
        super().__init__(*a, **k)
        # Published at /.well-known/fourfold. One rule per class; "*" is the default.
        self.gate = gate or {"*": {"ticket": True, "accept": ["person", "delegated"], "assurance": "asserted", "if_down": "refuse"}}
        self.trusted, self.used = dict(trusted), set()

    def offer(self, artefact, grants, content=None, derived_from=(), conditions=(), carriers=(), days=365):
        return self.make("T", artefact, {
            "artefact": {"id": artefact, "digest": content and sha256(content)}, "derived_from": list(derived_from),
            "policy": {"grants": grants, "conditions": list(conditions), "carriers": list(carriers),
                       "expires": int(self.clock()) + days * 86400}})

    def decide(self, action, opened, ticket=None, ticket_openings=(), down=False):
        """Apply the gate. Returns (status, witness_status, reason)."""
        act = action.read(opened)
        rule = self.gate.get(act["class"], self.gate.get("*", {"ticket": False}))
        if down:
            ok = rule.get("if_down") == "proceed"
            return ("accepted" if ok else "refused"), "unavailable", "witness did not answer"
        if not rule["ticket"]:
            return "accepted", "not required", ""
        if ticket is None:
            return "refused", "missing", "ticket required"
        pub = self.trusted.get(ticket.iss)
        if pub is None or not ticket.signed_by(pub) or ticket.type != "W" or ticket.prev != action.id:
            return "refused", "invalid", "ticket is not for this action"
        if abs(self.clock() - ticket.iat) > FRESH or action.id in self.used:
            return "refused", "invalid", "ticket is stale or already used"
        try:
            v = ticket.read(ticket_openings)
            problems = [n for n, bad in (("outside the mandate", v["mandate"] != "within"), ("outside the terms", v["terms"] == "outside"),
                                         (f"{v['authority']} not accepted", v["authority"] not in rule["accept"]),
                                         ("attestation required", rule["assurance"] == "attested" and v["assurance"] != "attested"),
                                         ("no one answerable", act["class"] in COMMITS and v["answerable"] == "none" and not rule.get("accept_unanswerable"))) if bad]
        except (KeyError, ValueError):
            return "refused", "invalid", "ticket fields missing"
        self.used.add(action.id)
        return ("refused" if problems else "accepted"), "seen", "; ".join(problems)

    def respond(self, action, opened, decision, received=b"{}", delivered=None, carrier=None, amount=None):
        act = action.read(opened)
        status, witness_status, _ = decision
        return self.make("R", action.sub, {
            "request_digest": sha256(received), "status": status, "witness_status": witness_status, "carrier": carrier,
            "amount": act["amount"] if amount is None else amount, "currency": act["currency"],
            "delivered_digest": delivered and sha256(delivered)}, action.id)

    def check_request(self, req, agent_origin, kid):
        info = self.directory.fetch(agent_origin, kid)
        return bool(info) and verify_request(req, info["pub"], self.clock())


class Carrier(Player):
    """Whoever completes the exchange: a payment provider, courier, marketplace, host or registry."""

    def outcome(self, action, status, amount=0, currency="INR"):
        return self.make("O", action.sub, {"status": status, "amount": amount, "currency": currency, "ref": self.rng(16)}, action.id)


class Attester(Player):
    """Runs the consent screen, or hosts an autonomous agent, and vouches for a mandate key."""

    def vouch(self, mandate: Entry, passkey_pub=None, assertion=None, method="passkey"):
        if method == "passkey":
            host = self.origin.removeprefix("https://")
            if not verify_assertion(passkey_pub, assertion, challenge(mandate.id), host, self.origin):
                raise ValueError("passkey check failed")
        return self.make("B", "binding", {"key": mandate.kid, "method": method})
