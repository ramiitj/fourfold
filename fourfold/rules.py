# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""The two checks a witness makes on every action, as pure functions."""

import cbor2

from .cose import sha256

COMMITS = {"buy", "subscribe", "hire"}       # classes that commit money or a contract
CORE = ("class", "purpose", "producer", "artefact", "units", "amount", "currency", "data_shared", "request_digest")


def proposal_id(salt, act):
    """Names one exact proposed action. A yes is given to this, so it cannot be moved to another action."""
    return sha256(cbor2.dumps([salt] + [act[n] for n in CORE]))


def check_mandate(policy, act, iat, committed, confirmed, revoked_at):
    """Is the action inside what the consumer allowed? Returns a list of reasons it is not."""
    out = []
    if revoked_at is not None and iat >= revoked_at:
        out.append("mandate revoked")
    if iat > policy["expires"]:
        out.append("mandate expired")
    if act["class"] not in policy["classes"]:
        out.append("class not allowed")
    if "*" not in policy["producers"] and act["producer"] not in policy["producers"]:
        out.append("producer not allowed")
    if policy["purposes"] and act["purpose"] not in policy["purposes"]:
        out.append("purpose not allowed")
    if not set(act["data_shared"]) <= set(policy["data"]):
        out.append("data not allowed")
    amount = act["amount"]
    if type(amount) is not int or amount < 0:             # whole numbers only
        return out + ["amount malformed"]
    if amount and act["currency"] != policy["currency"]:
        out.append("currency not allowed")
    if amount and committed + amount > policy["limit"]:
        out.append("over the limit")                     # no confirmation can lift this
    needs_yes = act["class"] in policy["ask_first"] or (amount and committed + amount > policy["ask_above"])
    if needs_yes and not confirmed:
        out.append("needed a yes first")
    return out


def check_terms(terms, act, iat, producer):
    """Is the action inside what the producer offered? Returns a list of reasons it is not."""
    out = []
    if producer != act["producer"]:
        out.append("terms are from another producer")
    if terms["artefact"]["id"] != act["artefact"]:
        out.append("terms are for another artefact")
    policy = terms["policy"]
    if iat > policy["expires"]:
        out.append("terms expired")
    if type(act["units"]) is not int or act["units"] < 1:
        out.append("units malformed")
    grants = [g for g in policy["grants"]
              if g["class"] == act["class"] and ("*" in g["purposes"] or act["purpose"] in g["purposes"])]
    if not grants:
        out.append("use not offered")
    elif not any(g["price"] is None or (g["price"] * act["units"] == act["amount"]
                                        and (not act["amount"] or g["currency"] == act["currency"])) for g in grants):
        out.append("price differs from the terms")
    return out
