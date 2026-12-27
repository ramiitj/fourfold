# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Starting presumptions for a dispute. Each can be rebutted; none is a legal finding."""


def presume(ticket, response=None, outcome=None, offered_digest=None):
    """ticket, response and outcome are dicts of opened fields. Returns a list of (points to, why)."""
    out = []
    if ticket is None:
        return [("agent operator", "no registered action")]
    if ticket["mandate"] == "outside":
        who = {"delegated": "agent operator", "person": "consumer"}.get(ticket["authority"])
        if who is None:
            a = ticket["answerable"]
            who = "no one answerable" if a == "none" else a
        out.append((who, "outside the mandate"))
        if response and response["status"] == "accepted" and response["witness_status"] == "seen":
            out.append(("producer", "accepted although the ticket said outside"))
    if ticket["terms"] == "outside":
        out.append(("consumer side", "outside the producer's terms"))
    if response:
        if offered_digest and response["delivered_digest"] and response["delivered_digest"] != offered_digest:
            out.append(("producer", "delivered something other than what was offered"))
        if "request differs" in response.get("flags", ()):
            out.append(("undecided", "compare the signed web request with both digests"))
    if outcome and response and outcome["status"] == "settled" and outcome["amount"] > response["amount"]:
        out.append(("carrier", "settled more than was accepted"))
    if not out and response and response["status"] == "accepted":
        out.append(("consumer", "inside the mandate and the terms"))
    return out
