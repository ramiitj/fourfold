# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Shared by the three programs of the NatureGram live test."""
import json, os, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", ".."))        # the Fourfold code, two folders up
import cbor2
from fourfold.cose import Key, thumbprint

SITE = "https://thenaturegram.com"
PAGE = SITE + "/about"
WITNESS, AGENT = "https://witness.test", "https://agent.test"
# The names the programs use, and the test address that answers for each one.
PORTS = {WITNESS: 8801, SITE: 8802, AGENT: 8803}
LOG = os.path.join(HERE, "run", "log.jsonl")

def url(origin, path): return f"http://127.0.0.1:{PORTS[origin]}{path}"

def log(who, event, **data):
    rec = {"t": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "who": who, "event": event, **data}
    with open(LOG, "a") as f: f.write(json.dumps(rec) + "\n")
    return rec

def http(method, u, body=None, timeout=20):
    """Returns (status, bytes, milliseconds). No proxy for the local programs."""
    op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t = time.perf_counter()
    try:
        with op.open(urllib.request.Request(u, data=body, method=method), timeout=timeout) as r: s, b = r.status, r.read()
    except urllib.error.HTTPError as e: s, b = e.code, e.read()
    return s, b, round((time.perf_counter() - t) * 1000, 1)

class WebDirectory:
    """Fetches a player's public key from its own address, over HTTP."""
    def publish(self, origin, key): pass
    def fetch(self, origin, kid):
        if origin not in PORTS: return None
        s, b, _ = http("GET", url(origin, "/.well-known/fourfold-keys"))
        for k in cbor2.loads(b) if s == 200 else []:
            if thumbprint(k["pub"]) == kid: return {"pub": k["pub"], "not_before": 0, "retired_at": None}
        return None
