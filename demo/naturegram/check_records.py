# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""A separate check of the saved records. Uses only cbor2 and cryptography, none of Fourfold's code."""
import json, base64, hashlib, cbor2, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
D=sys.argv[1] if len(sys.argv)>1 else os.path.join(os.path.dirname(os.path.abspath(__file__)),"results")
R=json.load(open(D+"/records.json")); L=[json.loads(l) for l in open(D+"/log.jsonl")]
keys={e["who"]:bytes.fromhex(e["key"]) for e in L if "key" in e}
who=lambda n:"witness" if "ticket" in n else "agent" if "request" in n else "naturegram" if "answer" in n or "terms" in n else "owner"
def ok(raw,pub):
    p,u,pl,sig=cbor2.loads(raw).value
    try: Ed25519PublicKey.from_public_bytes(pub).verify(sig,cbor2.dumps(["Signature1",p,b"",pl])); return True
    except Exception: return False
good=0
for r in R["entries"]:
    raw=base64.b64decode(r["raw"]); a=hashlib.sha256(raw).hexdigest()==r["id"]; b=ok(raw,keys[who(r["name"])]); c=any(r["id"] in l for l in open(D+"/log.jsonl")); good+=a and b and c
    print(f"{'ok  ' if a and b and c else 'BAD '} {r['name']:<26} signed by {who(r['name']):<11} {r['id'][:16]}")
print(f"{good} of {len(R['entries'])} records: id matches, signature valid, listed in the log"); sys.exit(good!=len(R["entries"]))
