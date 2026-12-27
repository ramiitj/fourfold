# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Tests the tests: removes one safeguard at a time and checks that some test fails."""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

BREAKS = [
    ("signature check", "witness.py", "if not e.signed_by(self._key(e)):", "if False:"),
    ("replay check", "witness.py", "if (e.kid, e.nonce) in self.nonces:", "if False:"),
    ("time window", "witness.py", "if not (0 <= age <= LATE if late else abs(age) <= FRESH):", "if False:"),
    ("one action per exchange", "witness.py", 'if any(x.type == "A" and x.sub == e.sub for x in self.entries.values()):', "if False:"),
    ("operator must match mandate", "witness.py", 'if (e.iss != info["operator"]) if info["authority"] == "delegated" else (e.kid != m.kid):', "if False:"),
    ("yes is used once", "witness.py", "self.yes.pop((mid, proposal), None)", "pass"),
    ("refusal frees budget", "witness.py", 'if f["status"] == "refused":', "if False:"),
    ("refund cap", "witness.py", 'if f["amount"] > led["spent"].get(a.id, 0):', "if False:"),
    ("named carriers only", "witness.py", 'if e.iss not in {meta["act"]["producer"], *meta["carriers"], (r or {}).get("carrier")}:', "if False:"),
    ("producer must match", "witness.py", 'if e.iss != meta["act"]["producer"]:', "if False:"),
    ("amount comparison", "witness.py", 'if f["status"] == "accepted" and (f["amount"], f["currency"]) != (meta["act"]["amount"], meta["act"]["currency"]):', "if False:"),
    ("request comparison", "witness.py", 'if f["request_digest"] != meta["act"]["request_digest"]:', "if False:"),
    ("independent attester", "witness.py", 'any(iss != info["operator"] for iss, _', "any(True for iss, _"),
    ("outage note", "witness.py", "self._check_outage(e, late_response)", "pass"),
    ("retired key", "witness.py", 'if info["retired_at"] is not None and e.iat >= info["retired_at"]:', "if False:"),
    ("signer of a revocation", "witness.py", 'raise Rejected("only the mandate\'s signer can revoke")', "pass"),
    ("consistency before co-signing", "witness.py", "if self.root is not None and not consistent(self.size, size, path, self.root, root):", "if False:"),
    ("two different co-signers", "witness.py", "good.add(pub)", "good.add(sig + bytes([len(good)]))"),
    ("the limit", "rules.py", 'if amount and committed + amount > policy["limit"]:', "if False:"),
    ("ask first", "rules.py", "if needs_yes and not confirmed:", "if False:"),
    ("revocation", "rules.py", "if revoked_at is not None and iat >= revoked_at:", "if False:"),
    ("data categories", "rules.py", 'if not set(act["data_shared"]) <= set(policy["data"]):', "if False:"),
    ("amount type", "rules.py", "if type(amount) is not int or amount < 0:", "if amount < 0:"),
    ("units", "rules.py", 'if type(act["units"]) is not int or act["units"] < 1:', "if False:"),
    ("use must be offered", "rules.py", "    if not grants:\n", "    if False:\n"),
    ("mandate expiry", "rules.py", 'if iat > policy["expires"]:\n        out.append("mandate', 'if False:\n        out.append("mandate'),
    ("terms expiry", "rules.py", 'if iat > policy["expires"]:\n        out.append("terms', 'if False:\n        out.append("terms'),
    ("allowed classes", "rules.py", 'if act["class"] not in policy["classes"]:', "if False:"),
    ("allowed producers", "rules.py", 'if "*" not in policy["producers"] and act["producer"] not in policy["producers"]:', "if False:"),
    ("allowed purposes", "rules.py", 'if policy["purposes"] and act["purpose"] not in policy["purposes"]:', "if False:"),
    ("mandate currency", "rules.py", 'if amount and act["currency"] != policy["currency"]:', "if False:"),
    ("terms match producer", "rules.py", 'if producer != act["producer"]:', "if False:"),
    ("terms match artefact", "rules.py", 'if terms["artefact"]["id"] != act["artefact"]:', "if False:"),
    ("price", "rules.py", "elif not any(", "elif False and not any("),
    ("opening matches commitment", "cose.py", "if len(salt) < 16 or commitments.get(name) != sha256(o):", "if False:"),
    ("ticket belongs to action", "players.py", 'or ticket.prev != action.id:', "or False:"),
    ("ticket used once", "players.py", "or action.id in self.used:", "or False:"),
    ("passkey user check", "webauthn.py", "or not auth[32] & USER_VERIFIED:", "or False:"),
]


def main():
    here, caught, rows = pathlib.Path(__file__).parent, 0, []
    for name, file, old, new in BREAKS:
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(here, d, dirs_exist_ok=True)
            p = pathlib.Path(d, "fourfold", file)
            src = p.read_text()
            assert old in src, f"{name}: safeguard not found"
            p.write_text(src.replace(old, new, 1))
            out = subprocess.run([sys.executable, "run_tests.py"], cwd=d, capture_output=True, text=True).stdout
            failed = re.findall(r"^FAIL  (\S+)", out, re.M)
        caught += bool(failed)
        rows.append({"removed": name, "caught_by": failed})
        print(f"{'caught' if failed else 'MISSED'}  {name}: {', '.join(failed)}")
    print(f"\n{caught} of {len(BREAKS)} removed safeguards were caught")
    (here / "results-breaks.json").write_text(json.dumps({"caught": caught, "total": len(BREAKS), "rows": rows}, indent=1))
    return caught != len(BREAKS)


if __name__ == "__main__":
    sys.exit(main())
