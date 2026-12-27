# Fourfold reference code, draft 0.1

A small, readable version of everything in the specification. It is for review and testing. It is not hardened for real use.

## Run it

You need Python 3.11 or later and, for the second verifier, Node 20 or later.

```
pip install -r requirements.txt
python run_tests.py          # 49 tests
python make_vectors.py       # rebuild the fixed vectors (same bytes every time)
node verify/verify.mjs       # check those vectors with a separate program
python break_tests.py        # remove 38 safeguards one by one; a test must fail each time
```

## What is where

| File | What it does |
| --- | --- |
| `fourfold/cose.py` | Keys, COSE_Sign1 signatures, field commitments |
| `fourfold/entries.py` | The entry format and its types |
| `fourfold/rules.py` | The two checks: inside the mandate, inside the terms |
| `fourfold/witness.py` | The witness: registration, tickets, budget, log, receipts |
| `fourfold/merkle.py` | The log's proofs and receipts |
| `fourfold/players.py` | Producer, consumer, operator, carrier, attester |
| `fourfold/webauthn.py` | Passkey check |
| `fourfold/httpsig.py` | Signed web requests, Web Bot Auth profile |
| `fourfold/dispute.py` | Starting presumptions |
| `fourfold/server.py` | The witness over HTTP |
| `world.py` | A test world with every player in it |
| `verify/verify.mjs` | A separate verifier in JavaScript, sharing no code with the Python |

## What is simplified

- A table in memory stands in for fetching keys over HTTPS.
- The HTTP server is plain HTTP on one machine, stores nothing on disk and returns openings without extra protection. Use TLS in anything real.
- `httpsig.py` reads only the one signature layout it writes, not all of RFC 9421.
- Passkeys are tested with a software authenticator, not a phone.
- Co-signers run in the same process as the witness.
- The witness keeps signed entries in memory. Deleting opened fields on a schedule is specified but not built.
- Speed is measured in one process with no network.
- Both verifiers were written by the same authors. An outside implementation is still needed.
