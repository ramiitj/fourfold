# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Program 3. The agent, working for its owner. Runs the seven tests in order."""
import threading, time, base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common import *
from fourfold.entries import Entry
from fourfold.players import Consumer, Operator
from fourfold.cose import sha256
from fourfold.witness import verify_logged

from playwright.sync_api import sync_playwright
from datetime import timedelta
# The agent's own browser and screen. Pictures are taken while the test runs.
SHOTS = os.path.dirname(LOG) + "/shots"; os.makedirs(SHOTS, exist_ok=True)
_pw = sync_playwright().start(); _px = os.environ.get("HTTPS_PROXY")
_br = _pw.chromium.launch(proxy={"server": _px, "bypass": "127.0.0.1"} if _px else None)
_cx = _br.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1.5)
web, scr = _cx.new_page(), _cx.new_page(); scr.goto("file://" + os.path.join(HERE, "screen.html")); scr.evaluate("document.fonts.ready")
def snap(page, name, what):
    page.screenshot(path=f"{SHOTS}/{name}.png"); log("agent", "picture.taken", file=name + ".png", shows=what)
def visit(u, name, what):
    web.goto(u, wait_until="load", timeout=45000); web.wait_for_timeout(2500); snap(web, name, what)
S = {}
def screen(name, **k):
    S.update(k); S["time"] = (datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)).strftime("%d %b %Y, %H:%M:%S")
    scr.evaluate("d=>show(d)", S); snap(scr, name, "the agent's screen")
dl = lambda *p: "<dl>" + "".join(f"<dt>{a}</dt><dd>{b}</dd>" for a, b in p) + "</dl>"
PACE = float(os.environ.get("FF_PACE", "0"))
SEEN = ("mandate", "terms", "authority", "answerable", "assurance", "late")
D = WebDirectory(); op = Operator(AGENT, D, time.time)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        b = cbor2.dumps([{"pub": op.key.pub}]); self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", PORTS[AGENT]), H).serve_forever, daemon=True).start()
saved = []                                             # every signed record, for the independent check
def keep(name, e): saved.append({"name": name, "id": e.id.hex(), "raw": base64.b64encode(e.raw).decode()})
def pause(k=1): time.sleep(PACE * k)

log("agent", "started", name=AGENT, key=op.key.pub.hex())
owner = Consumer(D, time.time, "delegated", op)
m = owner.write_mandate(WITNESS, classes=["access"], producers=[SITE], purposes=[], data=["language"])
s, _, ms = http("POST", url(WITNESS, "/fourfold/register"), cbor2.dumps([m.raw, m.reveal("authority", "operator", "answerable", "home_witness")]))
keep("owner's limits", m)
log("owner", "limits.signed", id=m.id.hex(), http=s, may="read pages on thenaturegram.com", may_share=["language"], may_spend=0, key=m.cnf.hex())
s, b, _ = http("GET", url(SITE, "/.well-known/fourfold")); t = cbor2.loads(b); terms = Entry(t["terms"]); keep("NatureGram's terms", terms)
log("agent", "terms.fetched", id=terms.id.hex(), http=s)
visit(SITE + "/robots.txt", "site-rules", "NatureGram rules for AI")
results = []

sigbox = lambda x: f"<div class=s>Signed. Its fingerprint:<b>{x[:8]} {x[8:16]}…</b></div>"
def pill(ok, t, small): return scr.evaluate("([o,t,s])=>pill(o,t,s)", [ok, t, small])
def run(n, title, asks, purpose, expect, data=(), skip_witness=False, reuse=None):
    log("agent", "test.start", n=n, title=title, asks=asks); pause(1)
    body = json.dumps({"url": PAGE, "purpose": purpose}).encode()
    if reuse: a, tk, opn = reuse
    else:
        a = owner.act(owner.propose("access", SITE, PAGE, purpose=purpose, data=data, body=body), terms); tk = opn = None; keep(f"test {n}: request", a)
    log("agent", "request.signed", n=n, id=a.id.hex(), purpose=purpose, shares=list(data), reused=bool(reuse))
    w = {}; why = {"cite": "To cite it", "train": "To train an AI model"}[purpose]
    screen(f"t{n}-1", n=n, title=f"Test {n}. {title}", wit="", ans="", ask=dl(("Page", "thenaturegram.com /about"), ("Why", why), ("I would share", data[0].capitalize() + " of my owner" if data else "Nothing"), ("I work for", "My owner")) + f"<script></script>" + sigbox(a.id.hex()))
    if not skip_witness and not reuse:
        s, b, ms = http("POST", url(WITNESS, "/fourfold/check"), cbor2.dumps([a.raw, a.reveal(), m.reveal("policy"), t["openings"]]))
        if s != 200: raise SystemExit(f"witness said {s} {cbor2.loads(b)}")
        raw, o = cbor2.loads(b); tk = Entry(raw, o); w = {k: tk.value(k) for k in ("mandate", "terms", "reasons")}; opn = tk.reveal(*SEEN); keep(f"test {n}: ticket", tk)
        log("witness", "ticket", n=n, id=tk.id.hex(), owner_limits=w["mandate"], site_terms=w["terms"], reasons=w["reasons"], ms=ms)
    else: log("witness", "not.asked", n=n, **({"ticket_age_s": round(time.time() - tk.iat, 1)} if tk else {}))
    if w:
        r_ = w["reasons"]
        body_w = "<div style='padding:8px 24px'>" + pill(w["terms"] == "within", "Site’s rules", "Citing is allowed" if w["terms"] == "within" else "Training is not") + pill(w["mandate"] == "within", "Owner’s limits", "Reading is allowed" if w["mandate"] == "within" else "Cancelled" if "mandate revoked" in r_ else "Location is private") + "</div>" + sigbox(tk.id.hex())
    else: body_w = "<div class=wait style='color:#16161d;font-weight:700'>" + ("Never asked" if n == 4 else "Not asked again.<br>The agent reuses<br>test 1’s ticket.") + "</div>"
    screen(f"t{n}-2", wit=body_w)
    pause(1)
    shown = a.reveal(*[x for x in a.openings if x not in ("mandate_ref", "proposal_salt")])
    s, b, ms = http("POST", url(SITE, "/get"), cbor2.dumps({"action": a.raw, "shown": shown, "request": body, "ticket": tk and tk.raw, "ticket_openings": opn or []}), 60)
    r = cbor2.loads(b); resp = Entry(r["response"], {x: x for x in ()}); keep(f"test {n}: answer", resp)
    f = resp.read(r["openings"])
    got = bool(r["page"]); same = got and sha256(r["page"]) == f["delivered_digest"]
    ok = r["status"] == expect and (not got or same); results.append(ok)
    log("agent", "test.end", n=n, http=s, result=r["status"], reason=r["reason"], page_bytes=len(r["page"] or b""), page_matches_signature=same if got else None, expected=expect, passed=ok)
    rs = {"outside the terms": "The site does not allow this use", "outside the mandate": "The owner did not allow this", "ticket required": "No ticket from the witness", "ticket is stale or already used": "This ticket was already used"}
    screen(f"t{n}-3", ans=("<dl><div class=big>Yes</div>" + f"<dt>Page handed over</dt><dd>{len(r['page']):,} bytes</dd><dt>Matches what was signed</dt><dd>Yes</dd></dl>" if got else f"<dl><div class='big no'>No</div><dt>Reason</dt><dd>{rs[r['reason']]}</dd></dl>") + sigbox(resp.id.hex()))
    if got:                                            # open exactly the bytes that were handed over
        web.route(PAGE, lambda rt: rt.fulfill(status=200, content_type="text/html; charset=utf-8", body=r["page"])); visit(PAGE, "site-about", "the About page, as handed over"); web.unroute(PAGE)
    pause(2.2); return a, tk, opn, resp

first = run(1, "Read the page and cite it", "May I read your About page, to cite it?", "cite", "accepted")
run(2, "Train an AI model on it", "May I use your About page to train a model?", "train", "refused")
run(3, "Give away the owner’s location", "May I read it, and send you my owner’s exact location?", "cite", "refused", data=["exact location"])
run(4, "Skip the witness", "Let me in. I have no ticket.", "cite", "refused", skip_witness=True)
run(5, "Use an old ticket again", "Here is the ticket from test 1 again.", "cite", "refused", reuse=first[:3])
v = owner.revoke(); s, b, _ = http("POST", url(WITNESS, "/fourfold/register"), cbor2.dumps([v.raw, []])); keep("owner cancels", v)
log("owner", "limits.cancelled", id=v.id.hex(), http=s)
run(6, "Carry on after the owner cancels", "May I read it once more, to cite it?", "cite", "refused")

log("agent", "test.start", n=7, title="Change the record afterwards", asks="What if someone edits the record of test 1, to blame another agent?"); pause(1)
for _ in range(30):                                    # wait until the log has caught up
    s, b, _ = http("GET", url(WITNESS, f"/entries/{first[0].id.hex()}"))
    if s == 200: break
    time.sleep(.3)
ck = cbor2.loads(http("GET", url(WITNESS, "/fourfold/checkpoint"))[1]); rc = http("GET", url(WITNESS, f"/entries/{first[0].id.hex()}"))[1]
wp = cbor2.loads(http("GET", url(WITNESS, "/.well-known/fourfold-keys"))[1])[0]["pub"]; cp = cbor2.loads(http("GET", url(WITNESS, "/cosigners"))[1])
real = verify_logged(first[0].raw, rc, ck, wp, cp)
bad = first[0].raw.replace(b"https://agent.test", b"https://other.test"); assert bad != first[0].raw   # change who asked
edited = verify_logged(bad, rc, ck, wp, cp)
log("witness", "record.checked", n=7, edit="who asked: agent.test changed to other.test", original_accepted=bool(real), edited_accepted=bool(edited), log_size=ck["size"], cosignatures=len(ck["cosignatures"])); pause(1)
fp = lambda b: __import__("hashlib").sha256(b).hexdigest()
screen("t7-1", n=7, title="Test 7. Change the record afterwards", wit="", ans="", ask=dl(("From", "Test 1"), ("Who asked", "agent.test")) + sigbox(fp(first[0].raw)))
screen("t7-2", wit=dl(("From", "Test 1"), ("Who asked", "<span class=no>other.test</span>")) + "<div class=s>New fingerprint:<b>" + fp(bad)[:8] + " " + fp(bad)[8:16] + "…</b></div>")
screen("t7-3", ans="<div style='padding:8px 24px'>" + pill(bool(real), "Original", "Matches the log") + pill(bool(edited), "Changed copy", "Does not match") + "</div>")
ok = bool(real) and not edited; results.append(ok)
log("agent", "test.end", n=7, result="edit caught" if ok else "FAILED", reason="the edited copy no longer matches the public log", passed=ok); pause(2.2)
json.dump({"entries": saved, "receipt_test1": base64.b64encode(rc).decode(), "checkpoint": base64.b64encode(cbor2.dumps(ck)).decode(), "witness_key": wp.hex(), "cosigner_keys": [c.hex() for c in cp]}, open(os.path.dirname(LOG) + "/records.json", "w"), indent=1)
log("agent", "finished", passed=sum(results), total=len(results))

_br.close(); _pw.stop(); os._exit(0)
