# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Program 2. NatureGram's gate: signs the site's own AI rules, checks tickets, fetches the real page."""
import re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common import *
from fourfold.entries import Entry
from fourfold.players import Producer
from fourfold.cose import sha256

def site(path):                       # the real website, over the internet
    t = time.perf_counter()
    r = urllib.request.urlopen(urllib.request.Request(SITE + path, headers={"User-Agent": "Fourfold-live-test/0.1 (run by the site's owner)"}), timeout=30)
    return r.status, r.read(), round((time.perf_counter() - t) * 1000)

s, robots, ms = site("/robots.txt"); robots_text = robots.decode()
search = re.search(r"# AI search and citation: allowed", robots_text); train = re.search(r"# Model training: not allowed", robots_text)
if not (search and train): raise SystemExit("the site's rules have changed; stop")
log("naturegram", "rules.read", url=SITE + "/robots.txt", http=s, ms=ms, sha256=sha256(robots).hex(),
    found=["AI search and citation: allowed", "Model training: not allowed"])

wpub = cbor2.loads(http("GET", url(WITNESS, "/.well-known/fourfold-keys"))[1])[0]["pub"]
p = Producer(SITE, WebDirectory(), time.time, trusted={WITNESS: wpub})
terms = p.offer(PAGE, [{"class": "access", "purposes": ["search", "cite"], "price": 0, "currency": "INR"}], conditions=["Name NatureGram and link to the page"])

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def reply(self, code, obj):
        b = cbor2.dumps(obj); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/.well-known/fourfold-keys": return self.reply(200, [{"pub": p.key.pub}])
        if self.path == "/.well-known/fourfold": return self.reply(200, {"terms": terms.raw, "openings": terms.reveal("artefact", "policy")})
        self.reply(404, {})
    def do_POST(self):
        m = cbor2.loads(self.rfile.read(int(self.headers["Content-Length"])))
        a = Entry(m["action"]); tk = Entry(m["ticket"]) if m.get("ticket") else None
        d = p.decide(a, m["shown"], tk, m.get("ticket_openings", []))
        page = None
        if d[0] == "accepted":
            st, page, ms = site("/about"); log("naturegram", "page.fetched", url=PAGE, http=st, ms=ms, bytes=len(page), sha256=sha256(page).hex())
        r = p.respond(a, m["shown"], d, m["request"], page)
        log("naturegram", "decision", action=a.id.hex(), status=d[0], ticket=d[1], reason=d[2], signed=r.id.hex())
        note = None
        if m.get("ticket") and d[1] == "seen":
            s2, b, _ = http("POST", url(WITNESS, "/fourfold/respond"), cbor2.dumps([r.raw, r.reveal()]))
            note = s2
        self.reply(200 if page else 403, {"response": r.raw, "openings": r.reveal(), "status": d[0], "reason": d[2], "page": page, "registered": note})

srv = ThreadingHTTPServer(("127.0.0.1", PORTS[SITE]), H)
import threading; threading.Thread(target=srv.serve_forever, daemon=True).start()
s, b, ms = http("POST", url(WITNESS, "/entries"), terms.raw)
log("naturegram", "terms.signed", id=terms.id.hex(), http=s, allows=["search", "cite"], refuses="everything else, including training", key=p.key.pub.hex())
threading.Event().wait()
