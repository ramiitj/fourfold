# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""Program 1. The witness: the reference server, plus keys, log publishing and a logbook."""
import threading, time
from common import *
from fourfold.server import make_server
from fourfold.witness import Witness, Cosigner

w = Witness(WITNESS, WebDirectory(), cosigners=[Cosigner("co-signer A"), Cosigner("co-signer B")])
srv = make_server(w, PORTS[WITNESS]); H = srv.RequestHandlerClass; base = H.do_GET
def do_GET(self):
    if self.path == "/.well-known/fourfold-keys": return self.reply(200, cbor2.dumps([{"pub": w.key.pub}]))
    if self.path == "/cosigners": return self.reply(200, cbor2.dumps([c.key.pub for c in w.cosigners]))
    if self.path == "/log": return self.reply(200, cbor2.dumps(w.log.leaves if hasattr(w.log, "leaves") else []))
    base(self)
H.do_GET = do_GET
def publisher():
    while True:
        time.sleep(1)
        if w.queue:
            n = len(w.queue); c = w.publish()
            log("witness", "log.published", added=n, size=c["size"], root=c["root"].hex(), cosignatures=len(c["cosignatures"]))
threading.Thread(target=publisher, daemon=True).start()
log("witness", "started", name=WITNESS, key=w.key.pub.hex()); srv.serve_forever()
