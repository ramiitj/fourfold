# Fourfold reference implementation, draft 0.1
# Copyright 2026 Venkat Ram Reddy Ganuthula and Roshini Ganuthula
# Licensed under the Apache License, Version 2.0 (see LICENSE)
"""The witness over HTTP: the RFC 10103 paths plus three Fourfold ones.

  POST /entries                       register a T entry (no openings needed); 202, then poll
  GET  /entries/{id}                  204 while waiting, 200 with the receipt once logged
  GET  /.well-known/scitt-keys        the witness's key set
  POST /fourfold/{register|check|respond|settle}   CBOR array of the method's arguments
  GET  /fourfold/checkpoint           the latest co-signed checkpoint

A test server: plain HTTP, one process, nothing stored on disk.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock

import cbor2

from .witness import Rejected, Unavailable


def make_server(witness, port=0):
    lock = Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def reply(self, code, body=b"", ctype="application/cbor", **headers):
            self.send_response(code)
            if code != 204:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
            for k, v in headers.items():
                self.send_header(k.replace("_", "-"), v)
            self.end_headers()
            if code != 204:
                self.wfile.write(body)

        def problem(self, code, title):
            self.reply(code, cbor2.dumps({-1: title}), "application/concise-problem-details+cbor")

        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                with lock:
                    if self.path == "/entries":
                        i = witness.register(data)
                        return self.reply(202, Location=f"/entries/{i.hex()}", Retry_After="1")
                    method = self.path.removeprefix("/fourfold/")
                    if method not in ("register", "check", "respond", "settle"):
                        return self.problem(404, "no such resource")
                    r = getattr(witness, method)(*cbor2.loads(data))
                    return self.reply(200, cbor2.dumps(r if isinstance(r, bytes) else [r.raw, r.openings]))
            except Unavailable:
                self.problem(503, "witness is not answering")
            except (Rejected, ValueError, TypeError, KeyError) as e:
                self.problem(400, str(e))

        def do_GET(self):
            with lock:
                if self.path == "/.well-known/scitt-keys":
                    k = witness.key
                    return self.reply(200, cbor2.dumps([{1: 1, 2: k.kid, 3: -19, -1: 6, -2: k.pub}]))
                if self.path == "/fourfold/checkpoint" and witness.checkpoint:
                    return self.reply(200, cbor2.dumps(witness.checkpoint))
                if self.path.startswith("/entries/"):
                    try:
                        r = witness.receipt(bytes.fromhex(self.path[9:]))
                    except (KeyError, ValueError):
                        return self.problem(404, "no such entry")
                    return self.reply(204, Cache_Control="no-store") if r is None else self.reply(200, r, "application/cose")
            self.problem(404, "no such resource")

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
