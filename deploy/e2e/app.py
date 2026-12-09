#!/usr/bin/env python3
"""Sample web app for the E2E, run on the `host` container behind Orbital (stdlib only).

usage: app.py <port>
  GET /echo  -> JSON {"path": ..., "headers": {lowercased name: value}}: what the app received
  GET /ws    -> with an Upgrade header: 101, then echoes raw bytes until the client closes
  anything else -> a plain-text greeting
"""
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/ws") and self.headers.get("upgrade"):
            self.send_response(101)
            self.send_header("Upgrade", self.headers["upgrade"])
            self.send_header("Connection", "Upgrade")
            self.end_headers()
            self.wfile.flush()
            while data := self.connection.recv(4096):
                self.connection.sendall(data)
            self.close_connection = True
            return
        if self.path.startswith("/echo"):
            body = json.dumps({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}}).encode()
            ctype = "application/json"
        else:
            body, ctype = b"hello from the sample app\n", "text/plain"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), App).serve_forever()
