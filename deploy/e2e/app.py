#!/usr/bin/env python3
"""Sample web app for the E2E, run on the `host` container behind Orbital (stdlib only).

usage: app.py <port> [tls]   (tls: serve HTTPS with a throwaway self-signed certificate)
  GET /echo  -> JSON {"path": ..., "headers": {lowercased name: value}}: what the app received
  GET /ws    -> with an Upgrade header: 101, then echoes raw bytes until the client closes
  anything else -> a plain-text greeting
"""
import json, os, sys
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


def self_signed():
    import datetime, ssl, tempfile
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    f = tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False)
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    f.write(cert.public_bytes(serialization.Encoding.PEM))
    f.close()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f.name)
    return ctx


srv = ThreadingHTTPServer((os.environ.get("BIND", "127.0.0.1"), int(sys.argv[1])), App)
if sys.argv[2:] == ["tls"]:
    srv.socket = self_signed().wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
