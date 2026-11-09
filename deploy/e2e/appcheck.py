#!/usr/bin/env python3
"""E2E checks for HTTPS apps, run on the `client` container.

usage: appcheck.py jwt <jwks.json> <user> < echo.json
         what the sample app's /echo received: identity headers set by Orbital (spoofed ones gone),
         no Orbital cookies, and an X-Orbital-JWT that verifies against the JWKS
       appcheck.py upgrade <curl cookie jar> <app host>
         an Upgrade request through the proxy becomes a raw byte pipe to the app
"""
import base64, json, socket, ssl, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ORCH = ("orchestrator", 8443)


def b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def check_jwt(jwks_path, user):
    echo = json.load(sys.stdin)
    h = echo["headers"]
    assert h.get("x-orbital-user") == user, h
    assert "x-orbital-groups" not in h, "client-supplied X-Orbital-* header reached the app"
    assert "orbital_" not in h.get("cookie", ""), "an Orbital cookie reached the app: " + h["cookie"]
    head, body, sig = h["x-orbital-jwt"].split(".")
    header, claims = json.loads(b64(head)), json.loads(b64(body))
    key = next(k for k in json.load(open(jwks_path))["keys"] if k["kid"] == header["kid"])
    assert header["alg"] == key["alg"] == "EdDSA" and key["crv"] == "Ed25519"
    Ed25519PublicKey.from_public_bytes(b64(key["x"])).verify(b64(sig), f"{head}.{body}".encode())  # raises if forged
    assert claims["preferred_username"] == user and claims["email"] == h["x-orbital-email"], claims
    assert claims["exp"] > time.time() and claims["aud"] == h["host"].split(":")[0], claims
    assert claims["sub"] and isinstance(claims["groups"], list), claims
    print(json.dumps({"path": echo["path"], "claims": claims}))


def check_upgrade(jar, host):
    cookie = next(l.split("\t")[6].strip() for l in open(jar) if l.count("\t") == 6 and l.split("\t")[5] == "orbital_app")
    ctx = ssl.create_default_context(cafile="/ca.pem")
    ctx.set_alpn_protocols(["http/1.1"])
    s = ctx.wrap_socket(socket.create_connection(ORCH), server_hostname=host)
    s.settimeout(10)
    s.sendall(f"GET /ws HTTP/1.1\r\nHost: {host}:{ORCH[1]}\r\nUpgrade: orbital-echo\r\nConnection: Upgrade\r\nCookie: orbital_app={cookie}\r\n\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head:
        head += s.recv(1)
    assert head.startswith(b"HTTP/1.1 101"), head
    s.sendall(b"ping-through-orbital")
    got = b""
    while len(got) < 20:
        got += s.recv(64)
    assert got == b"ping-through-orbital", got
    print("upgrade ok")


if __name__ == "__main__":
    {"jwt": check_jwt, "upgrade": check_upgrade}[sys.argv[1]](*sys.argv[2:])
