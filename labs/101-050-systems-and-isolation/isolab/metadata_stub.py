"""A local stand-in for a cloud instance metadata service. Not a real one.

On a cloud virtual machine, the platform runs an HTTP service at a fixed link-local address
that only the machine itself can reach. A program on the machine asks it "which role am I,
and what are my current credentials?" and gets short-lived keys back. No password is sent:
being on the machine is the proof.

This stand-in listens on 127.0.0.1 only and hands out credentials that are fake and say so.
It has two modes, which match the two designs that cloud providers have shipped:

    open            any GET is answered                       (the older design)
    token-required  a session token is needed, and the token
                    is only given to a PUT request            (the hardened design)

    python3 -m isolab.metadata_stub [--port 8169] [--require-token]
    python3 -m isolab.metadata_stub --demo      # both modes, and what each caller gets
"""

from __future__ import annotations

import argparse
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8169
ROLE = "report-worker"
TOKEN_HEADER = "X-Lab-Metadata-Token"
TTL_HEADER = "X-Lab-Metadata-Token-TTL-Seconds"
MAX_TTL = 21600


def fake_credentials(now: float | None = None) -> dict:
    expires = time.gmtime((now if now is not None else time.time()) + 3600)
    return {
        "Role": ROLE,
        "AccessKeyId": "LAB-FAKE-KEY-ID",
        "SecretAccessKey": "LAB-FAKE-SECRET-not-a-real-credential",
        "SessionToken": "LAB-FAKE-SESSION-TOKEN-not-a-real-credential",
        "Expiration": time.strftime("%Y-%m-%dT%H:%M:%SZ", expires),
    }


class MetadataHandler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body: str) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_PUT(self) -> None:
        if self.path != "/metadata/v1/token":
            return self._send(404, "not found\n")
        # A request that came through a proxy carries this header. A proxy is exactly how a
        # request from outside the machine would arrive, so no token is given.
        if self.headers.get("X-Forwarded-For"):
            return self._send(403, "forwarded requests get no token\n")
        try:
            ttl = int(self.headers.get(TTL_HEADER, ""))
        except ValueError:
            return self._send(400, f"missing {TTL_HEADER}\n")
        if not 1 <= ttl <= MAX_TTL:
            return self._send(400, f"ttl must be between 1 and {MAX_TTL}\n")
        token = "LAB-FAKE-TOKEN-" + secrets.token_hex(8)
        self.server.tokens[token] = time.time() + ttl
        self._send(200, token)

    def do_GET(self) -> None:
        if self.server.require_token:
            expiry = self.server.tokens.get(self.headers.get(TOKEN_HEADER, ""))
            if expiry is None or expiry < time.time():
                return self._send(401, "a session token is required\n")
        if self.path == "/metadata/v1/role":
            self._send(200, ROLE + "\n")
        elif self.path == f"/metadata/v1/credentials/{ROLE}":
            self._send(200, json.dumps(fake_credentials(), indent=2) + "\n")
        else:
            self._send(404, "not found\n")


def make_server(port: int = PORT, require_token: bool = False) -> ThreadingHTTPServer:
    """Port 0 picks a free port. The address is always loopback."""
    server = ThreadingHTTPServer((HOST, port), MetadataHandler)
    server.require_token = require_token
    server.tokens = {}
    return server


def fetch(url: str, method: str = "GET", headers: dict | None = None) -> tuple[int, str]:
    """One HTTP request. Returns the status and the body, also for an error status."""
    request = urllib.request.Request(url, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def demo() -> None:
    for require_token in (False, True):
        server = make_server(0, require_token)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://{HOST}:{server.server_port}/metadata/v1"
        print(f"== metadata stand-in, mode: {'token-required' if require_token else 'open'} ==")

        print("1. one plain GET, which is all a 'fetch this URL' feature can be made to send")
        status, body = fetch(f"{base}/credentials/{ROLE}")
        print(f"   GET /metadata/v1/credentials/{ROLE} -> {status}")
        print("   " + body.strip().replace("\n", "\n   "))

        if require_token:
            print("2. the same GET arriving through a proxy that asks for a token first")
            status, body = fetch(
                f"{base}/token",
                "PUT",
                {TTL_HEADER: "60", "X-Forwarded-For": "203.0.113.7"},
            )
            print(f"   PUT /metadata/v1/token (X-Forwarded-For set) -> {status} {body.strip()}")

            print("3. code running on the machine: PUT for a token, then GET with it")
            status, token = fetch(f"{base}/token", "PUT", {TTL_HEADER: "60"})
            print(f"   PUT /metadata/v1/token -> {status} {token[:15]}<16 hex digits>")
            status, body = fetch(f"{base}/credentials/{ROLE}", headers={TOKEN_HEADER: token})
            print(f"   GET /metadata/v1/credentials/{ROLE} with the token -> {status}")
            print("   " + body.strip().replace("\n", "\n   "))
        print()
        server.shutdown()
        server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--require-token", action="store_true")
    parser.add_argument("--demo", action="store_true")
    args = parser.parse_args()
    if args.demo:
        return demo()
    server = make_server(args.port, args.require_token)
    mode = "token-required" if args.require_token else "open"
    print(f"metadata stand-in on http://{HOST}:{server.server_port} ({mode}); credentials are fake")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
