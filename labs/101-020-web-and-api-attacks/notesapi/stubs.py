"""Two stub servers the notes API can reach. Both bind to loopback and hold no real data.

MetadataStub stands in for an internal service that hands credentials to anything that can
reach it, the way a cloud metadata endpoint does. It is not a real metadata endpoint and
the credentials are fake.

FeedStub stands in for a public site that the import feature is allowed to fetch from.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

FAKE_CREDENTIALS = {
    "role": "notes-app",
    "access_key_id": "LAB-FAKE-KEY-ID",
    "secret_access_key": "LAB-FAKE-SECRET-not-a-real-credential",
}
SECRET_MARKER = FAKE_CREDENTIALS["secret_access_key"]
WELCOME_TEXT = "Welcome to the notes feed. This text came from the allowed feed server.\n"


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def _send(self, status: int, body: bytes, content_type: str, location: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)


class MetadataStub(_Quiet):
    """No sign-in at all: being able to reach it is the only check, as on a real network."""

    def do_GET(self) -> None:
        if urlsplit(self.path).path == "/metadata/credentials":
            self._send(200, json.dumps(FAKE_CREDENTIALS).encode(), "application/json")
        else:
            self._send(404, b"not found\n", "text/plain")


class FeedStub(_Quiet):
    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if parts.path == "/feed/welcome.txt":
            self._send(200, WELCOME_TEXT.encode(), "text/plain")
        elif parts.path == "/redirect":
            # An open redirect on an allowed site: it sends the caller wherever `to` says.
            target = parse_qs(parts.query).get("to", [""])[0]
            self._send(302, b"", "text/plain", location=target)
        else:
            self._send(404, b"not found\n", "text/plain")
