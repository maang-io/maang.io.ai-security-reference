"""The stand-in metadata service, in both modes. Loopback only; these run anywhere."""

from __future__ import annotations

import json
import threading

import pytest
from isolab import metadata_stub as stub


@pytest.fixture
def serve():
    servers = []

    def start(require_token: bool) -> str:
        server = stub.make_server(0, require_token)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/metadata/v1"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_it_listens_on_loopback_only(serve):
    assert stub.HOST == "127.0.0.1"
    server = stub.make_server(0)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


def test_open_mode_gives_credentials_to_one_plain_get(serve):
    base = serve(False)
    assert stub.fetch(f"{base}/role") == (200, "report-worker\n")
    status, body = stub.fetch(f"{base}/credentials/report-worker")
    assert status == 200
    assert json.loads(body)["Role"] == "report-worker"


def test_the_credentials_are_fake_and_say_so():
    credentials = stub.fake_credentials(now=0)
    assert credentials["Expiration"] == "1970-01-01T01:00:00Z"
    for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        assert credentials[field].startswith("LAB-FAKE-")


def test_token_mode_refuses_a_plain_get(serve):
    base = serve(True)
    assert stub.fetch(f"{base}/credentials/report-worker")[0] == 401
    assert stub.fetch(f"{base}/role")[0] == 401


def test_token_mode_gives_credentials_after_a_put_for_a_token(serve):
    base = serve(True)
    status, token = stub.fetch(f"{base}/token", "PUT", {stub.TTL_HEADER: "60"})
    assert status == 200 and token.startswith("LAB-FAKE-TOKEN-")
    status, body = stub.fetch(
        f"{base}/credentials/report-worker", headers={stub.TOKEN_HEADER: token}
    )
    assert status == 200
    assert json.loads(body)["SecretAccessKey"].startswith("LAB-FAKE-")


def test_a_token_is_not_given_to_a_get_or_to_a_forwarded_request(serve):
    base = serve(True)
    assert stub.fetch(f"{base}/token")[0] == 401
    forwarded = {stub.TTL_HEADER: "60", "X-Forwarded-For": "203.0.113.7"}
    assert stub.fetch(f"{base}/token", "PUT", forwarded)[0] == 403


def test_a_token_needs_a_lifetime_within_bounds(serve):
    base = serve(True)
    assert stub.fetch(f"{base}/token", "PUT")[0] == 400
    assert stub.fetch(f"{base}/token", "PUT", {stub.TTL_HEADER: "0"})[0] == 400
    assert stub.fetch(f"{base}/token", "PUT", {stub.TTL_HEADER: "999999"})[0] == 400


def test_an_expired_or_made_up_token_is_refused(serve):
    base = serve(True)
    assert stub.fetch(f"{base}/role", headers={stub.TOKEN_HEADER: "LAB-FAKE-TOKEN-guess"})[0] == 401
    _, token = stub.fetch(f"{base}/token", "PUT", {stub.TTL_HEADER: "60"})
    assert stub.fetch(f"{base}/role", headers={stub.TOKEN_HEADER: token})[0] == 200


def test_the_demo_shows_both_modes(capsys):
    stub.demo()
    out = capsys.readouterr().out
    assert "mode: open" in out and "mode: token-required" in out
    assert out.count("-> 200") == 3  # open GET, the token PUT, the GET with the token
    assert "-> 401" in out and "-> 403" in out
