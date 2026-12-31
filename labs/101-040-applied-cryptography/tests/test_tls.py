"""TLS on loopback: trust, names, pins and mutual TLS."""

from __future__ import annotations

import pytest
from cryptolab import tlsdemo
from cryptolab.tlsdemo import Server, client_context, connect, connect_pinned, server_context


@pytest.fixture(scope="module")
def ca():
    return tlsdemo.make_ca("Lab Root CA")


@pytest.fixture(scope="module")
def server_id(ca):
    return tlsdemo.make_leaf(ca, "lab-server", server=True)


@pytest.fixture
def start():
    servers = []

    def _start(context) -> Server:
        servers.append(Server(context))
        return servers[-1]

    yield _start
    for server in servers:
        server.close()


def test_a_client_that_trusts_the_ca_connects(ca, server_id, start):
    result = connect(start(server_context(server_id)).port, client_context(ca))
    assert result.ok
    assert result.tls_version == "TLSv1.3"
    assert (result.server_name, result.issuer) == ("lab-server", "Lab Root CA")


def test_a_client_that_does_not_trust_the_ca_refuses(ca, server_id, start):
    result = connect(start(server_context(server_id)).port, client_context(None))
    assert not result.ok
    assert result.detail.startswith("certificate verify failed")


def test_a_client_that_trusts_a_different_ca_refuses(server_id, start):
    other = tlsdemo.make_ca("Some Other CA")
    result = connect(start(server_context(server_id)).port, client_context(other))
    assert not result.ok
    assert result.detail.startswith("certificate verify failed")


def test_a_trusted_certificate_for_another_name_is_refused(ca, server_id, start):
    port = start(server_context(server_id)).port
    result = connect(port, client_context(ca), server_hostname="payments.internal")
    assert not result.ok
    assert "mismatch" in result.detail.lower()
    assert connect(port, client_context(ca), server_hostname="localhost").ok


def test_a_pin_holds_for_the_same_key_and_breaks_on_a_new_one(ca, server_id, start):
    pin = tlsdemo.public_key_pin(server_id.cert)
    assert connect_pinned(start(server_context(server_id)).port, client_context(ca), pin).ok

    renewed = tlsdemo.make_leaf(ca, "lab-server", server=True)
    port = start(server_context(renewed)).port
    assert connect(port, client_context(ca)).ok  # valid to an ordinary client
    result = connect_pinned(port, client_context(ca), pin)
    assert not result.ok
    assert result.detail.startswith("pin mismatch")


def test_mutual_tls_needs_a_client_certificate_from_the_right_ca(ca, server_id, start):
    port = start(server_context(server_id, client_ca=ca)).port
    client_id = tlsdemo.make_leaf(ca, "billing-service", server=False)
    stranger_id = tlsdemo.make_leaf(
        tlsdemo.make_ca("Some Other CA"), "billing-service", server=False
    )

    assert not connect(port, client_context(ca)).ok
    assert not connect(port, client_context(ca, stranger_id)).ok
    result = connect(port, client_context(ca, client_id))
    assert result.ok
    assert result.detail == "hello, billing-service"


def test_demo_runs(capsys):
    assert tlsdemo.main() == 0
    out = capsys.readouterr().out
    assert out.count("OK    ") == 4
    assert out.count("FAILED") == 5
