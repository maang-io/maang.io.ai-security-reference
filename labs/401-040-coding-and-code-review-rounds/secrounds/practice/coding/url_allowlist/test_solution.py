"""Tests for coding prompt 4. Every test injects a resolver, so nothing touches the network.

Host names here are reserved for documentation (.example, .test). The "public" addresses are
only strings handed back by the fake resolver; no test connects to anything.
"""

import dataclasses

import pytest

from secrounds.practice.coding._impl import load

impl = load("secrounds.practice.coding.url_allowlist")
check_url, Refused, Target = impl.check_url, impl.Refused, impl.Target

ALLOWED = frozenset({"allowed.example", "api.allowed.example"})
PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"


def resolver_returning(*addresses):
    def resolve(host):
        return list(addresses)

    return resolve


def never_called(host):
    raise AssertionError(f"resolver must not be called for {host!r}")


def test_allowed_https_url_returns_the_checked_addresses():
    target = check_url(
        "https://allowed.example/v1/items?id=5",
        ALLOWED,
        resolver=resolver_returning(PUBLIC_V4, PUBLIC_V6),
    )
    assert target == Target("https", "allowed.example", 443, (PUBLIC_V4, PUBLIC_V6))
    with pytest.raises(dataclasses.FrozenInstanceError):
        target.host = "other.example"


def test_host_is_lower_cased_and_one_trailing_dot_is_stripped():
    resolve = resolver_returning(PUBLIC_V4)
    assert check_url("https://ALLOWED.Example./x", ALLOWED, resolver=resolve).host == (
        "allowed.example"
    )
    assert check_url("https://allowed.example/", {"Allowed.Example"}, resolver=resolve).host == (
        "allowed.example"
    )
    with pytest.raises(Refused):
        check_url("https://allowed.example../", ALLOWED, resolver=resolve)


@pytest.mark.parametrize(
    "url",
    [
        "http://allowed.example/",
        "ftp://allowed.example/",
        "file:///etc/hostname",
        "//allowed.example/",
        "allowed.example/path",
        "HTTPS//allowed.example/",
    ],
)
def test_scheme_other_than_https_is_refused(url):
    with pytest.raises(Refused):
        check_url(url, ALLOWED, resolver=never_called)


@pytest.mark.parametrize(
    "url",
    [
        "https://allowed.example@other.example/",
        "https://user:example-secret-value@allowed.example/",
        "https://@allowed.example/",
    ],
)
def test_userinfo_is_refused(url):
    with pytest.raises(Refused):
        check_url(url, ALLOWED, resolver=never_called)


@pytest.mark.parametrize(
    "host",
    [
        "allowed.example.other.test",
        "notallowed.example",
        "sub.allowed.example",
        "example",
        "other.test",
    ],
)
def test_host_must_match_exactly_not_by_suffix_or_substring(host):
    with pytest.raises(Refused):
        check_url(f"https://{host}/", ALLOWED, resolver=never_called)


def test_port_must_be_443_unless_the_caller_allows_another():
    resolve = resolver_returning(PUBLIC_V4)
    assert check_url("https://allowed.example:443/", ALLOWED, resolver=resolve).port == 443
    for bad in ("8443", "22", "0", "99999", "abc"):
        with pytest.raises(Refused):
            check_url(f"https://allowed.example:{bad}/", ALLOWED, resolver=resolve)
    target = check_url(
        "https://allowed.example:8443/", ALLOWED, resolver=resolve, allowed_ports={443, 8443}
    )
    assert target.port == 8443


@pytest.mark.parametrize(
    "url",
    ["https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/", f"https://{PUBLIC_V4}/"],
)
def test_ip_literal_is_refused_unless_listed(url):
    with pytest.raises(Refused):
        check_url(url, ALLOWED, resolver=never_called)


def test_listed_ip_literal_is_allowed_only_if_it_is_public():
    target = check_url(f"https://{PUBLIC_V4}/", {PUBLIC_V4}, resolver=never_called)
    assert target.addresses == (PUBLIC_V4,)
    with pytest.raises(Refused):
        check_url("https://127.0.0.1/", {"127.0.0.1"}, resolver=never_called)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "169.254.169.254",
        "0.0.0.0",
        "100.64.0.1",
        "203.0.113.7",
        "::1",
        "::",
        "fe80::1",
        "fd00::1",
    ],
)
def test_name_that_resolves_to_a_non_public_address_is_refused(address):
    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=resolver_returning(address))


def test_one_non_public_address_among_public_ones_is_refused():
    with pytest.raises(Refused):
        check_url(
            "https://allowed.example/",
            ALLOWED,
            resolver=resolver_returning(PUBLIC_V4, "10.0.0.5"),
        )


@pytest.mark.parametrize(
    "address", ["::ffff:127.0.0.1", "::ffff:10.0.0.5", "::ffff:169.254.169.254"]
)
def test_ipv4_mapped_ipv6_address_is_judged_as_ipv4(address):
    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=resolver_returning(address))


@pytest.mark.parametrize(
    "address",
    [
        "::127.0.0.1",
        "::10.0.0.5",
        "::169.254.169.254",
        f"::{PUBLIC_V4}",
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.5",
        f"::ffff:0:{PUBLIC_V4}",
    ],
)
def test_other_ipv6_forms_that_embed_an_ipv4_address_are_refused(address):
    """`is_global` is True for these, so the solution refuses the two prefixes itself."""
    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=resolver_returning(address))
    with pytest.raises(Refused):
        check_url(f"https://[{address}]/", {address}, resolver=never_called)


def test_empty_or_failed_resolution_is_refused():
    def failing(host):
        raise OSError("name does not resolve")

    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=resolver_returning())
    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=failing)
    with pytest.raises(Refused):
        check_url("https://allowed.example/", ALLOWED, resolver=resolver_returning("not-an-ip"))


@pytest.mark.parametrize(
    "url",
    [
        "https://allowed.example\t/",
        "https://allowed.example\n/",
        " https://allowed.example/",
        "https://allowed.example /",
        "https://other.example\\@allowed.example/",
        "https://allowed.exämple/",
        "https://[::1",
        "https:///path-only",
        "",
        None,
    ],
)
def test_input_that_two_parsers_could_read_differently_is_refused(url):
    with pytest.raises(Refused):
        check_url(url, ALLOWED, resolver=resolver_returning(PUBLIC_V4))


def test_resolver_is_asked_for_the_normalised_host_once():
    asked = []

    def resolve(host):
        asked.append(host)
        return [PUBLIC_V4]

    check_url("https://API.Allowed.Example./", ALLOWED, resolver=resolve)
    assert asked == ["api.allowed.example"]


def test_refused_is_a_value_error():
    assert issubclass(Refused, ValueError)
