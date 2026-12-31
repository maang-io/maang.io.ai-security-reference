"""Decide whether a server may fetch a URL, and say which addresses it may connect to."""

import ipaddress
import socket
from collections.abc import Callable, Collection
from dataclasses import dataclass
from urllib.parse import urlsplit


class Refused(ValueError):
    """The URL is not one this service may fetch."""


@dataclass(frozen=True)
class Target:
    """A checked destination. Connect to one of `addresses`, not to a new lookup of `host`."""

    scheme: str
    host: str
    port: int
    addresses: tuple[str, ...]


def _system_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def check_url(
    url: str,
    allowed_hosts: Collection[str],
    *,
    resolver: Callable[[str], list[str]] | None = None,
    allowed_ports: Collection[int] = frozenset({443}),
) -> Target:
    """Return the `Target` for an allowed https URL, or raise `Refused`."""
    # urlsplit silently removes tab and newline characters, and browsers read "\" as "/".
    # Refuse such input, so this parser and the HTTP client cannot read two different URLs.
    if not isinstance(url, str) or not url.isascii():
        raise Refused("URL must be ASCII text")
    if any(ch <= " " or ch in "\\\x7f" for ch in url):
        raise Refused("URL contains whitespace, a control character or a backslash")
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port  # .port raises ValueError for a bad port
    except ValueError:
        raise Refused("URL cannot be parsed") from None
    if parts.scheme != "https":
        raise Refused("scheme must be https")
    # "https://allowed.example@other.example/" goes to other.example. Refuse all userinfo.
    if "@" in parts.netloc:
        raise Refused("userinfo is not accepted")
    if not host:
        raise Refused("URL has no host")
    host = host.lower()
    host = host.removesuffix(".")  # "allowed.example." is the same name; strip one dot only
    port = 443 if port is None else port
    if port not in allowed_ports:
        raise Refused("port is not allowed")
    # Exact match on the whole name. A suffix or substring test accepts
    # "notallowed.example" and "allowed.example.other.test".
    if host not in {name.lower() for name in allowed_hosts}:
        raise Refused("host is not on the allow-list")

    try:
        ipaddress.ip_address(host)
        addresses = [host]  # an IP literal that the caller listed on purpose
    except ValueError:
        try:
            addresses = list((resolver or _system_resolver)(host))
        except OSError:
            raise Refused("host does not resolve") from None
    if not addresses:
        raise Refused("host does not resolve")
    # The name is allowed, but the name's owner chooses where it points. Refuse if ANY
    # address is internal: the client may try each address in turn.
    for text in addresses:
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            raise Refused("resolver returned something that is not an IP address") from None
        # "::ffff:127.0.0.1" is IPv4 loopback written as IPv6. Judge the IPv4 address.
        mapped = getattr(address, "ipv4_mapped", None)
        # "::127.0.0.1" and "::ffff:0:127.0.0.1" also carry an IPv4 address in the last 32
        # bits, and is_global is True for them. No public service uses these forms.
        if address.version == 6 and int(address) >> 32 in (0, 0xFFFF0000):
            raise Refused("host resolves to an IPv6 form that embeds an IPv4 address")
        if not (mapped or address).is_global:
            raise Refused("host resolves to an address that is not public")
    return Target("https", host, port, tuple(addresses))
