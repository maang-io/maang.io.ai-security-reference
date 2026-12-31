"""Why a deny-list does not fix server-side request forgery. A snippet for the lesson.

The first fix most people write for the import bug is a list of bad strings. This module
holds that fix and several ways to write "127.0.0.1" that the list does not contain.
Nothing here sends a request. It only asks the operating system what each host means.

Run it:   uv run python -m notesapi.ssrf_denylist
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from notesapi.core import ApiError
from notesapi.fixed import check_import_url

BLOCKED_WORDS = ("127.0.0.1", "localhost", "169.254.169.254")


def denylist_blocks(url: str) -> bool:
    """The tempting fix: refuse a URL that contains a known bad host."""
    return any(word in url.lower() for word in BLOCKED_WORDS)


# Other spellings of the loopback address. Each reaches the same server as 127.0.0.1.
SPELLINGS = [
    "http://127.0.0.1:8021/metadata/credentials",
    "http://2130706433:8021/metadata/credentials",  # the address as one decimal number
    "http://0x7f000001:8021/metadata/credentials",  # the same number in hex
    "http://127.1:8021/metadata/credentials",  # short form
    "http://[::ffff:7f00:1]:8021/metadata/credentials",  # IPv4 inside an IPv6 address
]


def connects_to(url: str) -> str:
    """The address the operating system would connect to for this URL's host."""
    host = urlsplit(url).hostname or ""
    info = socket.getaddrinfo(host, 80, type=socket.SOCK_STREAM)[0]
    address = ipaddress.ip_address(info[4][0])
    return str(getattr(address, "ipv4_mapped", None) or address)


def allowlist_blocks(url: str) -> bool:
    """The fixed build's check, with the lab's feed stub as the only allowed destination."""
    try:
        check_import_url(url, frozenset({("127.0.0.1", 8022)}))
    except ApiError:
        return True
    return False


if __name__ == "__main__":
    print(f"{'URL host':<22} {'connects to':<12} {'deny-list':<10} allow-list")
    for spelling in SPELLINGS:
        host = urlsplit(spelling).netloc.rsplit(":", 1)[0]
        deny = "blocked" if denylist_blocks(spelling) else "ALLOWED"
        allow = "blocked" if allowlist_blocks(spelling) else "ALLOWED"
        print(f"{host:<22} {connects_to(spelling):<12} {deny:<10} {allow}")
