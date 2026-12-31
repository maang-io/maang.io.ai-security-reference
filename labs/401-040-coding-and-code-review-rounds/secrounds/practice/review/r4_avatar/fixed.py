"""Import a profile picture from a URL the user gives us."""

from __future__ import annotations

import http.client
import ipaddress
import secrets
import socket
import ssl
from collections.abc import Callable, Collection
from pathlib import Path
from urllib.parse import urlsplit

AVATAR_DIR = Path("/var/lib/shop/avatars")
MAX_BYTES = 2 * 1024 * 1024

# The image hosts we agree to download from. Configuration, not user input.
ALLOWED_HOSTS = frozenset({"images.shop.example", "avatars.partner.example"})

# The first bytes of each image format we accept.
IMAGE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
}


def _resolve(host: str) -> list[str]:
    """Return every address the host name resolves to."""
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


def _fetch(url: str, address: str) -> bytes:
    """Download from ``address``, the address that was checked, and follow no redirect.

    The TLS certificate is still checked against the host name in the URL.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    raw = socket.create_connection((address, 443), timeout=5)
    with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as tls:
        connection = http.client.HTTPSConnection(host, timeout=5)
        connection.sock = tls
        connection.request("GET", path, headers={"Host": host})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"image host answered {response.status}")
        return response.read(MAX_BYTES + 1)


def _checked_host(image_url: str, allowed_hosts: Collection[str]) -> str:
    """Return the host of an https URL on the allow-list, or raise ``ValueError``."""
    parts = urlsplit(image_url)
    if parts.scheme != "https":
        raise ValueError("image_url must be an https URL")
    if parts.username or parts.password or parts.port not in (None, 443):
        raise ValueError("image_url must not carry a login or a port")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise ValueError("image host is not on the allow-list")
    return host


def _public_address(host: str, resolver: Callable[[str], list[str]]) -> str:
    """Resolve the host once and return an address, refusing any that is not public."""
    addresses = resolver(host)
    if not addresses:
        raise ValueError("image host did not resolve")
    for text in addresses:
        address = ipaddress.ip_address(text)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if not address.is_global:
            raise ValueError("image host resolves to an address that is not public")
    return addresses[0]


def _image_type(data: bytes) -> str | None:
    for signature, kind in IMAGE_SIGNATURES.items():
        if data.startswith(signature):
            return kind
    return None


def import_avatar(
    user_id: int,
    image_url: str,
    filename: str,
    *,
    fetch: Callable[[str, str], bytes] = _fetch,
    avatar_dir: Path = AVATAR_DIR,
    allowed_hosts: Collection[str] = ALLOWED_HOSTS,
    resolver: Callable[[str], list[str]] = _resolve,
) -> Path:
    """Download the image at ``image_url`` and save it as the user's avatar.

    ``filename`` is the name the user's browser sent for the picture. It is not used:
    the stored name is random and the extension comes from the image bytes.
    Returns the saved path.
    """
    host = _checked_host(image_url, allowed_hosts)
    address = _public_address(host, resolver)
    data = fetch(image_url, address)
    if len(data) > MAX_BYTES:
        raise ValueError("image is too large")
    kind = _image_type(data)
    if kind is None:
        raise ValueError("not a supported image type")
    folder = avatar_dir / str(int(user_id))
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / f"{secrets.token_hex(16)}.{kind}"
    target.write_bytes(data)
    return target
