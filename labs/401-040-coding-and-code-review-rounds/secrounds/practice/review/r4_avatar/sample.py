"""Import a profile picture from a URL the user gives us."""

from __future__ import annotations

import urllib.request
from collections.abc import Callable
from pathlib import Path

AVATAR_DIR = Path("/var/lib/shop/avatars")
MAX_BYTES = 2 * 1024 * 1024

# The first bytes of each image format we accept.
IMAGE_SIGNATURES = {
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpg",
    b"GIF87a": "gif",
    b"GIF89a": "gif",
}


def _fetch(url: str) -> bytes:
    """Download at most one byte more than the size limit, so a large file is noticed."""
    with urllib.request.urlopen(url, timeout=5) as response:
        return response.read(MAX_BYTES + 1)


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
    fetch: Callable[[str], bytes] = _fetch,
    avatar_dir: Path = AVATAR_DIR,
) -> Path:
    """Download the image at ``image_url`` and save it as the user's avatar.

    ``filename`` is the name the user's browser sent for the picture. Returns the saved path.
    """
    if not image_url.startswith("http"):
        raise ValueError("image_url must be an http(s) URL")
    data = fetch(image_url)
    if len(data) > MAX_BYTES:
        raise ValueError("image is too large")
    if _image_type(data) is None:
        raise ValueError("not a supported image type")
    folder = avatar_dir / str(user_id)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / filename
    target.write_bytes(data)
    return target
