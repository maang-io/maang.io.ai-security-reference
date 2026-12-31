"""Review sample 4: the properties a reviewer should ask for, checked on both versions.

Nothing here touches the network. ``fetch`` and ``resolver`` are fakes, and every host
name ends in ``.example``.
"""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from secrounds.practice.review.r4_avatar import fixed, sample

BOTH = [fixed, sample]
FIXED_ONLY = [
    fixed,
    pytest.param(sample, marks=pytest.mark.xfail(strict=True, reason="the sample has this flaw")),
]

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
IMAGE_HOST = "images.shop.example"
# What the fake resolver answers. No test connects to any address.
PUBLIC_ADDRESS = "93.184.215.14"
LOOPBACK_ADDRESS = "127.0.0.1"


class FakeFetch:
    """Stands in for the downloader and records each URL it was asked for."""

    def __init__(self, data: bytes = PNG) -> None:
        self.data = data
        self.calls: list[str] = []

    def __call__(self, url: str, address: str | None = None) -> bytes:
        self.calls.append(url)
        return self.data


def run(module, tmp_path: Path, url: str, filename: str, fetch: FakeFetch, address: str) -> Path:
    """Call ``import_avatar`` with the extra settings that only the fixed version takes."""
    kwargs: dict[str, object] = {"fetch": fetch, "avatar_dir": tmp_path / "avatars"}
    parameters = inspect.signature(module.import_avatar).parameters
    if "allowed_hosts" in parameters:
        kwargs["allowed_hosts"] = {IMAGE_HOST}
    if "resolver" in parameters:
        kwargs["resolver"] = lambda host: [address]
    return module.import_avatar(7, url, filename, **kwargs)


@pytest.mark.parametrize("module", BOTH)
def test_an_image_from_the_image_host_is_saved_in_the_users_folder(module, tmp_path):
    fetch = FakeFetch()
    url = f"https://{IMAGE_HOST}/cat.png"
    saved = run(module, tmp_path, url, "cat.png", fetch, PUBLIC_ADDRESS)
    assert saved.parent == tmp_path / "avatars" / "7"
    assert saved.suffix == ".png"
    assert saved.read_bytes() == PNG
    assert fetch.calls == [url]


@pytest.mark.parametrize("module", BOTH)
def test_a_file_that_is_too_large_or_not_an_image_is_refused(module, tmp_path):
    url = f"https://{IMAGE_HOST}/cat.png"
    with pytest.raises(ValueError):
        run(module, tmp_path, url, "cat.png", FakeFetch(b"<html></html>"), PUBLIC_ADDRESS)
    too_large = PNG + b"\x00" * module.MAX_BYTES
    with pytest.raises(ValueError):
        run(module, tmp_path, url, "cat.png", FakeFetch(too_large), PUBLIC_ADDRESS)
    assert not (tmp_path / "avatars").exists()


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_url_whose_host_resolves_to_a_loopback_address_is_not_fetched(module, tmp_path):
    fetch = FakeFetch()
    with pytest.raises(ValueError):
        run(module, tmp_path, f"https://{IMAGE_HOST}/cat.png", "cat.png", fetch, LOOPBACK_ADDRESS)
    assert fetch.calls == []


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_url_on_a_host_that_is_not_on_the_allow_list_is_not_fetched(module, tmp_path):
    fetch = FakeFetch()
    with pytest.raises(ValueError):
        run(module, tmp_path, "https://intranet.test/logo.png", "logo.png", fetch, PUBLIC_ADDRESS)
    assert fetch.calls == []


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_file_name_with_a_parent_directory_segment_stays_in_the_users_folder(module, tmp_path):
    url = f"https://{IMAGE_HOST}/cat.png"
    saved = run(module, tmp_path, url, "../../outside.png", FakeFetch(), PUBLIC_ADDRESS)
    users_folder = (tmp_path / "avatars" / "7").resolve()
    assert saved.resolve().is_relative_to(users_folder)
    assert not (tmp_path / "outside.png").exists()


def test_the_fixed_version_refuses_other_addresses_that_are_not_public(tmp_path):
    """Private, link-local and IPv4-mapped IPv6 loopback answers are all refused."""
    for address in ("10.0.0.5", "169.254.10.10", "::1", "::ffff:127.0.0.1"):
        fetch = FakeFetch()
        with pytest.raises(ValueError):
            run(fixed, tmp_path, f"https://{IMAGE_HOST}/cat.png", "cat.png", fetch, address)
        assert fetch.calls == []


def test_the_fixed_version_passes_the_checked_address_to_the_fetcher(tmp_path):
    seen: list[tuple[str, str]] = []

    def fetch(url: str, address: str) -> bytes:
        seen.append((url, address))
        return PNG

    url = f"https://{IMAGE_HOST}/cat.png"
    fixed.import_avatar(
        7,
        url,
        "cat.png",
        fetch=fetch,
        avatar_dir=tmp_path,
        allowed_hosts={IMAGE_HOST},
        resolver=lambda host: [PUBLIC_ADDRESS],
    )
    assert seen == [(url, PUBLIC_ADDRESS)]
