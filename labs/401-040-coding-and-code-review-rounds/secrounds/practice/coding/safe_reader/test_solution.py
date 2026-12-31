"""Tests for coding prompt 1. Run against your own answer with IMPL=attempt."""

import os

import pytest

from secrounds.practice.coding._impl import load

impl = load("secrounds.practice.coding.safe_reader")
read_under, Refused = impl.read_under, impl.Refused


@pytest.fixture
def base(tmp_path):
    """A base directory with one file, and a sibling directory whose name shares its prefix."""
    files = tmp_path / "files"
    (files / "sub").mkdir(parents=True)
    (files / "hello.txt").write_bytes(b"hello")
    (files / "sub" / "deep.txt").write_bytes(b"deep")
    (tmp_path / "files-private").mkdir()
    (tmp_path / "files-private" / "key.txt").write_bytes(b"example-secret-value")
    (tmp_path / "outside.txt").write_bytes(b"outside")
    return files


def test_reads_a_file_inside_the_base(base):
    assert read_under(str(base), "hello.txt") == b"hello"
    assert read_under(str(base), "sub/deep.txt") == b"deep"


def test_dot_dot_that_stays_inside_is_allowed(base):
    assert read_under(str(base), "sub/../hello.txt") == b"hello"


def test_dot_dot_out_of_base_is_refused(base):
    with pytest.raises(Refused):
        read_under(str(base), "../outside.txt")
    with pytest.raises(Refused):
        read_under(str(base), "sub/../../outside.txt")


def test_absolute_path_is_refused(base, tmp_path):
    with pytest.raises(Refused):
        read_under(str(base), str(tmp_path / "outside.txt"))
    with pytest.raises(Refused):
        read_under(str(base), str(base / "hello.txt"))


def test_sibling_directory_with_the_same_prefix_is_refused(base):
    with pytest.raises(Refused):
        read_under(str(base), "../files-private/key.txt")


def test_symlink_out_of_base_is_refused(base, tmp_path):
    os.symlink(tmp_path / "outside.txt", base / "link.txt")
    os.symlink(tmp_path / "files-private", base / "linked-dir")
    with pytest.raises(Refused):
        read_under(str(base), "link.txt")
    with pytest.raises(Refused):
        read_under(str(base), "linked-dir/key.txt")


def test_symlink_that_stays_inside_the_base_is_allowed(base):
    os.symlink(base / "hello.txt", base / "alias.txt")
    assert read_under(str(base), "alias.txt") == b"hello"


def test_base_reached_through_a_symlink_still_works(base, tmp_path):
    os.symlink(base, tmp_path / "base-link")
    assert read_under(str(tmp_path / "base-link"), "hello.txt") == b"hello"
    with pytest.raises(Refused):
        read_under(str(tmp_path / "base-link"), "../outside.txt")


def test_nul_byte_is_refused(base):
    with pytest.raises(Refused):
        read_under(str(base), "hello.txt\x00.png")


@pytest.mark.parametrize("path", ["", ".", "sub/..", "sub", "sub/"])
def test_empty_path_base_itself_and_directories_are_refused(base, path):
    with pytest.raises(Refused):
        read_under(str(base), path)


def test_missing_file_is_refused(base):
    with pytest.raises(Refused):
        read_under(str(base), "no-such-file.txt")


def test_file_larger_than_the_limit_is_refused(base):
    (base / "big.bin").write_bytes(b"x" * 11)
    with pytest.raises(Refused):
        read_under(str(base), "big.bin", max_bytes=10)


def test_file_exactly_at_the_limit_is_returned(base):
    (base / "ten.bin").write_bytes(b"x" * 10)
    assert read_under(str(base), "ten.bin", max_bytes=10) == b"x" * 10


@pytest.mark.parametrize("path", ["../outside.txt", "no-such-file.txt", "sub", "link.txt"])
def test_refusal_message_does_not_show_the_resolved_path(base, tmp_path, path):
    os.symlink(tmp_path / "outside.txt", base / "link.txt")
    with pytest.raises(Refused) as caught:
        read_under(str(base), path)
    message = str(caught.value)
    assert str(tmp_path) not in message
    assert os.path.realpath(tmp_path) not in message
    assert "outside.txt" not in message


def test_refused_is_a_value_error():
    assert issubclass(Refused, ValueError)
