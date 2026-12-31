"""Review sample 6: this code is fine. The tests show the properties that make it so."""

from __future__ import annotations

import sqlite3

import pytest

from secrounds.practice.review.r6_attachments import sample

ADA = sample.User(id=1, org_id=100)
DEE = sample.User(id=2, org_id=200)


def make_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(sample.SCHEMA)
    db.executemany("INSERT INTO tickets VALUES (?, ?)", [(10, 100), (11, 100), (20, 200)])
    db.executemany(
        "INSERT INTO attachments VALUES (?, ?, ?, ?)",
        [
            (1, 10, "invoice.pdf", "a1b2c3.bin"),
            (2, 10, "photo.png", "d4e5f6.bin"),
            (3, 11, "log.txt", "0a0b0c.bin"),
            (4, 20, "contract.pdf", "9f8e7d.bin"),
        ],
    )
    return db


def test_a_user_gets_the_requested_attachments_of_their_own_ticket():
    found = sample.get_attachments(make_db(), ADA, 10, [2, 1, 2])
    assert [(a.id, a.display_name) for a in found] == [(1, "invoice.pdf"), (2, "photo.png")]


def test_an_attachment_of_another_organisations_ticket_is_refused():
    with pytest.raises(LookupError):
        sample.get_attachments(make_db(), ADA, 20, [4])


def test_an_attachment_id_from_another_ticket_is_not_returned():
    """The ticket is the user's own, and ids 3 and 4 belong to other tickets."""
    found = sample.get_attachments(make_db(), ADA, 10, [1, 3, 4])
    assert [a.id for a in found] == [1]


def test_the_number_of_ids_is_capped():
    db = make_db()
    with pytest.raises(ValueError):
        sample.get_attachments(db, ADA, 10, [])
    with pytest.raises(ValueError):
        sample.get_attachments(db, ADA, 10, list(range(1, sample.MAX_IDS + 2)))
    assert sample.get_attachments(db, ADA, 10, list(range(1, sample.MAX_IDS + 1)))


def test_a_value_in_the_id_list_is_bound_and_never_becomes_sql():
    """Only question marks are formatted into the statement. A text value matches no row."""
    assert sample.get_attachments(make_db(), ADA, 10, ["1 OR 1=1"]) == []


def test_a_stored_file_is_opened(tmp_path):
    base = tmp_path / "attachments"
    base.mkdir()
    (base / "a1b2c3.bin").write_bytes(b"invoice")
    with sample.open_attachment(base, "a1b2c3.bin") as handle:
        assert handle.read() == b"invoice"


def test_a_stored_name_that_resolves_outside_the_base_is_refused(tmp_path):
    base = tmp_path / "attachments"
    base.mkdir()
    (tmp_path / "other.txt").write_bytes(b"not an attachment")
    for name in ("../other.txt", str(tmp_path / "other.txt")):
        with pytest.raises(LookupError):
            sample.open_attachment(base, name)


def test_a_link_inside_the_base_that_points_outside_is_refused(tmp_path):
    base = tmp_path / "attachments"
    base.mkdir()
    (tmp_path / "other.txt").write_bytes(b"not an attachment")
    (base / "link.bin").symlink_to(tmp_path / "other.txt")
    with pytest.raises(LookupError):
        sample.open_attachment(base, "link.bin")


def test_a_folder_whose_name_starts_like_the_base_is_outside_it(tmp_path):
    """``attachments-old`` is a sibling of ``attachments``, not a child of it."""
    base = tmp_path / "attachments"
    base.mkdir()
    sibling = tmp_path / "attachments-old"
    sibling.mkdir()
    (sibling / "x.bin").write_bytes(b"old")
    with pytest.raises(LookupError):
        sample.open_attachment(base, "../attachments-old/x.bin")


def test_a_missing_file_is_refused(tmp_path):
    with pytest.raises(LookupError):
        sample.open_attachment(tmp_path, "missing.bin")
