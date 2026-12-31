"""The features still work in every build. A fix that breaks the feature is not a fix."""

from __future__ import annotations

import tarfile

from notesapi.testkit import as_user


def test_requests_without_a_token_are_refused(any_lab):
    status, _ = as_user(any_lab, token="wrong").call("GET", "/me")
    assert status == 401


def test_a_user_sees_their_own_notes(any_lab):
    alice = as_user(any_lab)
    assert alice.call("GET", "/me") == (200, {"name": "alice", "role": "user"})
    _, listed = alice.call("GET", "/notes")
    assert [note["title"] for note in listed["notes"]] == ["Shopping list", "Sprint goals"]
    status, note = alice.call("GET", "/notes/1")
    assert (status, note["owner"]) == (200, "alice")


def test_create_then_search(any_lab):
    alice = as_user(any_lab)
    status, created = alice.call("POST", "/notes", {"title": "Holiday plan", "body": "book it"})
    assert status == 201
    _, found = alice.call("GET", "/notes/search?q=Holiday")
    assert [note["id"] for note in found["notes"]] == [created["id"]]


def test_export_writes_an_archive_of_the_users_notes(any_lab):
    status, done = as_user(any_lab).call("POST", "/notes/export", {"filename": "my-notes"})
    assert (status, done["archive"], done["notes"]) == (200, "my-notes.tar.gz", 2)
    with tarfile.open(any_lab.state.export_dir / "my-notes.tar.gz") as archive:
        names = {name.removeprefix("./") for name in archive.getnames()}
    assert {"note-1.txt", "note-2.txt"} <= names


def test_import_from_the_allowed_feed(any_lab):
    url = any_lab.feed_url + "/feed/welcome.txt"
    status, note = as_user(any_lab).call("POST", "/notes/import", {"url": url})
    assert status == 201
    assert "allowed feed server" in note["body"]


def test_an_admin_can_use_the_admin_routes(any_lab):
    admin = as_user(any_lab, token=any_lab.state.admin_token)
    status, users = admin.call("GET", "/admin/users")
    assert status == 200
    assert {"name": "bob", "role": "user"} in users["users"]
    assert admin.call("POST", "/admin/users/bob/role", {"role": "admin"})[0] == 200
    assert as_user(any_lab, token="bob-token").call("GET", "/me")[1]["role"] == "admin"
