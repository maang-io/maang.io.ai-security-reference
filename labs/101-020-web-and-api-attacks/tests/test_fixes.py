"""One regression test per fix. These are the tests the lab asks you to write.

Each test states the rule the fix enforces, not the one payload the exploit used. They
run against fixed.py, and against notesapi/mine.py when it exists.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import quote

import pytest
from notesapi import fixed, render, ssrf_denylist
from notesapi.core import ApiError, User
from notesapi.stubs import SECRET_MARKER
from notesapi.testkit import SAFE_BUILDS, as_user, build_name

# --- 1. SQL injection: search text is data ------------------------------------------------


@pytest.mark.parametrize("text", ["'", "' OR '1'='1", "' UNION SELECT 1, 2, 3, 4 --", "%' --"])
def test_search_treats_quotes_as_text(safe_lab, text):
    status, found = as_user(safe_lab).call("GET", "/notes/search?q=" + quote(text))
    assert status == 200  # not a 500 with a SQL error
    assert found == {"notes": []}


def test_search_finds_a_title_that_holds_a_quote(safe_lab):
    alice = as_user(safe_lab)
    alice.call("POST", "/notes", {"title": "Bob's birthday", "body": "cake"})
    _, found = alice.call("GET", "/notes/search?q=Bob%27s")
    assert [note["title"] for note in found["notes"]] == ["Bob's birthday"]


# --- 2. Command injection: the file name is one argument ----------------------------------


@pytest.mark.parametrize(
    "filename", ["x; echo hi", "$(id)", "`id`", "a|b", "../../escape", "-rf", "a b", "", "a" * 65]
)
def test_export_refuses_a_filename_outside_the_safe_set(safe_lab, filename):
    status, reply = as_user(safe_lab).call("POST", "/notes/export", {"filename": filename})
    assert status == 400
    assert not list(safe_lab.state.export_dir.glob("*.tar.gz"))
    assert "log" not in reply


# --- 3. Object-level access: every read names the owner -----------------------------------


def test_another_users_note_looks_like_a_missing_note(safe_lab):
    alice = as_user(safe_lab)
    theirs = alice.call("GET", "/notes/3")  # bob's note
    missing = alice.call("GET", "/notes/999")
    assert theirs == missing == (404, {"error": "no such note"})


def test_the_owner_can_still_read_the_note(safe_lab):
    status, note = as_user(safe_lab, token="bob-token").call("GET", "/notes/3")
    assert (status, note["owner"]) == (200, "bob")


# --- 4. Function-level access: deny by default --------------------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [("GET", "/admin/users", None), ("POST", "/admin/users/alice/role", {"role": "admin"})],
)
def test_admin_routes_refuse_a_normal_user(safe_lab, method, path, body):
    alice = as_user(safe_lab)
    assert alice.call(method, path, body)[0] == 403
    assert alice.call("GET", "/me")[1]["role"] == "user"


@pytest.mark.parametrize("app", SAFE_BUILDS, ids=build_name)
def test_a_handler_nobody_listed_is_closed_to_everyone(app):
    assert not app.allowed(User("alice", "user"), "a_route_added_next_month")
    assert not app.allowed(User("admin", "admin"), "a_route_added_next_month")


def test_every_route_of_the_fixed_build_has_a_role_decision():
    assert {r.handler.__name__ for r in fixed.ROUTES} == set(fixed.ROLES_FOR)


# --- 5. SSRF: allow-list, then the resolved address, and no redirects ---------------------


def test_import_refuses_every_way_to_reach_the_metadata_stub(safe_lab):
    lab = safe_lab
    port = lab.metadata.server_address[1]
    secret = f"{lab.metadata_url}/metadata/credentials"
    urls = [
        secret,
        f"http://localhost:{port}/metadata/credentials",
        f"http://2130706433:{port}/metadata/credentials",
        f"http://127.1:{port}/metadata/credentials",
        f"http://[::ffff:7f00:1]:{port}/metadata/credentials",
        f"http://feed@127.0.0.1:{port}/metadata/credentials",
        f"{lab.feed_url}/redirect?to={secret}",
        "file:///etc/hostname",
        "gopher://127.0.0.1/",
    ]
    for url in urls:
        status, reply = as_user(lab).call("POST", "/notes/import", {"url": url})
        assert status == 403, url
        assert SECRET_MARKER not in str(reply)
    _, listed = as_user(lab).call("GET", "/notes")
    assert len(listed["notes"]) == 2  # nothing was imported


ALLOWED = frozenset({("feeds.partner.test", 80)})


def resolver_returning(*addresses: str):
    return lambda host, port: [ipaddress.ip_address(a) for a in addresses]


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "169.254.169.254", "10.0.0.8", "192.168.1.1", "::1", "::ffff:10.0.0.8"],
)
def test_an_allowed_name_that_resolves_to_an_internal_address_is_refused(address):
    with pytest.raises(ApiError, match="internal address") as refused:
        fixed.check_import_url(
            "http://feeds.partner.test/a.txt", ALLOWED, resolver=resolver_returning(address)
        )
    assert refused.value.status == 403


def test_one_internal_address_among_public_ones_is_enough_to_refuse():
    resolver = resolver_returning("93.184.215.14", "169.254.169.254")
    with pytest.raises(ApiError, match="internal address"):
        fixed.check_import_url("http://feeds.partner.test/a.txt", ALLOWED, resolver=resolver)


def test_an_allowed_name_with_a_public_address_passes_and_is_pinned():
    checked = fixed.check_import_url(
        "http://feeds.partner.test/a.txt?page=2",
        ALLOWED,
        resolver=resolver_returning("93.184.215.14"),
    )
    assert checked == ("feeds.partner.test", "93.184.215.14", 80, "/a.txt?page=2")


def test_a_name_off_the_allow_list_is_refused_before_any_lookup():
    def no_lookup(host, port):
        raise AssertionError("resolved a host that is not on the allow-list")

    with pytest.raises(ApiError, match="allow-list"):
        fixed.check_import_url("http://other.test/a.txt", ALLOWED, resolver=no_lookup)


@pytest.mark.parametrize(
    ("address", "internal"),
    [
        ("127.0.0.1", True),
        ("169.254.169.254", True),
        ("10.1.2.3", True),
        ("172.16.0.1", True),
        ("192.168.0.1", True),
        ("100.64.0.1", True),
        ("0.0.0.0", True),
        ("::1", True),
        ("fe80::1", True),
        ("fd00::1", True),
        ("::ffff:127.0.0.1", True),
        ("224.0.0.1", True),
        ("93.184.215.14", False),
        ("2606:4700:4700::1111", False),
    ],
)
def test_is_internal(address, internal):
    assert fixed.is_internal(ipaddress.ip_address(address)) is internal


# --- Snippets the lessons quote -----------------------------------------------------------


def test_a_deny_list_misses_other_spellings_of_loopback():
    missed = [url for url in ssrf_denylist.SPELLINGS if not ssrf_denylist.denylist_blocks(url)]
    assert len(missed) == 4
    for url in ssrf_denylist.SPELLINGS:
        assert ssrf_denylist.connects_to(url) == "127.0.0.1"
        assert ssrf_denylist.allowlist_blocks(url)


def test_escaping_turns_markup_into_text():
    payload = "<img src=x onerror=alert(1)>"
    assert payload in render.note_card_unsafe(payload)
    assert "<img" not in render.note_card(payload)
    assert render.note_card("Tea & rice") == "<h2>Tea &amp; rice</h2>"
