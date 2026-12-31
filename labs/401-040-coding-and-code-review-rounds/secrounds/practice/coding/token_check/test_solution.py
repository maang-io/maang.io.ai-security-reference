"""Tests for coding prompt 3. Run against your own answer with IMPL=attempt."""

import hmac
import secrets

import pytest

from secrounds.practice.coding._impl import load

TokenStore = load("secrounds.practice.coding.token_check").TokenStore


class FakeClock:
    def __init__(self) -> None:
        self.now = 1_700_000_000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def store(clock):
    return TokenStore(clock=clock)


@pytest.fixture
def comparisons(monkeypatch):
    """Count calls to the constant-time comparison.

    Call it as `hmac.compare_digest(...)` or `secrets.compare_digest(...)` in your attempt.
    A name imported with `from hmac import compare_digest` cannot be counted here.
    """
    calls: list[tuple[type, type]] = []
    real = hmac.compare_digest

    def counting(a, b):
        calls.append((type(a), type(b)))
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", counting)
    monkeypatch.setattr(secrets, "compare_digest", counting)
    return calls


def test_issued_token_verifies_and_returns_the_subject(store):
    token = store.issue("alice", 60)
    assert store.verify(token) == "alice"
    assert store.verify(token) == "alice"  # verifying does not use the token up


def test_token_has_an_id_part_and_a_long_secret_part(store):
    token_id, dot, secret = store.issue("alice", 60).partition(".")
    assert dot == "." and token_id and len(secret) >= 32
    assert token_id in store._records


def test_each_token_is_different(store):
    tokens = {store.issue("alice", 60) for _ in range(50)}
    assert len(tokens) == 50


def test_wrong_secret_is_refused(store):
    token_id, _, secret = store.issue("alice", 60).partition(".")
    changed = ("A" if secret[0] != "A" else "B") + secret[1:]
    assert store.verify(f"{token_id}.{changed}") is None
    assert store.verify(f"{token_id}.{secret}x") is None


def test_secret_from_one_token_does_not_open_another(store):
    id_a, _, _ = store.issue("alice", 60).partition(".")
    _, _, secret_b = store.issue("bob", 60).partition(".")
    assert store.verify(f"{id_a}.{secret_b}") is None


def test_unknown_id_is_refused(store):
    _, _, secret = store.issue("alice", 60).partition(".")
    assert store.verify(f"no-such-id.{secret}") is None


def test_token_expires_at_exactly_the_expiry_time(store, clock):
    token = store.issue("alice", 60)
    clock.now += 59.999
    assert store.verify(token) == "alice"
    clock.now += 0.001  # now == expiry: `>=` means expired
    assert store.verify(token) is None
    clock.now += 3600
    assert store.verify(token) is None


def test_revoked_token_is_refused_and_others_still_work(store):
    token_a, token_b = store.issue("alice", 60), store.issue("bob", 60)
    store.revoke(token_a.partition(".")[0])
    assert store.verify(token_a) is None
    assert store.verify(token_b) == "bob"
    store.revoke("no-such-id")  # not an error


@pytest.mark.parametrize(
    "bad",
    [
        "",
        ".",
        "nodot",
        "id.",
        ".secret",
        "é.secret",
        "id.sécret",
        "a." + "x" * 600,
        None,
        42,
        b"a.b",
    ],
)
def test_malformed_input_returns_none_and_never_raises(store, bad):
    store.issue("alice", 60)
    assert store.verify(bad) is None


@pytest.mark.parametrize("ttl", [0, -1, float("nan"), float("inf"), float("-inf")])
def test_ttl_that_is_not_positive_and_finite_raises(store, ttl):
    with pytest.raises(ValueError):
        store.issue("alice", ttl)
    assert store._records == {}


def test_store_never_holds_the_secret(store):
    token = store.issue("alice", 60)
    _, _, secret = token.partition(".")
    for token_id, record in store._records.items():
        held = repr(token_id) + repr(record) + repr(getattr(record, "__dict__", ""))
        assert secret not in held
        assert token not in held


def test_digest_is_compared_in_constant_time_on_bytes(store, comparisons):
    token = store.issue("alice", 60)
    assert store.verify(token) == "alice"
    assert len(comparisons) == 1
    assert comparisons[0] == (bytes, bytes)


def test_unknown_id_does_the_same_comparison_work_as_a_known_id(store, comparisons):
    token_id, _, secret = store.issue("alice", 60).partition(".")
    store.verify(f"{token_id}.wrong-secret")
    known = len(comparisons)
    store.verify(f"no-such-id.{secret}")
    assert known == 1
    assert len(comparisons) - known == 1


def test_expired_token_gives_the_same_answer_as_an_unknown_one(store, clock):
    token = store.issue("alice", 1)
    clock.now += 5
    assert store.verify(token) is store.verify("no-such-id.no-such-secret") is None
