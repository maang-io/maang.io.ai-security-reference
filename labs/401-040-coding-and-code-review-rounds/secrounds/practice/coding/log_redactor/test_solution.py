"""Tests for coding prompt 5. Run against your own answer with IMPL=attempt.

Every secret here is an obviously fake value.
"""

import time

import pytest

from secrounds.practice.coding._impl import load

impl = load("secrounds.practice.coding.log_redactor")
redact = impl.redact

SECRET = "example-secret-value"
FAKE_JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJleGFtcGxlIn0.ZXhhbXBsZS1zaWduYXR1cmU"
FAKE_PEM = "-----BEGIN PRIVATE KEY-----ZXhhbXBsZS1rZXktYm9keQ==-----END PRIVATE KEY-----"

SAMPLES = [
    f"login ok user=alice password={SECRET} ip=203.0.113.9",
    f"config: db_password: {SECRET}",
    f'{{"user": "alice", "password": "{SECRET}", "n": 3}}',
    f"{{'api_key': '{SECRET}'}}",
    f'secret="{SECRET} with spaces" next=1',
    f'token="unterminated {SECRET}',
    f"Authorization: Bearer {SECRET}",
    "authorization=Basic ZXhhbXBsZTpleGFtcGxl",
    f"authorization: Token {SECRET}",
    f'Authorization: Digest username="u", response="{SECRET}", qop=auth',
    f"authorization: {SECRET} trailing words",
    f"authorization: Custom {SECRET}",
    f'{{"authorization": "Bearer {SECRET}", "n": 3}}',
    f"aws_secret_access_key={SECRET} region=eu-west-1",
    ("token=a " * 2048)[: 16_384 - 6] + "TAIL99",
    f"Cookie: session={SECRET}; theme=dark",
    f"Set-Cookie: sid={SECRET}; Path=/; HttpOnly",
    f"connecting to postgres://app:{SECRET}@db.example:5432/main",
    f"https://token:{SECRET}@host.example/path",
    f"loaded key {FAKE_PEM} from disk",
    f"api_key: {FAKE_PEM}",
    f"-----BEGIN RSA PRIVATE KEY-----{SECRET}",
    f"got {FAKE_JWT} from client",
    f"Authorization: Bearer {FAKE_JWT}",
    f"GET /cb?access_token={SECRET}&state=xyz 200",
    f"first\r\nsecond password={SECRET}\nthird",
    f"passwd={SECRET}\\",
    "token bucket refilled for client 42",
    "a" * 20_000 + f" password={SECRET}",
    f"password={SECRET} " * 3000,
]


@pytest.mark.parametrize(
    "line, expected",
    [
        (
            f"user=alice password={SECRET} ip=203.0.113.9",
            "user=alice password=[REDACTED] ip=203.0.113.9",
        ),
        (f"passwd: {SECRET}", "passwd: [REDACTED]"),
        (f"SECRET = {SECRET}", "SECRET = [REDACTED]"),
        (f"apikey={SECRET}", "apikey=[REDACTED]"),
        (f"API_KEY={SECRET}", "API_KEY=[REDACTED]"),
        (f"token={SECRET}", "token=[REDACTED]"),
        ("password=p&ss,w;rd next=1", "password=[REDACTED] next=1"),
        (f"GET /cb?access_token={SECRET}&state=xyz 200", "GET /cb?access_token=[REDACTED] 200"),
    ],
)
def test_key_value_pair_keeps_the_key_and_loses_the_value(line, expected):
    assert redact(line) == expected


@pytest.mark.parametrize(
    "key",
    [
        "db_password",
        "access_token",
        "client_secret",
        "X-Api-Key",
        "secret_key",
        "private_key",
        "aws_secret_access_key",
        "AWS_SECRET_ACCESS_KEY",
    ],
)
def test_sensitive_word_as_a_key_suffix_is_redacted(key):
    assert redact(f"{key}={SECRET} ok") == f"{key}=[REDACTED] ok"
    assert redact(f"{key}: {SECRET}") == f"{key}: [REDACTED]"


def test_json_style_pair_is_redacted_and_stays_readable():
    line = f'{{"user": "alice", "password": "{SECRET}", "n": 3}}'
    assert redact(line) == '{"user": "alice", "password": "[REDACTED]", "n": 3}'
    assert redact(f"{{'api_key':'{SECRET}'}}") == "{'api_key':'[REDACTED]'}"


def test_quoted_value_with_spaces_and_escaped_quotes_is_fully_redacted():
    assert redact(f'password="{SECRET} with spaces" next=1') == 'password="[REDACTED]" next=1'
    assert redact(f'password="a\\"{SECRET}" next=1') == 'password="[REDACTED]" next=1'
    assert SECRET not in redact(f'password="never closed {SECRET}')


def test_authorization_header_keeps_the_scheme_and_loses_the_credential():
    assert redact(f"Authorization: Bearer {SECRET}") == "Authorization: Bearer [REDACTED]"
    assert redact("authorization: Basic ZXhhbXBsZTpleGFtcGxl") == "authorization: Basic [REDACTED]"
    assert redact(f"Proxy-Authorization={SECRET}") == "Proxy-Authorization=[REDACTED]"


def test_authorization_value_is_redacted_to_the_end_of_the_line_for_every_scheme():
    assert redact(f"authorization: Token {SECRET}") == "authorization: Token [REDACTED]"
    digest = f'Authorization: Digest username="u", response="{SECRET}", qop=auth'
    assert redact(digest) == "Authorization: Digest [REDACTED]"
    # An unknown first word may be the credential itself, so it is not kept.
    assert redact(f"authorization: Custom {SECRET}") == "authorization: [REDACTED]"
    assert redact(f"authorization: {SECRET} more words") == "authorization: [REDACTED]"
    # A quoted value ends at its quote, so the rest of a JSON line stays readable.
    line = f'{{"authorization": "Bearer {SECRET}", "n": 3}}'
    assert redact(line) == '{"authorization": "[REDACTED]", "n": 3}'
    assert redact("authorization: ") == "authorization: "
    # A scheme word is kept only after an authorization key. Here it is the whole password.
    assert redact("password=basic next=1") == "password=[REDACTED] next=1"


def test_cookie_headers_are_redacted_to_the_end_of_the_line():
    assert redact(f"Cookie: session={SECRET}; theme=dark") == "Cookie: [REDACTED]"
    assert redact(f"Set-Cookie: sid={SECRET}; Path=/; HttpOnly") == "Set-Cookie: [REDACTED]"


def test_url_userinfo_password_is_redacted_and_the_host_is_kept():
    line = f"connecting to postgres://app:{SECRET}@db.example:5432/main"
    assert redact(line) == "connecting to postgres://app:[REDACTED]@db.example:5432/main"
    assert redact("see https://docs.example:8443/a@b") == "see https://docs.example:8443/a@b"


def test_pem_private_key_block_is_redacted():
    assert redact(f"loaded {FAKE_PEM} ok") == (
        "loaded -----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY----- ok"
    )
    assert SECRET not in redact(f"-----BEGIN RSA PRIVATE KEY-----\n{SECRET}\n{SECRET}")


def test_json_web_token_shape_is_redacted_anywhere_in_the_line():
    assert redact(f"got {FAKE_JWT} from client") == "got [REDACTED] from client"
    assert redact("eyJ is how base64 of a JSON object starts") == (
        "eyJ is how base64 of a JSON object starts"
    )


@pytest.mark.parametrize(
    "line",
    [
        "token bucket refilled for client 42",
        "password policy updated by admin",
        "user alice logged in from 203.0.113.9",
        "GET /api/items?id=5&sort=asc 200 12ms",
        "retrying in 5s: attempt 2 of 3",
        "token_count=5 secret_santa=on cookies=3",
        "",
    ],
)
def test_ordinary_lines_are_unchanged(line):
    assert redact(line) == line


def test_line_breaks_are_escaped_so_a_value_cannot_forge_a_second_line():
    forged = "user=bob\r\n2030-01-01 INFO login ok user=admin"
    out = redact(forged)
    assert "\r" not in out and "\n" not in out
    assert out == "user=bob\\r\\n2030-01-01 INFO login ok user=admin"


def test_long_line_is_truncated_with_a_visible_marker():
    out = redact("a" * 20_000)
    assert out == "a" * 16_384 + "...[truncated]"
    exact = "b" * 16_384
    assert redact(exact) == exact
    # A secret in the kept part is still redacted, and the result stays within the cap.
    out = redact(f"password={SECRET} " + "a" * 20_000)
    assert out.startswith("password=[REDACTED] aaa") and out.endswith("...[truncated]")
    many = redact(f"token={SECRET} " * 5000)
    assert SECRET not in many and many.endswith("...[truncated]")
    assert len(many) <= 16_384 + len("...[truncated]")


def test_line_cut_because_redaction_made_it_longer_also_gets_the_marker():
    """The input fits the cap, but "token=a" grows to "token=[REDACTED]" and no longer fits."""
    line = ("token=a " * 2048)[: 16_384 - 6] + "TAIL99"
    assert len(line) == 16_384
    out = redact(line)
    assert "TAIL99" not in out and out.endswith("...[truncated]")
    assert len(out) <= 16_384 + len("...[truncated]")
    assert redact(out) == out


@pytest.mark.parametrize("line", SAMPLES)
def test_redacting_twice_gives_the_same_result_as_once(line):
    once = redact(line)
    assert redact(once) == once


@pytest.mark.parametrize("line", [sample for sample in SAMPLES if SECRET in sample])
def test_no_sample_keeps_its_secret(line):
    assert SECRET not in redact(line)


HOSTILE = {
    "long word": "a" * 200_000,
    "repeated key word": "password" * 25_000,
    "repeated empty pair": "password=" * 22_000,
    "key then spaces": "token" + " " * 200_000,
    "open quote and backslashes": 'secret="' + "\\" * 200_000,
    "alternating quotes": "token=\"'" * 25_000,
    "jwt prefix run": "eyJ" * 66_000,
    "jwt two segments": "eyJa." * 40_000,
    "jwt dots": "eyJ" + "." * 200_000,
    "userinfo no at sign": "://a:" + "b" * 200_000,
    "userinfo repeated": "://a:b" * 33_000,
    "pem begin repeated": "-----BEGIN PRIVATE KEY-----" * 7_500,
    "pem almost end": "-----BEGIN PRIVATE KEY-----" + "-----END PRIVATE KEY" * 10_000,
    "cookie repeated": "cookie=" * 28_000,
    "bearer spaces": "authorization: Bearer" + " " * 200_000,
    "bearer repeated": "authorization=Bearer " * 9_500,
    "authorization repeated": "authorization" * 15_500,
    "authorization open quote": 'authorization="' * 13_500,
    "authorization then spaces": "authorization:" + " " * 200_000,
    "key word repeated": "secret_access_key" * 12_000,
    "line breaks": "\r\n" * 100_000,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_200k_line_finishes_quickly(name):
    line = HOSTILE[name]
    assert len(line) >= 195_000
    started = time.perf_counter()
    out = redact(line)
    assert time.perf_counter() - started < 2.0
    assert len(out) <= 16_384 + len("...[truncated]")


@pytest.mark.parametrize("name", HOSTILE)
def test_patterns_are_linear_even_without_the_length_cap(name):
    """The cap hides slow patterns, so this test runs the patterns on the full 200k line.

    It needs a function `_apply_rules(text) -> str` that runs the patterns with no cap.
    If your attempt has no such function, the test is skipped.
    """
    apply_rules = getattr(impl, "_apply_rules", None)
    if apply_rules is None:
        pytest.skip("no _apply_rules function in this implementation")
    started = time.perf_counter()
    apply_rules(HOSTILE[name])
    assert time.perf_counter() - started < 2.0
