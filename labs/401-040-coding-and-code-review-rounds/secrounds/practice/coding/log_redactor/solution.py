"""Remove secrets from one log line before it is written. A backstop, not the first control."""

import re

MAX_LINE = 16_384
MARK = "[REDACTED]"
TRUNCATED = "...[truncated]"
_FLAGS = re.IGNORECASE | re.DOTALL

# Every pattern below runs in time linear in the line. The rule followed: no repeat inside a
# repeat, every repeat is over ONE character class (or two branches that start with different
# characters), and a failed match can never restart the same long scan one character later.

# A PEM private key, from the BEGIN marker to the END marker or the end of the line.
# Linear: the lazy `.*?` tries a fixed string at each step, and the match then consumes
# everything it scanned, so no character is scanned twice.
_PEM = re.compile(
    r"(-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----)(.*?)(-----END [A-Z ]{0,20}PRIVATE KEY-----|\Z)",
    _FLAGS,
)
# A JSON Web Token shape: three base64url segments that start with "eyJ".
# Linear: the lookbehind allows a match to start only at the beginning of a run of these
# characters, so a long run without dots is scanned once, not once per "eyJ" inside it.
_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
# URL userinfo: scheme://user:password@host. Only the password is replaced.
# Linear: both repeats have a fixed upper bound of 256, so the work per "://" is bounded.
_USERINFO = re.compile(r"(://[^\s/:@]{0,256}:)[^\s/@]{1,256}(@)")
# Cookie and Set-Cookie headers hold several "name=value; name=value" pairs with spaces, so
# an unquoted value runs to the end of the line.
# Linear: bounded gaps, then one `.+` that consumes the rest of the line in a single match.
_COOKIE = re.compile(r"""(cookie[ \t]{0,8}[:=][ \t]{0,8})(?=[^\s"'])(.+)""", _FLAGS)
# An Authorization header: the value is "<scheme> <credentials>", and the credentials can
# hold spaces and commas (Digest sends several name="value" parts). A known scheme word is
# kept and everything after it goes, to the end of the line. An unknown first word is not
# kept, because it may be the credential itself. A quoted value (JSON) ends at its quote.
# Linear: a fixed word, bounded gaps, a fixed list of scheme words, then one `.+` that
# consumes the rest of the line in a single match. The quoted branches are as in _PAIR.
_AUTH = re.compile(
    r"""(authorization["']?[ \t]{0,8}[:=][ \t]{0,8})"""
    r"""(?:(?P<dq>"(?:[^"\\]|\\.)*(?:"|\\?\Z))"""
    r"""|(?P<sq>'(?:[^'\\]|\\.)*(?:'|\\?\Z))"""
    r"""|(?=\S)(?P<scheme>(?:Bearer|Basic|Digest|Token|Negotiate|NTLM|DPoP)[ ]{1,8}(?=\S))?.+)""",
    _FLAGS,
)
# key=value, key: value and "key": "value", where the key ENDS with a sensitive word.
# The word must be followed by "=" or ":", so prose such as "token bucket" is not touched.
# An unquoted value runs to the next whitespace. Stopping earlier (at "&" or ",") would
# leave the rest of a password that contains that character.
# Linear: the key is a fixed list of words with no repeat before it (a leading `\w*` would
# rescan a long word from every position). In the quoted branches the two alternatives
# start with different characters ("\" or not), so there is one way to match any text.
_PAIR = re.compile(
    r"""((?:passw(?:or)?d|secret|token|(?:api|secret|private|access)[_-]?key|cookie)["']?"""
    r"""[ \t]{0,8}[:=][ \t]{0,8})"""
    r"""(?:(?P<dq>"(?:[^"\\]|\\.)*(?:"|\\?\Z))"""
    r"""|(?P<sq>'(?:[^'\\]|\\.)*(?:'|\\?\Z))"""
    r"""|\S+)""",
    _FLAGS,
)


def _pair(match: re.Match[str]) -> str:
    """Keep the key, the quotes and an auth scheme such as "Bearer". Replace the value."""
    if match["dq"] is not None:
        return f'{match[1]}"{MARK}"'
    if match["sq"] is not None:
        return f"{match[1]}'{MARK}'"
    return f"{match[1]}{match.groupdict().get('scheme') or ''}{MARK}"


def _apply_rules(text: str) -> str:
    """Run every pattern once. Applying this to its own output changes nothing."""
    # The order matters: whole secrets first (key block, token), then the pairs. A pair
    # value stops at a space, so it would cut a key block in two and leave half behind.
    text = _PEM.sub(lambda m: f"{m[1]}{MARK}{m[3]}", text)
    text = _JWT.sub(MARK, text)
    text = _USERINFO.sub(rf"\1{MARK}\2", text)
    text = _COOKIE.sub(rf"\1{MARK}", text)
    text = _AUTH.sub(_pair, text)
    return _PAIR.sub(_pair, text)


def redact(line: str) -> str:
    """Return `line` with known secret shapes replaced by `[REDACTED]`, on one physical line."""
    # First make it one line. A value that contains a line break could otherwise write a
    # second, forged entry into the log file.
    line = line.replace("\r", "\\r").replace("\n", "\\n")
    # A line that already ends with the marker is treated as cut, so redact(redact(x)) is x.
    truncated = line.endswith(TRUNCATED)
    if truncated:
        line = line[: -len(TRUNCATED)]
    truncated = truncated or len(line) > MAX_LINE
    # Cap BEFORE the patterns run, so the work is bounded whatever the caller sends.
    kept = line[:MAX_LINE]
    out = _apply_rules(kept)
    # Redaction can make text longer ("token=a" grows). Keep less until the result fits,
    # so that the output body is never longer than MAX_LINE.
    while len(out) > MAX_LINE:
        truncated = True  # text is dropped here too, so the marker must say so
        kept = kept[: len(kept) * 3 // 4]
        out = _apply_rules(kept)
    return out + TRUNCATED if truncated else out
