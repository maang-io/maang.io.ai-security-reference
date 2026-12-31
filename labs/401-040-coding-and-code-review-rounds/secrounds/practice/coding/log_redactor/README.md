# Coding prompt 5: log_redactor

## The prompt

> Passwords and tokens keep appearing in our application logs. Write a function that takes
> one log line and returns it with the secrets removed. It will run on every line we write,
> so it has to be fast. You have 35 minutes.

## The interface

```python
def redact(line: str) -> str: ...
```

A secret value is replaced with `[REDACTED]`. The key in front of it stays, so the line is
still useful. A line longer than 16,384 characters is cut, and the result ends with
`...[truncated]`.

## Time

35 minutes, then stop.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/log_redactor -q
```

Several tests compare whole output lines. If your output differs only in a detail of format
(for example you remove the quotes around a value), read the test and decide whether your
choice is also reasonable. Do not open `solution.py`, and do not read below this line, before
the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| `key=value` and `key: value` | Replaces the word `password` wherever it appears. | Matches a sensitive key followed by `=` or `:` and replaces only the value. |
| Key as a suffix: `db_password`, `access_token`, `aws_secret_access_key` | Matches the exact key `password` only. | Matches a key that ENDS with a sensitive word, including `secret_key`, `private_key` and `access_key`. `token_count=5` is not touched. |
| Prose: "token bucket refilled" | Redacts the next word. | Requires `=` or `:` after the key, so prose is unchanged. |
| JSON: `"password": "value"` | Handles `key=value` only. | Allows a quote after the key and a quoted value, and keeps the quotes. |
| Quoted value with spaces | Stops at the first space and leaves the rest of the secret. | Reads to the closing quote, allows `\"` inside, and reads to the end of the line if the quote never closes. |
| Unquoted value that contains `&` or `,` | Stops at the separator and leaves the rest of the secret. | Reads to the next whitespace. It removes a little too much, which is the safer error. |
| `Authorization: <scheme> <value>` | Redacts the word `Bearer` and leaves the credential, or handles `Bearer` only and leaves a `Token` or `Digest` credential. | Keeps a known scheme word (`Bearer`, `Basic`, `Digest`, `Token` and a few more) and replaces everything after it, to the end of the line. An unknown first word is replaced too, because it may be the credential. |
| `Cookie:` and `Set-Cookie:` | Redacts the first `name=value` pair only. | Redacts to the end of the line. |
| `scheme://user:pass@host` | Does not look inside URLs. | Replaces the password and keeps the user and the host. |
| Private key block, JSON Web Token shape | Has no rule, because there is no key name. | Matches the shape: the `BEGIN ... PRIVATE KEY` marker, and three base64url segments that start with `eyJ`. |
| Slow patterns | Writes `[\w.-]*password` or `(\w+\.)+`. On a long hostile line these take time that grows with the square of the length, or worse. | Writes every pattern so that its time is linear, and says why in a comment beside it. |
| Very long line | Runs every pattern over 10 MB. | Cuts the line to 16,384 characters before the patterns run, and adds a visible marker. |
| Line that grows past the limit | Cuts the redacted text to fit and adds no marker, because the input was not too long. | Adds the marker whenever text is dropped, also when the cut happens after redaction. |
| CR and LF in a value | Writes them as they are. A value can then start a second, forged log line. | Replaces them with the two-character sequences `\r` and `\n`. |
| Running twice | `redact(redact(x))` changes the line again. | The output of `redact` is a fixed point: a second pass changes nothing. |

## Follow-ups an interviewer may ask

**Is this the right place to fix the problem?**
It is the second place. The first control is not to log the secret at all; the OWASP Logging
Cheat Sheet lists what should not be logged (passwords, session identifiers, access tokens,
keys). Redaction is a backstop for the code path that someone forgot.

**How do you know a pattern cannot be slow?**
Follow a rule you can check by reading: no repeat inside a repeat, alternatives under a repeat
start with different characters, and no long scan can restart one character later. Then test
with a long hostile line for each pattern, without the length cap, because the cap would hide
a slow pattern.

**Why does it matter that a second pass changes nothing?**
Logs often pass through more than one stage, and each stage may redact. If a second pass
changed the line, the result would depend on how many stages it went through.

**Would structured logging change your answer?**
Yes. With structured logs you redact by field name before the record is turned into text,
which is more exact than patterns over text. You still need a pattern pass for the free-text
message field.

## What still gets through

- **A secret under a key the redactor does not know.** `pwd=...`, `session=...`,
  `signing_key=...`, `ssh-key=...` or `x-upstream-credential: ...` pass unchanged. A list of
  key names is never finished.
- **A secret with no key and no known shape.** A random API key in the middle of a sentence,
  or a bare `Bearer abc123` with no `Authorization` key in front, looks like any other word.
- **An unquoted value that contains a space.** `password=two words` loses only `two`. The
  `Authorization` and `Cookie` rules are the exception: they replace to the end of the line,
  so any text after such a header on the same line is lost as well.
- **A secret that crosses the cut.** A token that starts before character 16,384 and ends after
  it may no longer match its pattern. The part after the cut is dropped, but the part before it
  can stay.
- **Other line separators.** Only CR and LF are escaped. Some log viewers also break lines on
  characters such as U+2028.
- **Encoded secrets.** A password inside a URL-encoded, base64-encoded or compressed field is
  not seen.
- **False matches.** "the secret: never log it" loses the word after the colon. The redactor
  prefers that error to the opposite one.
