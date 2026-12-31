# Coding prompt 3: token_check

## The prompt

> We give API tokens to our users. Write the small store that issues a token and later
> checks one. Tokens expire, and we need to be able to revoke one. You have 35 minutes.

## The interface

```python
class TokenStore:
    def __init__(self, *, clock=time.time) -> None: ...

    def issue(self, subject: str, ttl_seconds: float) -> str: ...  # returns "<id>.<secret>"
    def verify(self, token: str) -> str | None: ...  # subject, or None
    def revoke(self, token_id: str) -> None: ...
```

The store keeps its records in a dict named `_records`, keyed by token id. The tests read this
attribute to check what is stored.

## Time

35 minutes, then stop.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/token_check -q
```

Two tests count calls to the comparison function. Call it as `hmac.compare_digest(...)`, not
through `from hmac import compare_digest`, or those tests cannot see the call. Do not open
`solution.py`, and do not read below this line, before the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| How the token is made | Uses `random` or `uuid.uuid4().hex`. The `random` module is not designed for secrets. | Uses `secrets.token_urlsafe`. With 32 bytes the secret is 43 characters and holds 256 bits. |
| What is stored | Stores the token itself as a dict key. Anyone who reads the store can use every token. | Stores `sha256(secret)` and the expiry under the id. The token is returned once and never stored. |
| How the token is found | Looks the whole token up in a dict. A lookup or `==` can stop at the first different character. | Splits the token. The id is the lookup key and is not secret. The secret is compared separately. |
| Comparison | `stored == presented`. | `hmac.compare_digest` on two `bytes` digests. Its time does not depend on where the first difference is. |
| Unknown id | Returns at once, so an unknown id is faster than a known one. | Compares against a fixed dummy digest, so both paths hash once and compare once. |
| Expiry | Tests `now > expires_at`, so the token still works at the exact expiry time. Calls `time.time()` directly, so the test must sleep. | Tests `now >= expires_at` with an injected clock. |
| Malformed input | Raises on `None`, on a token with no dot, or on non-ASCII text. `hmac.compare_digest` raises `TypeError` for a `str` that is not ASCII. | Returns `None` for a non-string, a missing dot, an empty part, non-ASCII text and anything longer than 512 characters. |
| Why it failed | Returns or logs "expired", "unknown id" or "bad secret". The caller learns which ids exist. | Returns `None` for all of them. |
| `ttl_seconds` that is zero, negative, infinite or NaN | Issues a token that is already expired, or one that never expires: `float("inf")` is greater than zero. | Raises `ValueError` unless the value is finite (`math.isfinite`) and greater than zero. |
| Errors and logs | Puts the token in an exception message. | Never formats the token or the secret into any message. |

## Follow-ups an interviewer may ask

**Why is a plain SHA-256 enough here, when passwords need a slow hash?**
The secret is 256 random bits, so guessing it is not possible even at billions of hashes per
second. A password is short and chosen by a person, so it needs a slow, salted hash; the
course lesson "Keys and Secrets" covers that case.

**Why split the token into an id and a secret?**
The store needs some key to find the record, and that lookup is not constant-time. The id can
be that key because knowing it gives nothing without the secret.

**Does the dummy comparison make the two paths take exactly the same time?**
No. It makes them do the same steps, which removes the large and obvious difference. Small
differences remain, for example in the dict lookup, and Python gives no strict timing
guarantee.

**How would you revoke every token of one user?**
Keep an index from subject to token ids, or store a "not valid before" time for each subject
and check it in `verify`. The second design also works when the tokens are held on many
servers.

## What still gets through

- **A stolen token.** Whoever holds the token is the subject until the token expires or is
  revoked. This check cannot tell the owner from a thief. Short lifetimes and fast revocation
  limit the time; binding a token to a client key is a larger design.
- **Tokens that leak elsewhere.** The store never logs the token, but a proxy, a browser
  history or a client application can.
- **Guessing ids.** The check hides whether an id exists, but nothing here limits how often a
  caller may try. Put the rate limiter from prompt 2 in front of it.
- **One process, in memory.** Records are lost at restart and are not shared across replicas.
  Expired records are also never deleted, so the dict grows until you add a clean-up step.
