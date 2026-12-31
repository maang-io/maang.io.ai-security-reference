# Review sample 3: accounts

## Verdict

Two findings: one high, one low.

## What the code does

`register` stores an email and a hash of the password, and `login` checks an email and password against that row. `check_service_token` compares a header value from an internal caller with a shared token from the environment. Input enters as `email`, `password` and `presented`, all from the network, and reaches the `users` table and the decision to trust a service call.

## Findings

### 1. Passwords are stored as a bare SHA-256 hash

**Where:** `_hash_password`, used by `register` and `login`:

```python
    return hashlib.sha256(password.encode()).hexdigest()
```

**What is wrong:** SHA-256 is built to be fast, and a password hash must be slow. There is also no salt, so two users with the same password have the same stored value.

**Why it matters:** This matters on the day someone gets a copy of the `users` table, for example from a backup or through another flaw. With only that copy, they can test guesses at a very high rate, and one guess is checked against every user at once because there is no salt. Many of the passwords would be recovered, and people reuse passwords on other sites.

**Rating:** High. It does not let anyone in by itself, but it turns any leak of the table into a leak of the passwords, for every user.

**The corrected lines:**

```python
def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=SCRYPT_MAXMEM, dklen=32
    )


def _hash_password(password: str) -> str:
    """Return ``scrypt$N$r$p$salt$hash``: the settings and the salt travel with the hash."""
    salt = secrets.token_bytes(16)
    derived = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"
```

```python
        derived = _scrypt(password, bytes.fromhex(salt_hex), int(n), int(r), int(p))
        return hmac.compare_digest(derived, bytes.fromhex(hash_hex))
```

The settings are N = 2**17, r = 8, p = 1. This is the first scrypt setting in the OWASP Password Storage Cheat Sheet, and it is the same as in the course's cryptography lab. One call needs 128 MiB of memory, which is more than the default limit in `hashlib.scrypt`, so the code passes `maxmem` (here 2**28, which is 256 MiB). The settings are stored with each hash, so you can raise them later and old rows still verify. On the machine that checked these notes, one scrypt call with these settings took about 200 milliseconds, and one SHA-256 call took less than a thousandth of a millisecond.

**CWE:** CWE-916 (password hash with too little computational effort).

### 2. The service token is compared with `==`

**Where:** `check_service_token`:

```python
    return presented == os.environ["BILLING_SERVICE_TOKEN"]
```

**What is wrong:** `==` on strings can stop at the first character that differs, so the time it takes depends on how much of the guess is right. A comparison of a secret should take the same time wherever the difference is.

**Why it matters:** A caller on the internal network who can send many requests and measure the response time very precisely could, in principle, learn the token a little at a time. In practice this is hard, because network noise is much larger than the difference. The fix is one line, so there is no reason to leave it.

**Rating:** Low. It is hard to use and the caller must already be on the internal network. Say medium if the endpoint is reachable from the internet.

**The corrected lines:**

```python
    expected = os.environ["BILLING_SERVICE_TOKEN"]
    if not expected:
        raise RuntimeError("BILLING_SERVICE_TOKEN is set but empty")
    if not isinstance(presented, str) or not presented:
        return False
    return hmac.compare_digest(presented.encode(), expected.encode())
```

The two checks before the comparison are not part of the timing finding. They close a second gap that the fix would otherwise keep: a variable that is set but empty would match an empty header. See the reviewer's questions below.

Compare bytes, not strings. `hmac.compare_digest` raises `TypeError` when given a string with a character outside ASCII, and a header value comes from the caller.

**CWE:** CWE-208 (observable timing difference).

## What is fine and worth saying

- `login` returns `False` both for an unknown email and for a wrong password. The caller cannot tell the two apart from the result, which is correct.
- `login` in the sample already compares the two hashes with `hmac.compare_digest`. The author knew the function and missed one place.
- All SQL uses bound parameters.
- The email is normalised the same way in `register` and `login`.
- The token is read with `os.environ[...]`, not `.get(..., "")`. A missing variable is an error (`KeyError`) and not an empty token. That is all the sample does: it has no check for a variable that is present with an empty value.
- There is a minimum password length.

## Questions a strong reviewer asks

- How do the existing SHA-256 rows move to scrypt? The usual answer: on the next successful login, verify with the old method once and store the new hash. `_verify_password` in `fixed.py` refuses old rows, so this needs a plan before release.
- After the fix, `login` for an unknown email returns sooner than for a known one, because no scrypt call runs. Does that matter here? The usual answer is to verify against a fixed dummy hash when the email is unknown.
- What happens when `BILLING_SERVICE_TOKEN` is set but empty, for example `BILLING_SERVICE_TOKEN=` in a deployment file? In the sample, `"" == ""` is true, so a call with an empty header is trusted. `fixed.py` raises an error for an empty configured token and refuses an empty header. Ask also what the web framework passes when the header is absent: `None` must be refused and must not raise.
- `register` says "that email is already registered". That tells a caller which emails have accounts. Is that accepted for this product, and where is the rate limit for `login` and `register`?

## A common weak review

A reviewer who is new to security says "SHA-256 is broken, use SHA-512" or "add a salt" and stops. Both miss the point: the hash is not broken, it is fast, and a salt alone leaves it fast. The opposite weak review gives the two findings the same rating. A strong review says plainly that the first is high and the second is low, and gives the reason for each.
