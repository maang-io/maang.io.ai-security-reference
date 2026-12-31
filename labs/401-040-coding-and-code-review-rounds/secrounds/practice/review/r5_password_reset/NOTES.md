# Review sample 5: password reset

## Verdict

No finding. This code is fine.

## What the code does

`request_reset` creates a random token for a known email, stores a digest of it with a 30 minute expiry, and queues an email with a link. `complete_reset` takes a token and a new password, and sets the password if the token is known, unused and not expired. Input enters as `email`, `token` and `new_password` from people who are not signed in, and it can reach one user's password, so this is one of the most sensitive paths in an application.

## Why it is fine

| Line that looks suspicious | Why it is fine |
| --- | --- |
| `hashlib.sha256(token.encode()).hexdigest()` | SHA-256 is the wrong tool for a password and the right tool here. A password is short and guessable, so it needs a slow hash. This token is 32 random bytes from `secrets`, which nobody can guess at any speed, so a fast hash is enough. Storing only the digest means a copy of the table does not contain usable tokens. |
| `link = f"{BASE_URL}/reset?token={token}"` | This f-string builds the text of a link. It does not build SQL. Both parts come from the server: a constant and a token it has just made. |
| `BASE_URL = "https://accounts.shop.example"` | A fixed address in code looks inflexible. It is the safe choice: a link built from the request's `Host` header could point at a site the sender controls. |
| `WHERE token_digest = ?` | The database compares the digest, and not in constant time. That is acceptable. The caller controls the token, not the digest, and cannot choose a token to produce a digest that is nearly right. |
| `hmac.compare_digest(row[0], digest)` after the lookup | It repeats what the query already decided. It is harmless, and it keeps the code safe if someone later changes the lookup. |
| The `SELECT` in `complete_reset` runs before `with db:` | Two requests could both read the token as unused. Only one can win, because the `UPDATE ... AND used = 0` changes one row for the first and none for the second, and the code checks `rowcount`. The claim and the password change are in one transaction. |
| `if row is not None:` in `request_reset` | It looks like the code treats known and unknown emails differently. It does, inside. The caller gets `GENERIC_RESPONSE` in both cases. |
| `len(new_password) < MIN_PASSWORD_LENGTH` shares a line with the expiry check | A short password and an expired token both return `False`, and both return before the token is claimed. So a refused password does not use up the token, and the person can try again with the same link. |
| `hashlib.scrypt(..., maxmem=2**28, **SCRYPT)` | The settings are N = 2**17, r = 8, p = 1, the first scrypt setting in the OWASP Password Storage Cheat Sheet. They need 128 MiB, which is more than the default limit in `hashlib.scrypt`, so `maxmem` is required and is not a weakening. |
| `now` is a parameter | The caller passes the time so that tests can control it. The expiry check is `now >= expires_at`, so a token is refused from the exact moment it expires. |

## What is fine and worth saying

- The token comes from `secrets.token_urlsafe(32)`, not from `random` or from a value such as a user id or a timestamp.
- The token is single use, and a finished reset deletes the user's other unused tokens.
- The token expires after 30 minutes.
- The new password is stored with scrypt and a new salt, with the settings kept in the stored value.
- There is a minimum length for the new password (`MIN_PASSWORD_LENGTH = 10`), checked before the token is claimed. An empty password is refused.
- The email is sent to the address stored on the account, not to the text the caller typed.
- All SQL uses bound parameters.
- `complete_reset` gives one answer, `False`, for an unknown, used or expired token and for a password that is too short. Ask how the page tells the person that the password was the problem.

## Questions a strong reviewer asks

These are questions about the code around this file. They are not findings in it.

- Where is the rate limit for `request_reset`? Nothing here stops one caller from queueing many emails to one person. Ask where that control lives before you call it missing.
- Does a completed reset end the user's existing sessions? Someone who resets because their account was taken over expects the other person to be signed out. This file does not do it, so ask which component does.
- Is the length rule here the same as the rule in `register`, and is there one shared place for it? This file has its own `MIN_PASSWORD_LENGTH`, and two copies of a rule can drift apart. Ask also whether new passwords are checked against known leaked passwords.

A smaller remark you may add: `request_reset` does a little more work for a known email than for an unknown one, so the response time differs slightly. If the email is sent by a background worker, as the `outbox` table suggests, the difference is two small inserts. Mention it, and do not rate it.

## A common weak review

A reviewer who is new to security sees SHA-256 next to the word "password" and reports "weak hashing, use bcrypt". That is a rule applied without its reason. Another weak review flags the f-string as injection without reading what it builds. The hardest thing in this sample is to say "I looked at each of these points, each one is handled, and I have no finding", and then stop. A reviewer who invents a finding to avoid saying that loses more credit than one who says it clearly.
