# Lab 401/040: The Coding and Code Review Rounds

Practice material for two interview rounds: a coding round where security is in the
requirements, and a code review round where you read code you have not seen before.

> **Some files here are flawed on purpose.** `secrounds/worked/policy_naive.py`,
> `secrounds/worked_review/sample.py` and four of the six `sample.py` files under
> `secrounds/practice/review/` contain the mistakes that the exercises ask you to find. Treat
> every `sample.py` as flawed until you have read its notes. Do not copy them into a real
> system. Nothing here listens on a network port, and the tests make no network call.

It is Python with the standard library only. It needs no Docker.

| Folder | What it is |
|---|---|
| `secrounds/worked/` | The worked coding problem: a policy engine that decides whether a tool call is allowed, asked about, or denied. `policy_naive.py` is a first answer, `policy.py` is the corrected engine in five stages, `cases.py` is the table of examples and edge cases, and `compare.py` runs both engines against the table. |
| `tests/` | `test_policy_naive.py` shows which edge cases the first answer gets wrong (as expected failures). `test_policy.py` tests each stage of the corrected engine. |
| `secrounds/worked_review/` | The worked code review: `sample.py` (the code under review), `NOTES.md` (the marking sheet), `fixed.py` and `test_review.py`. |
| `secrounds/practice/coding/` | Six coding prompts. Each folder has a `README.md` (the prompt, then the edge cases), a reference `solution.py` and `test_solution.py`. |
| `secrounds/practice/review/` | Six review samples. Each folder has `sample.py`, `NOTES.md` and `test_review.py`. Four samples have one or two flaws, and those also have a `fixed.py`. Two samples are correct. The folder names do not say which, and the list of files does, so open `sample.py` by its path. |

## Run it

Run the commands from this folder (`uv sync` once, at the repo root).

```bash
uv run python -m secrounds.worked.compare      # first answer and corrected engine, side by side
uv run pytest tests -q -rx                     # the worked coding problem
uv run pytest secrounds/worked_review -q -rx   # the worked review
uv run pytest secrounds/practice -q            # all twelve practice items
```

An `x` in pytest's output is an expected failure: a security property that the flawed
version does not have. The same test passes on the corrected version.

## The six coding prompts

| # | Folder | The task |
|---|---|---|
| 1 | `safe_reader/` | Read a file by a path from a request, confined to one base directory |
| 2 | `rate_limiter/` | A token-bucket rate limiter with one bucket for each client |
| 3 | `token_check/` | Issue and check tokens with an expiry, comparing in constant time |
| 4 | `url_allowlist/` | Decide whether the server may fetch a URL, by resolving and validating the destination |
| 5 | `log_redactor/` | Remove secrets from a log line |
| 6 | `hash_chain/` | An append-only log with a hash chain, and a verifier |

Read a prompt's `README.md` down to the line, set a timer, and write your answer in
`attempt.py` in the same folder. Then run that prompt's tests against your answer:

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/safe_reader -q
```

`attempt.py` is ignored by git. Open `solution.py` only after the timer ends.

## The six review samples

`r1_search/`, `r2_team_admin/`, `r3_accounts/`, `r4_avatar/`, `r5_password_reset/` and
`r6_attachments/`. Review `sample.py` for twenty minutes and write your findings, with a
rating for each, or write that the code is fine and why. Then open `NOTES.md`.

The tests of a flawed sample state each security property with a small, harmless input.
They are not attack scripts, and the samples are not services: there is nothing to point
them at.
