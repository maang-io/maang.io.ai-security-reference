# Lab 101/020: Find and Fix Five Bugs

> **This API is vulnerable on purpose.** It has five planted security bugs so that you can
> find, exploit and fix them on your own machine. It binds to `127.0.0.1` only. Do not
> deploy it. The exploit script sends requests to `127.0.0.1` only and refuses any other
> host. Use it on this lab target and nowhere else.

A small notes service: users keep notes, search them, export them to an archive, and
import a note from a URL. Admins manage users. It is Python standard library only
(`http.server` and `sqlite3`), needs no Docker, and makes no network call beyond localhost.

This lab goes with the maang.io AI Security Engineer course, topic "Web and API Attacks".
Tag: `lab-101-020`.

## Files

| File | What it is |
|---|---|
| `notesapi/vulnerable.py` | The target. Five planted bugs, not marked. |
| `notesapi/fixed.py` | The same app with each bug fixed. Every fix is marked `FIX n` with the reason it holds. **Spoilers.** |
| `notesapi/exploits.py` | One exploit per bug. **Spoilers.** |
| `notesapi/core.py` | Shared plumbing: seed data, routing, start-up. No planted bug here. |
| `notesapi/stubs.py` | Two local stub servers: a fake internal metadata service and an allowed feed site. |
| `notesapi/ssrf_denylist.py`, `notesapi/render.py` | Short snippets the lessons quote. Not part of the five. |
| `tests/` | Normal use works in every build; five exploits succeed against `vulnerable.py` and fail against `fixed.py`; one regression test per fix. |

## Run the target

All commands run from this folder.

```bash
cd labs/101-020-web-and-api-attacks
uv run python -m notesapi.vulnerable
```

It starts three servers, all on loopback:

| Port | What |
|---|---|
| 8020 | The notes API |
| 8021 | Metadata stub. It stands in for an internal service that hands out credentials to anything that can reach it. The credentials are fake. |
| 8022 | Feed stub. It stands in for a public site the import feature is meant to fetch from. |

Sign in with a bearer token. `alice` and `bob` are ordinary users. The admin's token is
new on every start and is printed in the server's terminal.

```bash
curl -s -H 'Authorization: Bearer alice-token' http://127.0.0.1:8020/notes
```

The database is in memory and is rebuilt on every start, so a restart undoes anything an
attack changed.

## The lab

1. **Find.** Read `notesapi/vulnerable.py` and use the API. There are five bugs: two
   injection bugs, two access control bugs and one request forgery bug.
2. **Exploit.** Prove each one with `curl`, acting as `alice`. Then compare with the
   script, in a second terminal:

   ```bash
   uv run python -m notesapi.exploits            # all five
   uv run python -m notesapi.exploits --only sqli -v   # one, with requests and replies
   ```

   `--only` takes `sqli`, `cmdi`, `object`, `function` or `ssrf`.
3. **Fix.** Work on your own copy, so the vulnerable build stays as the reference:

   ```bash
   cp notesapi/vulnerable.py notesapi/mine.py     # mine.py is ignored by git
   uv run python -m notesapi.mine                 # after you stop the vulnerable build
   uv run python -m notesapi.exploits --expect blocked   # exit code 1 while any exploit works
   ```
4. **Test.** Add a test for each fix. The tests in `tests/test_fixes.py` show the shape:
   a test states the rule, not the one payload you used. When `notesapi/mine.py` exists,
   the test run includes it:

   ```bash
   uv run pytest -q labs/101-020-web-and-api-attacks      # from the repo root
   ```

**Done when** `uv run python -m notesapi.exploits --expect blocked` prints
`0 of 5 exploits succeeded` against your build, and the tests pass with `mine.py` in place.

Then compare your fixes with the reference: `diff notesapi/vulnerable.py notesapi/fixed.py`.

## What is simple on purpose

These are not among the five bugs:

- Sign-in is one fixed token per user. Sessions and tokens belong to the next topic.
- A crash returns the exception text. That is how the SQL injection shows itself.
- The fixed build's import check lists the feed stub's loopback address as a stand-in for
  a public host, because every lab server is on loopback. The comment in `fixed.py` marks
  the line a real service would not have.
