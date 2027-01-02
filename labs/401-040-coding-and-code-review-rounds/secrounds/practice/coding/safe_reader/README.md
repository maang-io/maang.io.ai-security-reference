# Coding prompt 1: safe_reader

## The prompt

> Our service stores uploaded files in one directory. Write a function that takes a path
> from the request and returns the bytes of that file. It must never return a file from
> outside that directory. You have 35 minutes.

## The interface

```python
class Refused(ValueError): ...


def read_under(base: str, user_path: str, *, max_bytes: int = 1_000_000) -> bytes: ...
```

`read_under` returns the content of a regular file inside `base`. For everything else it
raises `Refused`. The message of `Refused` must not contain the resolved filesystem path.

`user_path` names a file relative to `base`. An absolute `user_path` is refused, even when it
points inside `base`. One test checks this.

## Time

35 minutes, then stop. Stop even if you have not finished: the review of what you missed is
the useful part.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/safe_reader -q
```

Do not open `solution.py`, and do not read below this line, before the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| `..` segments | Joins `base` and the path and opens the result. | Resolves the joined path with `os.path.realpath`, then checks that the result is inside the base. |
| Absolute `user_path` | Calls `os.path.join(base, user_path)`. For an absolute second argument this returns the second argument alone, so the base is lost. | Refuses an absolute path before joining. |
| Symlink inside the base that points outside | Removes `..` with `os.path.normpath`, which works on the text only and does not look at links. | Uses `os.path.realpath`, which follows links, on the target. |
| Base reached through a link | Resolves the target but not the base. On macOS `/var` is a link to `/private/var`, so nothing matches. | Resolves BOTH the base and the target. |
| Sibling `/data/files-private` | Tests `target.startswith(base)`. The text `/data/files-private` starts with `/data/files`. | Compares path components with `Path.is_relative_to` (or `os.path.commonpath`). |
| NUL byte | Lets Python raise its own `ValueError` ("embedded null byte"), a second error type for the caller. | Refuses with `Refused` before any filesystem call. |
| Empty path, `.`, the base itself | Tries to open a directory and lets `IsADirectoryError` escape. | Refuses when the resolved target equals the base. |
| A directory, a named pipe | Checks `os.path.isfile(path)` and then opens the path: two questions that can be answered for two different files. | Opens first, then calls `os.fstat` on the open file and requires a regular file. Opens with `O_NONBLOCK` so that a pipe cannot block the call. |
| File larger than `max_bytes` | Calls `os.path.getsize` and then reads the whole file. The file can grow between the two calls. | Reads at most `max_bytes + 1` bytes and refuses if it got more than `max_bytes`. |
| Error text | Lets `FileNotFoundError` reach the caller. Its text contains the full resolved path. | Raises `Refused` with a fixed message and `from None`. |

## Follow-ups an interviewer may ask

**Why not remove `../` from the input?**
A filter on the text can be passed with other spellings, and it does nothing about a symlink.
Resolving the path and checking where it ends tests the property you care about.

**Why is a missing file `Refused` and not `FileNotFoundError`?**
One exception type gives the caller one code path, and the fixed message cannot show a path.
If the product needs "not found" as a separate answer, add a second fixed message; do not pass
the operating system's error text on.

**Does `O_NOFOLLOW` close the race?**
No. It only stops the open from following a link in the last component of the path. A link
swapped into an earlier component is still followed.

**What would you change for a very large file?**
Return a stream with a byte limit, not `bytes`, so the service does not hold the whole file in
memory. The confinement check stays the same.

## What still gets through

- **A race between the check and the open (CWE-367).** The function resolves the path, checks
  it, and then opens it. These are separate steps. Someone who can write inside the base can
  replace a directory with a symlink after the check and before the open. A stronger design
  opens each path component relative to a directory handle without following links
  (`os.open` with `dir_fd` and `O_NOFOLLOW`; on Linux, `openat2` with `RESOLVE_BENEATH`). Another
  strong design runs the reader in a sandbox that has only the base directory mounted.
- **Hard links.** A hard link inside the base to a file outside it is an ordinary file as far
  as this check can see.
- **What the file contains.** The function decides where a file is, not whether this caller may
  read it. Access control for each file is a separate check.
- **Windows.** The tests cover Linux and macOS. Windows has device names, alternate data
  streams and drive-relative paths that this solution does not study.
