# Coding prompt 6: hash_chain

## The prompt

> We keep an audit log of administrator actions. Make it append-only in a way we can check:
> if someone changes or removes an entry later, a verifier should be able to tell. Write the
> log and the verifier. You have 35 minutes.

## The interface

```python
GENESIS = "0" * 64  # the `prev` value of entry 0


class ChainedLog:
    def append(self, record: dict) -> str: ...  # returns the new head hash (hex)
    @property
    def entries(self) -> list[dict]: ...  # dicts with index, record, prev, hash
    @property
    def head(self) -> str: ...  # GENESIS for an empty log


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    first_bad_index: int | None
    reason: str


def verify(entries: list[dict], *, expected_head: str | None = None) -> VerifyResult: ...
```

## Time

35 minutes, then stop.

## Attempt it first

Write your answer in `attempt.py` in this folder. Then run the tests against it from the lab
folder (`labs/401-040-coding-and-code-review-rounds`):

```bash
IMPL=attempt uv run pytest secrounds/practice/coding/hash_chain -q
```

Do not open `solution.py`, and do not read below this line, before the timer ends.

---

## Edge cases a strong answer handles

| Case | What a first answer does | What a strong answer does |
|------|--------------------------|---------------------------|
| What is hashed | `sha256(prev + str(record))`. The text of a dict depends on key order, and nothing separates the fields. | Hashes `prev`, the index and the record as canonical JSON (`sort_keys=True`, fixed separators, `ensure_ascii=True`). |
| Field boundaries | Joins the parts with no separator, so `("ab", "c")` and `("a", "bc")` give the same bytes. | Writes the length of each part before the part. |
| Same keys, different order | Two equal records hash differently. | They hash the same, because the keys are sorted. |
| Entry 0 | Uses `None` or an empty string for `prev`, with no stated rule. | Uses a fixed, documented genesis value: 64 zeros. |
| Edited record, changed hash | Found, if the verifier recomputes each hash. | Found, with the index of the first bad entry and a reason. |
| Deleted, inserted or swapped entry | Compares each stored hash with its own content only, so a removed entry is not seen. | Checks that `index` equals the position and that `prev` equals the hash of the entry before. |
| Record that is not JSON | Appends a half-built entry and then raises, or falls back to `str(value)`. | Encodes first. `TypeError` is raised before anything is stored, so the log is unchanged. |
| The caller keeps the dict | Stores the caller's object. When the caller changes it later, the log fails its own check. | Stores a copy parsed back from the canonical bytes, and returns copies from `entries`. |
| Empty log | Fails on `entries[-1]`. | Verifies, and its head is the genesis value. |
| Entries cut off the END | Reports `ok`, and the author believes the log is complete. | Reports `ok` only for the chain. Takes `expected_head` from outside the log and fails when the head differs. |
| The verifier's own input | Raises `KeyError` on a damaged entry, `TypeError` when the input is not a list, or `RecursionError` on a record that is nested very deeply. | Returns a failed result for each of these, with the index when one entry is at fault. A verifier reads data that may be hostile. |

## Follow-ups an interviewer may ask

**Someone removes the last three entries. Does `verify` see it?**
Not from the entries alone: each hash covers only what came before it, so a shorter chain is
still a valid chain. The verifier sees it only when it is given `expected_head` from a place
that the log's writer cannot change.

**Someone with write access to the file edits entry 2 and recomputes every later hash.**
The chain verifies, because every hash is correct for the new content. Again only the outside
copy of the head shows the change.

**Would an HMAC with a secret key fix that?**
It helps only against someone who can write the file but cannot read the key. If the service
that writes the log is the thing that was taken over, it holds the key too.

**Why store the index inside the hash?**
The same record at two positions then has two different hashes, and an entry cannot be moved.
It also gives the verifier a direct way to name the position where the log first goes wrong.

## What still gets through

- **Truncation at the end.** Cutting entries off the end leaves a chain that verifies. Only a
  comparison with a head value kept elsewhere finds it.
- **A full rewrite.** Someone who can rewrite the whole file can recompute every hash. The
  chain alone proves nothing without that outside copy of the head. The course lesson "Worked
  Round: A Tamper-Evident Audit Log" designs the outside copy: where it is kept, how often it
  is written, and who can change it.
- **Events that were never logged.** The chain protects entries after they are written. It
  cannot show that an action happened and was not recorded.
- **Truth of the content.** A record that was false when it was appended is protected as well
  as a true one.
- **Records that JSON cannot tell apart.** `{1: "a"}` and `{"1": "a"}` have the same canonical
  JSON. The solution stores the parsed form, so what is stored is what was hashed, but the
  caller's integer key becomes a string.
- **Concurrency and storage.** This log is in memory and has no lock. Two writers, a crash in
  the middle of a write, and log rotation are all outside this exercise.
