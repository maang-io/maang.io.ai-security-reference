"""An append-only log where each entry's hash covers the entry before it, and a verifier."""

import copy
import hashlib
import json
from dataclasses import dataclass

# The `prev` value of entry 0. Fixed and public: 64 zeros, the length of a SHA-256 in hex.
GENESIS = "0" * 64


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    first_bad_index: int | None
    reason: str


def _canonical(record: dict) -> bytes:
    """One byte string per record value. Raises TypeError if the record is not JSON data."""
    if not isinstance(record, dict):
        raise TypeError("record must be a dict")
    # sort_keys: the same keys in another order give the same bytes.
    # allow_nan=False: NaN is not JSON, and another reader could encode it differently.
    text = json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return text.encode("ascii")


def _entry_hash(prev: str, index: int, body: bytes) -> str:
    digest = hashlib.sha256()
    # Each part carries its length first. Without that, ("ab", "c") and ("a", "bc") would
    # hash the same bytes, and data could move from one field to the next unseen.
    for part in (prev.encode("ascii"), str(index).encode("ascii"), body):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


class ChainedLog:
    """An in-memory append-only log. `head` commits to every entry appended so far."""

    def __init__(self) -> None:
        self._entries: list[dict] = []

    @property
    def head(self) -> str:
        """The hash of the newest entry, or `GENESIS` for an empty log."""
        return self._entries[-1]["hash"] if self._entries else GENESIS

    @property
    def entries(self) -> list[dict]:
        """A deep copy, so a caller cannot change the log through the returned list."""
        return copy.deepcopy(self._entries)

    def append(self, record: dict) -> str:
        """Add a record and return the new head hash. A bad record leaves the log unchanged."""
        body = _canonical(record)  # raises before anything is stored
        index, prev = len(self._entries), self.head
        entry_hash = _entry_hash(prev, index, body)
        # Store what was hashed (parsed back from the canonical bytes), not the caller's
        # object. If the caller changes their dict later, the log does not change with it.
        stored = {"index": index, "record": json.loads(body), "prev": prev, "hash": entry_hash}
        self._entries.append(stored)
        return entry_hash


def verify(entries: list[dict], *, expected_head: str | None = None) -> VerifyResult:
    """Recompute the chain. `expected_head` must come from a place the log's writer cannot edit."""
    if not isinstance(entries, list):
        return VerifyResult(False, None, "entries is not a list")
    prev = GENESIS
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict) or not {"index", "record", "prev", "hash"} <= entry.keys():
            return VerifyResult(False, position, "entry is missing a field")
        # The position check finds a deleted, inserted or moved entry.
        if type(entry["index"]) is not int or entry["index"] != position:
            return VerifyResult(False, position, "index does not match the position")
        if entry["prev"] != prev:
            return VerifyResult(False, position, "prev does not match the entry before")
        try:
            expected = _entry_hash(prev, position, _canonical(entry["record"]))
        except (TypeError, ValueError, RecursionError):  # RecursionError: nested too deeply
            return VerifyResult(False, position, "record cannot be encoded")
        if entry["hash"] != expected:
            return VerifyResult(False, position, "hash does not match the entry's content")
        prev = expected
    # Every hash above only looks backwards, so nothing in the chain shows that entries
    # are missing from the END. Only a head value kept elsewhere can show that.
    if expected_head is not None and prev != expected_head:
        return VerifyResult(False, None, "head does not match the expected head")
    return VerifyResult(True, None, "ok")
