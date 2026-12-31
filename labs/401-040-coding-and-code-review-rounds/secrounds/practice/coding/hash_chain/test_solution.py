"""Tests for coding prompt 6. Run against your own answer with IMPL=attempt."""

import re

import pytest

from secrounds.practice.coding._impl import load

impl = load("secrounds.practice.coding.hash_chain")
ChainedLog, verify = impl.ChainedLog, impl.verify


@pytest.fixture
def log():
    chained = ChainedLog()
    for number in range(5):
        chained.append({"actor": f"user-{number}", "action": "login", "n": number})
    return chained


def test_empty_log_verifies():
    result = verify([])
    assert result.ok and result.first_bad_index is None
    assert verify(ChainedLog().entries, expected_head=ChainedLog().head).ok


def test_append_returns_the_new_head_and_links_to_the_entry_before():
    chained = ChainedLog()
    genesis = chained.head
    first = chained.append({"a": 1})
    second = chained.append({"a": 2})
    assert re.fullmatch(r"[0-9a-f]{64}", first) and first != second
    assert chained.head == second
    entries = chained.entries
    assert [entry["index"] for entry in entries] == [0, 1]
    assert entries[0]["prev"] == genesis and entries[0]["hash"] == first
    assert entries[1]["prev"] == first and entries[1]["hash"] == second


def test_untouched_log_verifies(log):
    assert verify(log.entries).ok
    assert verify(log.entries, expected_head=log.head).ok


def test_edited_record_is_found(log):
    entries = log.entries
    entries[2]["record"]["action"] = "delete-all"
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 2 and result.reason


def test_deleted_middle_entry_is_found(log):
    entries = log.entries
    del entries[2]
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 2


def test_swapped_entries_are_found(log):
    entries = log.entries
    entries[1], entries[3] = entries[3], entries[1]
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 1


def test_inserted_entry_is_found_even_with_indexes_renumbered(log):
    entries = log.entries
    forged = dict(entries[2], record={"actor": "nobody", "action": "login", "n": 99})
    entries.insert(2, forged)
    for position, entry in enumerate(entries):
        entry["index"] = position
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 2


def test_changed_stored_hash_is_found(log):
    entries = log.entries
    entries[3]["hash"] = "f" * 64
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 3


def test_key_order_does_not_change_the_hash():
    one, two = ChainedLog(), ChainedLog()
    assert one.append({"a": 1, "b": [1, 2], "c": "é"}) == two.append(
        {"c": "é", "b": [1, 2], "a": 1}
    )


def test_same_record_at_another_position_has_another_hash():
    chained = ChainedLog()
    assert chained.append({"a": 1}) != chained.append({"a": 1})


def test_field_boundaries_cannot_shift():
    one, two = ChainedLog(), ChainedLog()
    assert one.append({"k": "ab", "v": "c"}) != two.append({"k": "a", "v": "bc"})
    assert one.append({"k": "a,b"}) != two.append({"k": "a", "b": ""})


@pytest.mark.parametrize("bad", [{"when": object()}, {"tags": {1, 2}}, {"raw": b"bytes"}, ["list"]])
def test_record_that_is_not_json_raises_type_error_and_changes_nothing(log, bad):
    head, count = log.head, len(log.entries)
    with pytest.raises(TypeError):
        log.append(bad)
    assert log.head == head and len(log.entries) == count
    assert verify(log.entries, expected_head=head).ok


def test_changing_the_callers_dict_or_the_returned_list_does_not_change_the_log(log):
    record = {"actor": "alice", "detail": {"ip": "203.0.113.9"}}
    head = log.append(record)
    record["detail"]["ip"] = "198.51.100.1"
    log.entries[0]["record"]["actor"] = "someone-else"
    log.entries.clear()
    assert len(log.entries) == 6
    assert verify(log.entries, expected_head=head).ok


def test_truncated_log_verifies_unless_the_head_is_known(log):
    head = log.head
    truncated = log.entries[:3]
    assert verify(truncated).ok  # the chain alone cannot see what is missing from the end
    result = verify(truncated, expected_head=head)
    assert not result.ok and result.reason


def test_rewritten_tail_verifies_unless_the_head_is_known(log):
    head = log.head
    rewritten = ChainedLog()
    for entry in log.entries[:4]:
        rewritten.append(entry["record"])
    rewritten.append({"actor": "user-4", "action": "nothing-happened", "n": 4})
    assert verify(rewritten.entries).ok  # every hash was recomputed, so the chain is valid
    assert not verify(rewritten.entries, expected_head=head).ok


def test_malformed_entry_fails_without_raising(log):
    entries = log.entries
    del entries[1]["prev"]
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 1
    assert not verify(["not-a-dict"]).ok


@pytest.mark.parametrize("bad", [None, "text", 42, {"index": 0}, ({"index": 0},)])
def test_input_that_is_not_a_list_fails_without_raising(bad):
    result = verify(bad)
    assert not result.ok and result.first_bad_index is None and result.reason


def test_record_nested_too_deeply_fails_without_raising(log):
    deep: dict = {}
    inner = deep
    for _ in range(100_000):
        inner["a"] = {}
        inner = inner["a"]
    entries = log.entries
    entries[1]["record"] = deep
    result = verify(entries)
    assert not result.ok and result.first_bad_index == 1 and result.reason
