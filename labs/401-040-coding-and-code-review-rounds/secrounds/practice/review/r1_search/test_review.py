"""Review sample 1: the properties a reviewer should ask for, checked on both versions."""

from __future__ import annotations

import sqlite3

import pytest

from secrounds.practice.review.r1_search import fixed, sample

BOTH = [fixed, sample]
FIXED_ONLY = [
    fixed,
    pytest.param(sample, marks=pytest.mark.xfail(strict=True, reason="the sample has this flaw")),
]

ROWS = [
    # id, customer_id, reference, note, total_pence, cost_pence, created_at
    (1, 10, "ORD-1001", "Gift wrap for O'Brien", 2500, 900, "2026-03-01"),
    (2, 10, "ORD-1002", "50% deposit paid", 9000, 100, "2026-03-02"),
    (3, 10, "ORD-1003", "500 boxes, deliver to rear door", 4000, 3900, "2026-03-03"),
    (4, 11, "ORD-2001", "Gift wrap", 1200, 400, "2026-03-04"),
]


def make_db(module) -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(module.SCHEMA)
    db.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?)", ROWS)
    return db


@pytest.mark.parametrize("module", BOTH)
def test_search_finds_a_customers_orders_by_note_or_reference(module):
    db = make_db(module)
    assert [o.id for o in module.search_orders(db, 10, "Gift")] == [1]
    assert [o.id for o in module.search_orders(db, 10, "ORD-10")] == [3, 2, 1]
    assert module.search_orders(db, 11, "ORD-10") == []


@pytest.mark.parametrize("module", BOTH)
def test_allowed_sort_keys_work_in_both_directions(module):
    db = make_db(module)
    by_total = module.search_orders(db, 10, "ORD", sort="total_pence", descending=False)
    assert [o.id for o in by_total] == [1, 3, 2]
    by_reference = module.search_orders(db, 10, "ORD", sort="reference", descending=True)
    assert [o.id for o in by_reference] == [3, 2, 1]


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_term_with_an_apostrophe_is_searched_as_text(module):
    """The term is data. A customer name with an apostrophe must not change the statement."""
    db = make_db(module)
    assert [o.id for o in module.search_orders(db, 10, "O'Brien")] == [1]


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_sort_key_that_is_not_in_the_allowed_list_is_refused(module):
    """``cost_pence`` is a real column, and it is not one the results table offers."""
    db = make_db(module)
    with pytest.raises(ValueError):
        module.search_orders(db, 10, "ORD", sort="cost_pence")


@pytest.mark.parametrize("module", FIXED_ONLY)
def test_a_percent_sign_in_the_term_matches_only_a_percent_sign(module):
    """A correctness point, not a security one: ``%`` in the term is not a wildcard."""
    db = make_db(module)
    assert [o.id for o in module.search_orders(db, 10, "50%")] == [2]
