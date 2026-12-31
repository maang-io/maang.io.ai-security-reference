"""Order search for the shop back office."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

PAGE_SIZE = 50

# The sort keys a caller may send, and the column each one stands for.
SORT_COLUMNS = {
    "created_at": "created_at",
    "total_pence": "total_pence",
    "reference": "reference",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    customer_id INTEGER NOT NULL,
    reference TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    total_pence INTEGER NOT NULL,
    cost_pence INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Order:
    """One row of the search result, as shown to back office staff."""

    id: int
    customer_id: int
    reference: str
    note: str
    total_pence: int
    created_at: str


def _like_pattern(term: str) -> str:
    """Build a "contains" pattern in which ``%`` and ``_`` in the term match themselves."""
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def search_orders(
    db: sqlite3.Connection,
    customer_id: int,
    term: str,
    sort: str = "created_at",
    descending: bool = True,
) -> list[Order]:
    """Return one customer's orders whose reference or note contains ``term``.

    ``sort`` is the column the staff member clicked in the results table:
    ``created_at``, ``total_pence`` or ``reference``.
    """
    column = SORT_COLUMNS.get(sort)
    if column is None:
        raise ValueError(f"unsupported sort key: {sort!r}")
    direction = "DESC" if descending else "ASC"
    pattern = _like_pattern(term)
    query = f"""
        SELECT id, customer_id, reference, note, total_pence, created_at
        FROM orders
        WHERE customer_id = ?
          AND (reference LIKE ? ESCAPE '\\' OR note LIKE ? ESCAPE '\\')
        ORDER BY {column} {direction}
        LIMIT ?
    """
    rows = db.execute(query, (customer_id, pattern, pattern, PAGE_SIZE)).fetchall()
    return [Order(*row) for row in rows]
