# Review sample 1: order search

## Verdict

One finding, in two places: SQL built from input. High.

## What the code does

`search_orders` returns one customer's orders whose reference or note contains a search term, sorted by a column the staff member chose. Input enters through four arguments: `customer_id`, `term`, `sort` and `descending`, and all four come from the back office search form. They reach a `SELECT` on the `orders` table, which runs with whatever rights the application's database account has.

## Findings

### 1. The search term and the sort column are formatted into the SQL text

**Where:** `search_orders`, two lines of the same query:

```python
          AND (reference LIKE '%{term}%' OR note LIKE '%{term}%')
        ORDER BY {sort} {direction}
```

**What is wrong:** The f-string puts `term` and `sort` into the statement itself, so the database reads them as SQL and not as values. The author knew how to bind a value, because `customer_id` on the line above uses `?`.

**Why it matters:** Anyone who can use the search form can change what the statement means. With only a staff login they can make it return rows the `customer_id` filter was meant to exclude, and read from other tables that the database account can read. There is also a plain bug that honest users meet: a search for a name with an apostrophe, such as O'Brien, fails with a syntax error.

**Rating:** High. It needs only an ordinary staff login, and it exposes every table the database account can read.

**The corrected lines:**

```python
SORT_COLUMNS = {
    "created_at": "created_at",
    "total_pence": "total_pence",
    "reference": "reference",
}
```

```python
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
```

The two places need two different fixes, and you should say why. The term is a value, so it becomes a `?` placeholder. The sort column is an identifier, and an identifier cannot be a bound parameter: SQLite accepts `ORDER BY ?`, treats the bound text as a constant, and does not sort at all. So the column name must come from your own code. The dictionary maps each key a caller may send to a column name that you wrote, and any other key is refused.

The fixed query still uses an f-string. That is fine, because the only things formatted in are `column`, which comes from the dictionary, and `direction`, which is one of two fixed words.

**CWE:** CWE-89 (SQL injection).

### A correctness point, not a security one

`_like_pattern` escapes `%`, `_` and the backslash, and the query adds `ESCAPE '\'`. Without that, a search for `50%` also matches "500 boxes", because `%` is a wildcard in `LIKE`. This is a wrong result, not a security flaw. Say it, and label it as correctness.

```python
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
```

## What is fine and worth saying

- `customer_id` is bound with `?`. That part is correct.
- `direction` is formatted into the SQL, and it is safe. It is chosen by your code from two fixed words, and the caller only supplies a boolean.
- `PAGE_SIZE` is a constant in the module, so formatting it in was not a flaw. The fix binds it only to keep the query uniform.
- The result has a limit, so one search cannot return the whole table.
- `sqlite3`'s `execute` runs one statement only, so a second statement cannot be added to this call. That limits the damage. It does not remove the finding, because one `SELECT` can already read too much.
- `Order` does not include `cost_pence`. The fix keeps that column out of the sort keys for the same reason.

## Questions a strong reviewer asks

- Who is allowed to call this, and is the caller allowed to see every customer's orders? If any staff member may search any customer, the `customer_id` filter is a convenience and not an access rule.
- What can the application's database account do? A read-only account for search would limit the effect of a mistake like this one.
- Are there other queries in this code base built the same way? One f-string query usually has siblings.

## A common weak review

A reviewer who is new to security says "use parameters" and stops. That fixes the term and leaves `ORDER BY`, because they did not notice that a column name cannot be bound. Another weak review flags `LIMIT {PAGE_SIZE}` and `{direction}` with the same weight as the real finding, which shows the reviewer is matching on f-strings and not following where each value comes from.
