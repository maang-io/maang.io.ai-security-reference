# Worked review: report exports

The lesson "The Code Review Round" reviews `sample.py` aloud. Read the lesson first if you
want to attempt the review yourself; these notes are the marking sheet.

## Verdict

Two findings, both high. Three lines that look suspicious are fine.

## What the code does

`list_reports` shows the reports of the user's team. `create_export` writes one report to a
file in the export folder and records it. `archive_exports` bundles the user's export files
into one archive whose name contains a label that the user chooses. Input enters as
`report_id`, `fmt` and `label`, and reaches the database, the file system and a shell.

## Findings

### 1. `create_export` does not check that the report belongs to the user's team

**Where:** `create_export`:

```python
    row = db.execute("SELECT id, title, body FROM reports WHERE id = ?", (report_id,)).fetchone()
```

**What is wrong:** The query selects by id alone. `list_reports` filters by `team_id`, and
this function does not, so the list hides other teams' reports and the export does not.

**Why it matters:** Any signed-in user can export any team's report by asking for its
number. The numbers are small integers. The user needs nothing except an account.

**Rating:** High. It needs only an account, it works every time, and it exposes every
customer's reports.

**The corrected lines:**

```python
    row = db.execute(
        "SELECT id, title, body FROM reports WHERE id = ? AND team_id = ?",
        (report_id, user.team_id),
    ).fetchone()
    if row is None:
        raise LookupError("report not found")
```

**CWE:** CWE-639 (authorisation bypass through a user-controlled key).

### 2. `archive_exports` puts the user's label into a shell command

**Where:** `archive_exports`:

```python
    archive = os.path.join(EXPORT_DIR, f"{user.id}-{label}.tar.gz")
    files = " ".join(row[0] for row in rows)
    subprocess.run(f"tar -czf {archive} {files}", shell=True, check=True)
```

**What is wrong:** The label is text from the user, and the command is one string given to
a shell. The shell reads characters such as spaces and semicolons in the label as syntax.

**Why it matters:** A signed-in user can make the server run commands of their choice, with
the permissions of the export service. The same label also reaches a file name with no
check, so it can name a file outside the export folder.

**Rating:** High. One account is enough, and the effect is code running on the server.

**The corrected lines:**

```python
    if not LABEL.fullmatch(label):
        raise ValueError("label: 1 to 40 letters, digits, '-' or '_'")
```

```python
    with tarfile.open(archive, "w:gz") as tar:
        for row in rows:
            tar.add(row[0], arcname=os.path.basename(row[0]))
```

`LABEL` is `re.compile(r"[A-Za-z0-9_-]{1,40}")`. `fullmatch` tests the whole label. With
`match` and a `$` at the end, a label that ends in a newline would pass.

**CWE:** CWE-78 (operating system command injection). The file name part is CWE-22.

## Why the other lines are fine

| Line that looks suspicious | Why it is fine |
|---|---|
| `hashlib.sha256(content.encode()).hexdigest()` | It is a checksum of the export, so that a download can be compared with what was written. Nothing secret is hashed and nobody is authenticated by it. |
| `path = os.path.join(EXPORT_DIR, f"report-{row[0]}-{user.id}.{fmt}")` | Every part is controlled: an integer from the database, an integer from the session, and a format that was checked against `FORMATS` a few lines above. |
| `raise ValueError(f"unknown format: {fmt}")` | It repeats the caller's own input to the caller. Ask how the web layer shows it; if it is put into a page, the page must escape it. |

## What is fine and worth saying

- Every query uses bound parameters.
- `list_reports` and the query in `archive_exports` are filtered by team and by user.
- `fmt` is checked against a fixed list before it is used.

## Questions a strong reviewer asks

- Where does `User` come from? The review assumes that the web layer builds it from the
  signed-in session and that the caller cannot set `team_id`.
- Who can read `EXPORT_DIR`, and when are export files deleted?
- Does anything else in the service build a command line?

## A common weak review

It flags the SHA-256 as "weak hashing" and the f-string in the path, and it stops before
`archive_exports` because the first function took all the time. It reports the missing team
check, if it finds it, with the words "there may be an access problem" and no rating.
