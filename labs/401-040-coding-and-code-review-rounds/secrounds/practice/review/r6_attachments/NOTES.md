# Review sample 6: attachments

## Verdict

No finding. This code is fine.

## What the code does

`get_attachments` returns the rows for a list of attachment ids on one ticket, after it checks that the ticket belongs to the user's organisation. `open_attachment` opens the stored file for one of those rows. Input enters as `ticket_id` and `attachment_ids` from the request, `user` comes from the session, and `stored_name` comes from the database row. The code can reach the `attachments` table and the files under the attachment folder.

## Why it is fine

| Line that looks suspicious | Why it is fine |
| --- | --- |
| `f"... AND id IN ({placeholders}) ORDER BY id"` | It is an f-string in SQL, so you must check what is formatted in. Here it is only `placeholders`, and that is a row of question marks. No value from the request is in the SQL text. |
| `placeholders = ",".join("?" * len(ids))` | The request controls how many question marks there are, and nothing else. The values go in the parameter tuple `(ticket_id, *ids)` and are bound. This is the standard way to write `IN` with a list. |
| `len(ids) > MAX_IDS` | A limit of 50 looks arbitrary. It keeps the statement small and well under SQLite's limit on bound parameters. |
| The attachment query has no `org_id` | It does not need one. It has `ticket_id = ?`, and that ticket was checked against `user.org_id` a few lines above. An attachment id from another ticket matches no row. |
| `raise LookupError("ticket not found")` for another organisation's ticket | The same answer as for a ticket that does not exist. A caller cannot use it to learn which ticket ids are real. |
| `base / stored_name` | Joining a name into a path is the pattern behind path traversal, and an absolute `stored_name` would replace `base` completely. The next lines handle both cases. |
| `os.path.realpath` on both sides, then `is_relative_to` | Both paths are resolved first, so parent-directory segments and symbolic links are followed before the check. The check compares whole path components, so a sibling folder such as `attachments-old` is outside `attachments`. A check with `str.startswith` would get that wrong. |

## What is fine and worth saying

- The organisation check comes first, before any attachment is read.
- The organisation comes from `user.org_id`, which is from the session, not from the request.
- `stored_name` is a server-side value from the database. The user's own file name is kept separately as `display_name` and is never used in a path.
- `open_attachment` still checks the resolved path. That is a second layer: it holds even if a bad `stored_name` gets into the table one day.
- Duplicate ids are removed before the count is checked.
- A missing file and a file outside the folder give the same error.

## Questions a strong reviewer asks

- Who writes `stored_name`? The safety of `open_attachment` rests on that column holding a name the server generated. Ask to see the upload code, and check that it does not store the user's file name there.
- Is `get_attachments` the only way to reach `open_attachment`? If another caller passes a name from a request, the check in `open_attachment` becomes the only control.
- Can a user in the organisation see every ticket, or only some? The code checks the organisation. If tickets can be private to a team or an agent, that rule needs to be here too.

A smaller remark you may add: there is a short gap between the `realpath` check and `open`. Someone who can already create links inside the attachment folder could use it, and such a person has more direct options. Mention it, and do not rate it.

## A common weak review

A reviewer who is new to security sees an f-string inside `execute` and reports SQL injection. The interviewer then asks "which value reaches the SQL text?", and there is no answer. The same reviewer may report path traversal on `base / stored_name` without reading the three lines that follow, or without asking where `stored_name` comes from. Matching on a pattern is the start of a review. You must then follow the value. Here every value you follow ends in a bound parameter or a checked path, so the correct review is "no finding", with the reasons above.
