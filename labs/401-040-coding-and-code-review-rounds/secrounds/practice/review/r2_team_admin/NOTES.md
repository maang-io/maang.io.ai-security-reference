# Review sample 2: team admin

## Verdict

One finding: `remove_member` does not check that the actor is an admin. High.

## What the code does

Four functions manage the members of a team: list them, invite one, remove one, and change a role. Input enters as `email`, `member_id` and `role` from the request, and `actor` is the signed-in member that the caller loads from the session. Every lookup is limited to the actor's own team. The one `UPDATE` in `change_role` has no team clause, and it runs on a row that `_get_member` has just checked. So the code can reach only that team's rows in `members`.

## Findings

### 1. Any member can remove any other member of the team

**Where:** `remove_member`:

```python
    member = _get_member(db, actor, member_id)
```

**What is wrong:** The function checks that the actor and the target are in the same team, and it does not check the actor's role. `invite_member` and `change_role` both call `_require_admin` first, and this function does not.

**Why it matters:** Any member of a team, with only their own ordinary login, can remove any other member of that team, including every admin. A team could be left with no admin, and the person who did it needs no extra access.

**Rating:** High. It needs only a normal member account, and it lets that member take away other people's access, including the admins'.

**The corrected lines:**

```python
    _require_admin(actor)
    member = _get_member(db, actor, member_id)
```

**CWE:** CWE-862 (missing authorisation).

## What is fine and worth saying

- The object-level check is correct everywhere. `_get_member` selects with `id = ? AND team_id = ?`, so a member id from another team is "not found". Say this out loud: the flaw is in who may call the function, not in which rows it can reach.
- `list_members` has no admin check, and that is right. Members may see their own team.
- `invite_member` takes the team from `actor.team_id`, not from the request, so nobody can invite into another team.
- `change_role` accepts only a role from `ROLES`.
- The `DELETE` repeats `team_id = ?`. The row was already checked, so this is a second safeguard and costs nothing. The `UPDATE` in `change_role` does not repeat it. That is correct today, because `_get_member` has just checked the row, and you may suggest the same second safeguard there.
- All SQL uses bound parameters.

## Questions a strong reviewer asks

- Should a member be able to remove themselves, to leave a team? The fix allows only admins. If leaving is a feature, it needs its own rule: admin, or the actor's own id.
- Can the last admin be removed or changed to a member? Neither version stops that, and a team with no admin cannot be managed.
- Is `actor.role` read from the database on each request, or kept in the session? A role kept in a session can stay "admin" after the role was taken away.

## A common weak review

A reviewer who is new to security reads `remove_member`, sees a lookup that is limited to the team, and says "access control is present". They checked that a check exists and did not ask which question it answers. The way to find this flaw is to put the four functions side by side and ask of each one: who may call this? Three have an answer in the code. One does not. A second weak review reports the missing last-admin rule as the main finding and misses that an ordinary member can reach the function at all.
