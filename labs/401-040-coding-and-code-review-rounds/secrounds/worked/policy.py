"""The corrected policy engine, in the order the lesson builds it.

Stage 2: the most restrictive matching rule wins, and no match means deny.
Stage 3: paths are resolved before they are compared, and compared by component.
Stage 4: argument patterns are globs matched by a loop, and input is capped.
Stage 5: every decision is recorded, and a decision that cannot be recorded is a deny.
"""

import hashlib
import json
import os
import time
from collections.abc import Callable
from pathlib import PurePath

from secrounds.worked.model import ALLOW, ASK, DENY, Call, Decision, Rule

# --- Stage 2: precedence -------------------------------------------------------------

_RANK = {ALLOW: 0, ASK: 1, DENY: 2}


def most_restrictive(matched: list[tuple[int, Rule]]) -> tuple[str, tuple[int, ...]]:
    """Return the winning effect and the positions of the rules that carry it."""
    if not matched:
        return DENY, ()
    effect = max((rule.effect for _, rule in matched), key=_RANK.__getitem__)
    return effect, tuple(i for i, rule in matched if rule.effect == effect)


# --- Stage 3: paths ------------------------------------------------------------------


def resolve(root: str, raw: str) -> str:
    """Turn the path in a call into the path the operating system would open.

    A relative path is taken from the workspace root. `realpath` then removes `.` and `..`
    and follows symbolic links. A path the system cannot take raises ValueError.
    """
    if "\x00" in raw:
        raise ValueError("NUL byte in path")
    return os.path.realpath(os.path.join(root, raw))


def within(path: str, prefix: str, *, fold_case: bool) -> bool:
    """True when `path` is `prefix` or inside it. Both must already be resolved.

    The comparison is by whole component, so `/work/app-backup` is not inside `/work/app`.
    """
    have, want = PurePath(path).parts, PurePath(prefix).parts
    if fold_case:
        have = tuple(p.casefold() for p in have)
        want = tuple(p.casefold() for p in want)
    return have[: len(want)] == want


# --- Stage 4: argument patterns ------------------------------------------------------

MAX_NAME = 128  # characters in a tool name or an argument name
MAX_VALUE = 4096  # characters in one argument value
MAX_ARGS = 32


def glob_match(pattern: str, text: str) -> bool:
    """Match the whole of `text`. `*` is any run of characters; the rest is literal.

    There is no backtracking: each literal piece is searched for once, left to right, so
    the work is bounded by len(pattern) * len(text).
    """
    head, *rest = pattern.split("*")
    if not rest:
        return text == pattern
    *middle, tail = rest
    end = len(text) - len(tail)
    if not text.startswith(head) or not text.endswith(tail) or end < len(head):
        return False
    pos = len(head)
    for piece in middle:
        found = text.find(piece, pos, end)
        if found < 0:
            return False
        pos = found + len(piece)
    return True


def well_formed(call: object) -> bool:
    """A call is input from a model. Check its shape before anything reads it."""
    if not isinstance(call, Call) or not isinstance(call.tool, str):
        return False
    if len(call.tool) > MAX_NAME:
        return False
    if not isinstance(call.args, dict) or len(call.args) > MAX_ARGS:
        return False
    return all(
        isinstance(k, str) and len(k) <= MAX_NAME and isinstance(v, str) and len(v) <= MAX_VALUE
        for k, v in call.args.items()
    )


# --- Stage 5: the engine, with an audit record for every decision --------------------


class Policy:
    def __init__(
        self,
        rules: list[Rule],
        root: str,
        audit: Callable[[dict], None],
        *,
        path_arg: str = "path",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._root = os.path.realpath(root)
        self._audit = audit
        self._path_arg = path_arg
        self._clock = clock
        self._rules = [self._load(rule) for rule in rules]

    def _load(self, rule: Rule) -> Rule:
        # A misspelt effect must stop the policy from loading. It must not become a rule
        # that never denies.
        if rule.effect not in _RANK:
            raise ValueError(f"unknown effect: {rule.effect!r}")
        if rule.path_prefix is None:
            return rule
        # Rule prefixes go through the same resolver as call paths.
        prefix = resolve(self._root, rule.path_prefix)
        return Rule(rule.effect, rule.tool, prefix, dict(rule.args))

    def _matches(self, rule: Rule, call: Call, path: str | None) -> bool:
        if rule.tool not in ("*", call.tool):
            return False
        if rule.path_prefix is not None:
            # A rule that restricts matches loosely; a rule that permits matches exactly.
            loose = rule.effect != ALLOW
            if path is None or not within(path, rule.path_prefix, fold_case=loose):
                return False
        return all(
            name in call.args and glob_match(pattern, call.args[name])
            for name, pattern in rule.args.items()
        )

    def _evaluate(self, call: Call) -> Decision:
        if not well_formed(call):
            return Decision(DENY, "malformed call")
        path = None
        if self._path_arg in call.args:
            try:
                path = resolve(self._root, call.args[self._path_arg])
            except (ValueError, OSError):
                return Decision(DENY, "path could not be resolved")
        matched = [(i, r) for i, r in enumerate(self._rules) if self._matches(r, call, path)]
        effect, rules = most_restrictive(matched)
        reason = "matched rule" if rules else "no rule matched"
        return Decision(effect, reason, rules, path)

    def decide(self, call: Call) -> Decision:
        decision = self._evaluate(call)
        try:
            self._audit(self._record(call, decision))
        except Exception:  # noqa: BLE001 (any failure to record must deny)
            # No record, no action. The caller sees a deny, whatever the rules said.
            return Decision(DENY, "audit record could not be written", (), decision.path)
        return decision

    def _record(self, call: Call, decision: Decision) -> dict:
        record = {
            "time": self._clock(),
            "effect": decision.effect,
            "reason": decision.reason,
            "rules": list(decision.rules),
            "path": decision.path,
        }
        if decision.reason == "malformed call":
            # Nothing in a malformed call can be trusted to print or to hash.
            record["tool"] = None
            return record
        # Argument values can hold secrets, so the record keeps their names and a digest.
        canonical = json.dumps(call.args, sort_keys=True, separators=(",", ":"))
        record["tool"] = call.tool
        record["arg_names"] = sorted(call.args)
        record["args_sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
        return record
