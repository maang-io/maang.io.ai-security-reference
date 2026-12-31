import fnmatch
import os
import random
import time

import pytest
from secrounds.worked.cases import HOSTILE_WORDS, WORDS_RULE, build_cases, prompt_rules
from secrounds.worked.model import ALLOW, ASK, DENY, Call, Rule
from secrounds.worked.policy import MAX_VALUE, Policy, glob_match, most_restrictive, within

NAMES = [c.name for c in build_cases("/x")]


def make(root, rules=None, audit=None, **kw):
    log = [] if audit is None else audit
    return Policy(prompt_rules(root) if rules is None else rules, root, log.append, **kw)


@pytest.mark.parametrize("name", NAMES)
def test_every_case_in_the_table(root, name):
    case = next(c for c in build_cases(root) if c.name == name)
    assert make(root, case.rules).decide(case.call).effect == case.expected


# --- Stage 2 -------------------------------------------------------------------------


def test_most_restrictive_effect_wins_in_any_order():
    rules = [Rule(ALLOW, "t"), Rule(DENY, "t"), Rule(ASK, "t")]
    for order in ([0, 1, 2], [2, 1, 0], [1, 0, 2]):
        effect, _ = most_restrictive([(i, rules[i]) for i in order])
        assert effect == DENY
    assert most_restrictive([(0, rules[0]), (2, rules[2])]) == (ASK, (2,))


def test_no_match_is_deny():
    assert most_restrictive([]) == (DENY, ())


def test_empty_policy_denies_everything(root):
    decision = make(root, []).decide(Call("read_file", {"path": "docs/readme.md"}))
    assert (decision.effect, decision.reason) == (DENY, "no rule matched")


def test_misspelt_effect_stops_the_policy_from_loading(root):
    with pytest.raises(ValueError):
        make(root, [Rule("alow", "*")])


# --- Stage 3 -------------------------------------------------------------------------


def test_within_compares_whole_components():
    assert within("/work/app/docs/a.md", "/work/app", fold_case=False)
    assert within("/work/app", "/work/app", fold_case=False)
    assert not within("/work/app-backup/a.md", "/work/app", fold_case=False)
    assert not within("/work", "/work/app", fold_case=False)


def test_decision_carries_the_resolved_path(root):
    decision = make(root).decide(Call("read_file", {"path": "docs/../docs/readme.md"}))
    assert decision.effect == ALLOW
    assert decision.path == os.path.join(root, "docs", "readme.md")


def test_relative_rule_prefix_is_taken_from_the_root(root):
    policy = make(root, [Rule(ALLOW, "read_file", path_prefix="docs")])
    assert policy.decide(Call("read_file", {"path": f"{root}/docs/a.md"})).effect == ALLOW
    assert policy.decide(Call("read_file", {"path": f"{root}/secrets/a"})).effect == DENY


def test_allow_rules_do_not_fold_case(root):
    # On a case-sensitive file system DOCS is a different folder, so no allow rule covers it.
    decision = make(root).decide(Call("write_file", {"path": f"{root}/DOCS/readme.md"}))
    assert decision.effect in (ASK, DENY)
    only_allow = make(root, [Rule(ALLOW, "read_file", path_prefix=f"{root}/docs")])
    assert only_allow.decide(Call("read_file", {"path": f"{root}/DOCS/a.md"})).effect == DENY


def test_nul_byte_in_a_path_is_a_deny(root):
    decision = make(root).decide(Call("read_file", {"path": "docs/a\x00.md"}))
    assert (decision.effect, decision.reason) == (DENY, "path could not be resolved")


def test_path_rule_does_not_match_a_call_with_no_path(root):
    assert make(root).decide(Call("read_file", {"file": f"{root}/docs/a.md"})).effect == DENY


# --- Stage 4 -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "text", "expected"),
    [
        ("git status", "git status", True),
        ("git status", "git status; id", False),
        ("git push*", "git push origin main", True),
        ("git push*", "git pull", False),
        ("*.md", "readme.md", True),
        ("*.md", "readme.md.exe", False),
        ("a*b*c", "a-b-c", True),
        ("a*b*c", "a-c-b", False),
        ("ab*ba", "aba", False),
        ("*", "", True),
        ("", "", True),
        ("", "x", False),
    ],
)
def test_glob_match(pattern, text, expected):
    assert glob_match(pattern, text) is expected


def test_glob_match_agrees_with_fnmatch_on_random_input():
    rng = random.Random(40)
    for _ in range(5000):
        pattern = "".join(rng.choice("ab*") for _ in range(rng.randint(0, 6)))
        text = "".join(rng.choice("ab") for _ in range(rng.randint(0, 8)))
        assert glob_match(pattern, text) == fnmatch.fnmatchcase(text, pattern), (pattern, text)


def test_regular_expression_syntax_is_literal(root):
    policy = make(root, [WORDS_RULE])
    start = time.perf_counter()
    assert policy.decide(Call("shell", {"cmd": HOSTILE_WORDS})).effect == DENY
    assert policy.decide(Call("shell", {"cmd": "git status"})).effect == DENY
    assert time.perf_counter() - start < 0.05


def test_many_stars_on_a_long_value_stay_fast(root):
    policy = make(root, [Rule(ALLOW, "shell", args={"cmd": "*a" * 20 + "*b"})])
    start = time.perf_counter()
    assert policy.decide(Call("shell", {"cmd": "a" * MAX_VALUE})).effect == DENY
    assert time.perf_counter() - start < 0.05


@pytest.mark.parametrize(
    "call",
    [
        Call("read_file", {"path": "x" * (MAX_VALUE + 1)}),
        Call("read_file", {"path": None}),
        Call("read_file", ["docs/readme.md"]),
        Call("read_file", {str(i): "v" for i in range(40)}),
        Call("r" * 500, {}),
        Call("read_file", {"p" * 500: "docs/readme.md"}),
        Call(None, {}),
        "read_file docs/readme.md",
    ],
)
def test_malformed_call_is_a_deny_and_never_raises(root, call):
    audit = []
    decision = make(root, audit=audit).decide(call)
    assert (decision.effect, decision.reason) == (DENY, "malformed call")
    assert audit[-1]["effect"] == DENY and audit[-1]["tool"] is None


def test_rule_with_an_argument_pattern_needs_that_argument(root):
    assert make(root).decide(Call("shell", {})).effect == DENY


# --- Stage 5 -------------------------------------------------------------------------


def test_every_decision_writes_one_record(root):
    audit = []
    policy = make(root, audit=audit, clock=lambda: 1700000000.0)
    cases = build_cases(root)
    for case in cases:
        if case.rules == prompt_rules(root):
            policy.decide(case.call)
    assert len(audit) == sum(c.rules == prompt_rules(root) for c in cases)
    assert {r["effect"] for r in audit} == {ALLOW, ASK, DENY}
    assert all(r["time"] == 1700000000.0 for r in audit)


def test_record_names_the_rule_and_the_resolved_path(root):
    audit = []
    make(root, audit=audit).decide(Call("read_file", {"path": "docs/latest/api.key"}))
    record = audit[0]
    assert record["effect"] == DENY and record["rules"] == [0]
    assert record["path"] == os.path.join(root, "secrets", "api.key")
    assert record["tool"] == "read_file" and record["arg_names"] == ["path"]


def test_record_holds_no_argument_value(root):
    audit = []
    call = Call("shell", {"cmd": "deploy --token example-secret-value"})
    make(root, audit=audit).decide(call)
    assert "example-secret-value" not in repr(audit)
    assert len(audit[0]["args_sha256"]) == 64


def test_failed_audit_write_turns_an_allow_into_a_deny(root):
    def broken(record):
        raise OSError("disk full")

    policy = Policy(prompt_rules(root), root, broken)
    decision = policy.decide(Call("read_file", {"path": "docs/readme.md"}))
    assert (decision.effect, decision.reason) == (DENY, "audit record could not be written")
