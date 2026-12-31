"""The first answer passes the prompt's four examples and gets every edge case wrong.

Each edge case is an expected failure (`xfail`), so this file documents what is wrong
without breaking the build. `strict=True` means a case that starts to pass is an error.
"""

import time

import pytest
from secrounds.worked import policy_naive
from secrounds.worked.cases import build_cases

# build_cases needs a root to write its paths; the names do not depend on it.
NAMES = [(c.name, c.given) for c in build_cases("/x")]


def _case(root: str, name: str):
    return next(c for c in build_cases(root) if c.name == name)


@pytest.mark.parametrize("name", [n for n, given in NAMES if given])
def test_first_answer_passes_the_examples_in_the_prompt(root, name):
    case = _case(root, name)
    assert policy_naive.decide(case.rules, case.call) == case.expected


@pytest.mark.parametrize("name", [n for n, given in NAMES if not given])
@pytest.mark.xfail(strict=True, reason="the first answer gets this edge case wrong")
def test_first_answer_on_the_edge_cases(root, name):
    case = _case(root, name)
    start = time.perf_counter()
    effect = policy_naive.decide(case.rules, case.call)
    assert effect == case.expected
    assert time.perf_counter() - start < 0.05


@pytest.mark.xfail(strict=True, reason="the first answer accepts any text as an effect")
def test_first_answer_rejects_a_misspelt_effect(root):
    from secrounds.worked.model import Call, Rule

    with pytest.raises(ValueError):
        policy_naive.decide([Rule("alow", "*")], Call("read_file", {}))
