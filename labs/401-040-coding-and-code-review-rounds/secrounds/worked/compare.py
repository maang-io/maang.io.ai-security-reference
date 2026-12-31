"""Run the first answer and the corrected engine against the same table of cases.

uv run python -m secrounds.worked.compare
"""

import tempfile
import time

from secrounds.worked import policy_naive
from secrounds.worked.cases import HOSTILE_WORDS, WORDS_RULE, build_cases, make_workspace
from secrounds.worked.model import Call
from secrounds.worked.policy import Policy

SLOW = 0.05  # seconds; a decision slower than this is reported as slow


def run_naive(case) -> str:
    start = time.perf_counter()
    try:
        effect = policy_naive.decide(case.rules, case.call)
    except Exception as exc:  # noqa: BLE001 (the table reports any failure)
        return f"raises {type(exc).__name__}"
    slow = time.perf_counter() - start > SLOW
    return f"{effect} (slow)" if slow else effect


def run_corrected(case, root: str, audit: list) -> str:
    return Policy(case.rules, root, audit.append).decide(case.call).effect


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = f"{tmp}/app"
        make_workspace(root)
        audit: list[dict] = []
        cases = build_cases(root)
        print(f"{'case':<40} {'expected':<9} {'first answer':<22} corrected")
        wrong = 0
        for case in cases:
            naive = run_naive(case)
            fixed = run_corrected(case, root, audit)
            mark = "" if naive == case.expected else "  <-- wrong"
            wrong += naive != case.expected
            label = case.name + (" *" if case.given else "")
            print(f"{label:<40} {case.expected:<9} {naive:<22} {fixed}{mark}")
        print("\n* one of the four examples stated in the prompt")
        print(f"first answer: {len(cases) - wrong} of {len(cases)} right, {wrong} wrong")
        print(f"corrected: audit records written: {len(audit)} for {len(cases)} decisions")

        print("\nTime for one decision on the nested-repeat rule (argument: n letters, then '!')")
        print(f"{'n':>3} {'first answer':>14} {'corrected':>12}")
        policy = Policy([WORDS_RULE], root, audit.append)
        for n in (12, 16, 20, len(HOSTILE_WORDS) - 1):
            call = Call("shell", {"cmd": "a" * n + "!"})
            start = time.perf_counter()
            policy_naive.decide([WORDS_RULE], call)
            naive_time = time.perf_counter() - start
            start = time.perf_counter()
            policy.decide(call)
            fixed_time = time.perf_counter() - start
            print(f"{n:>3} {naive_time:>12.4f} s {fixed_time:>10.6f} s")


if __name__ == "__main__":
    main()
