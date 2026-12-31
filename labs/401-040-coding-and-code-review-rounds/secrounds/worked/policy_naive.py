"""Stage 1: a first answer. It passes the four examples in the prompt.

`tests/test_policy_naive.py` lists the edge cases it gets wrong. Do not copy it.
"""

import re

from secrounds.worked.model import ALLOW, Call, Rule


def decide(rules: list[Rule], call: Call) -> str:
    for rule in rules:
        if rule.tool not in ("*", call.tool):
            continue
        path = call.args.get("path", "")
        if rule.path_prefix is not None and not path.startswith(rule.path_prefix):
            continue
        if not all(re.match(p, call.args.get(k, "")) for k, p in rule.args.items()):
            continue
        return rule.effect
    return ALLOW
