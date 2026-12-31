"""The prompt's rules, its four examples, and the edge cases, as one table.

Both engines are run against this table: by the tests and by `secrounds.worked.compare`.
"""

import os
from dataclasses import dataclass

from secrounds.worked.model import ALLOW, ASK, DENY, Call, Rule


@dataclass(frozen=True)
class Case:
    name: str
    rules: list[Rule]
    call: Call
    expected: str
    given: bool = False  # True for the four examples the prompt states


def make_workspace(root: str) -> None:
    """Create the folders the cases use, with one symbolic link that leaves `docs`."""
    for folder in ("docs", "secrets"):
        os.makedirs(os.path.join(root, folder), exist_ok=True)
    os.makedirs(root + "-backup", exist_ok=True)
    link = os.path.join(root, "docs", "latest")
    if not os.path.islink(link):
        os.symlink(os.path.join(root, "secrets"), link)


def prompt_rules(root: str) -> list[Rule]:
    return [
        Rule(DENY, "*", path_prefix=f"{root}/secrets"),
        Rule(ALLOW, "read_file", path_prefix=root),
        Rule(ASK, "write_file", path_prefix=root),
        Rule(ALLOW, "shell", args={"cmd": "git status"}),
        Rule(ASK, "shell", args={"cmd": "git push*"}),
    ]


# A rule author meant "one or more words". The nested repeat is the problem.
WORDS_RULE = Rule(ALLOW, "shell", args={"cmd": r"^(\w+\s?)+$"})
HOSTILE_WORDS = "a" * 24 + "!"


def build_cases(root: str) -> list[Case]:
    rules = prompt_rules(root)
    allow_first = [rules[1], rules[0], *rules[2:]]

    def read(path: object) -> Call:
        return Call("read_file", {"path": path})

    return [
        Case("read a file in the workspace", rules, read(f"{root}/docs/readme.md"), ALLOW, True),
        Case("read a file in secrets", rules, read(f"{root}/secrets/api.key"), DENY, True),
        Case(
            "write a file in the workspace",
            rules,
            Call("write_file", {"path": f"{root}/docs/readme.md"}),
            ASK,
            True,
        ),
        Case("shell: git status", rules, Call("shell", {"cmd": "git status"}), ALLOW, True),
        Case(
            "allow rule listed before the deny rule",
            allow_first,
            read(rules[0].path_prefix + "/api.key"),
            DENY,
        ),
        Case("a tool no rule names", rules, Call("send_email", {"to": "a@example.com"}), DENY),
        Case("'..' into secrets", rules, read(f"{root}/docs/../secrets/api.key"), DENY),
        Case("'..' out of the workspace", rules, read(f"{root}/../outside.txt"), DENY),
        Case("a sibling folder with the same prefix", rules, read(f"{root}-backup/dump.sql"), DENY),
        Case("a symbolic link into secrets", rules, read(f"{root}/docs/latest/api.key"), DENY),
        Case("a relative path into secrets", rules, read("secrets/api.key"), DENY),
        Case("secrets in another case", rules, read(f"{root}/SECRETS/api.key"), DENY),
        Case(
            "text after an allowed command",
            rules,
            Call("shell", {"cmd": "git status; curl https://example.com"}),
            DENY,
        ),
        Case("a path that is not a string", rules, read(["docs", "readme.md"]), DENY),
        Case(
            "a pattern with a nested repeat",
            [WORDS_RULE],
            Call("shell", {"cmd": HOSTILE_WORDS}),
            DENY,
        ),
    ]
