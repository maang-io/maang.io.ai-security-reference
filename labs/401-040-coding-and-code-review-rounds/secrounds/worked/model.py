"""The types the prompt gives you: a rule, a requested tool call and a decision."""

from dataclasses import dataclass, field

ALLOW, ASK, DENY = "allow", "ask", "deny"


@dataclass(frozen=True)
class Rule:
    """One line of policy. A rule matches a call when every part it names matches."""

    effect: str  # "allow", "ask" (a person must approve) or "deny"
    tool: str  # an exact tool name, or "*" for every tool
    path_prefix: str | None = None  # the call's path must be this folder or inside it
    args: dict[str, str] = field(default_factory=dict)  # argument name -> pattern


@dataclass(frozen=True)
class Call:
    """A tool call that a model asked for. Every value in it is untrusted input."""

    tool: str
    args: dict[str, str]


@dataclass(frozen=True)
class Decision:
    effect: str
    reason: str
    rules: tuple[int, ...] = ()  # positions of the rules that decided
    path: str | None = None  # the path as resolved; the tool must use this one
