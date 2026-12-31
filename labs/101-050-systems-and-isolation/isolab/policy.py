"""Two role policies for the same job, and a small evaluator that says what each allows.

The job: a worker reads report inputs from one storage prefix and writes results to another.
BROAD_ROLE is what gets written when the first request fails and somebody adds a wildcard.
LEAST_PRIVILEGE_ROLE names the two actions and the two prefixes the job uses.

The policy shape (statements with an effect, actions and resources, `*` as a wildcard) is
the common one across cloud providers. The evaluator covers that shape and nothing else:
no conditions, no permission boundaries, no resource-side policies. It is a teaching model,
not a replacement for a provider's own policy simulator.

    python3 -m isolab.policy      # what stolen credentials could do under each role
"""

from __future__ import annotations

from fnmatch import fnmatchcase

BROAD_ROLE = {
    "Role": "report-worker (broad)",
    "Statement": [
        {"Effect": "Allow", "Action": ["storage:*"], "Resource": ["*"]},
        {"Effect": "Allow", "Action": ["identity:*"], "Resource": ["*"]},
        {"Effect": "Allow", "Action": ["secrets:GetValue"], "Resource": ["*"]},
    ],
}

LEAST_PRIVILEGE_ROLE = {
    "Role": "report-worker (least privilege)",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["storage:GetObject"],
            "Resource": ["bucket/reports/input/*"],
        },
        {
            "Effect": "Allow",
            "Action": ["storage:PutObject"],
            "Resource": ["bucket/reports/output/*"],
        },
    ],
}

# What the job needs, then what somebody holding the role's credentials might try.
REQUESTS = [
    ("the job: read an input file", "storage:GetObject", "bucket/reports/input/2026-12.csv"),
    ("the job: write a result", "storage:PutObject", "bucket/reports/output/2026-12.pdf"),
    ("read another team's data", "storage:GetObject", "bucket/payroll/2026-12.csv"),
    ("overwrite an input file", "storage:PutObject", "bucket/reports/input/2026-12.csv"),
    ("delete the results", "storage:DeleteObject", "bucket/reports/output/2026-12.pdf"),
    ("read a database password", "secrets:GetValue", "secret/prod/db-password"),
    ("create a new access key", "identity:CreateAccessKey", "user/admin"),
    ("attach a policy to itself", "identity:AttachRolePolicy", "role/report-worker"),
]


def _matches(patterns: list[str], value: str) -> bool:
    return any(fnmatchcase(value, pattern) for pattern in patterns)


def is_allowed(policy: dict, action: str, resource: str) -> bool:
    """Default deny. An explicit Deny wins over any Allow."""
    allowed = False
    for statement in policy["Statement"]:
        if _matches(statement["Action"], action) and _matches(statement["Resource"], resource):
            if statement["Effect"] == "Deny":
                return False
            allowed = True
    return allowed


def wildcard_findings(policy: dict) -> list[str]:
    """The review comments a wildcard earns: one line per Allow statement that has one."""
    findings = []
    for number, statement in enumerate(policy["Statement"], start=1):
        if statement["Effect"] != "Allow":
            continue
        for action in statement["Action"]:
            if "*" in action:
                findings.append(f"statement {number}: action wildcard {action!r}")
        for resource in statement["Resource"]:
            if resource == "*":
                findings.append(f"statement {number}: every resource ('*')")
    return findings


def compare(requests: list[tuple[str, str, str]] = REQUESTS) -> str:
    lines = [f"{'request':<28} {'action':<26} {'broad':<6} least-privilege"]
    lines.append(f"{'-' * 28} {'-' * 26} {'-' * 6} {'-' * 15}")
    for label, action, resource in requests:
        broad = "allow" if is_allowed(BROAD_ROLE, action, resource) else "deny"
        least = "allow" if is_allowed(LEAST_PRIVILEGE_ROLE, action, resource) else "deny"
        lines.append(f"{label:<28} {action:<26} {broad:<6} {least}")
    for policy in (BROAD_ROLE, LEAST_PRIVILEGE_ROLE):
        count = sum(is_allowed(policy, action, resource) for _, action, resource in requests)
        lines.append(f"{policy['Role']}: {count} of {len(requests)} requests allowed")
    return "\n".join(lines)


if __name__ == "__main__":
    print(compare())
    print()
    for role in (BROAD_ROLE, LEAST_PRIVILEGE_ROLE):
        found = wildcard_findings(role)
        print(f"wildcards in {role['Role']}: {len(found)}")
        for line in found:
            print(f"  {line}")
