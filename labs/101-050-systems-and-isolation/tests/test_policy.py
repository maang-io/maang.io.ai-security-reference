"""The two role policies and the evaluator. These run anywhere."""

from __future__ import annotations

from isolab.policy import (
    BROAD_ROLE,
    LEAST_PRIVILEGE_ROLE,
    REQUESTS,
    compare,
    is_allowed,
    wildcard_findings,
)

JOB = [request for request in REQUESTS if request[0].startswith("the job")]
ABUSE = [request for request in REQUESTS if not request[0].startswith("the job")]


def test_both_roles_let_the_job_run():
    assert len(JOB) == 2
    for _, action, resource in JOB:
        assert is_allowed(BROAD_ROLE, action, resource)
        assert is_allowed(LEAST_PRIVILEGE_ROLE, action, resource)


def test_the_broad_role_also_allows_everything_an_attacker_tries():
    assert len(ABUSE) == 6
    assert all(is_allowed(BROAD_ROLE, action, resource) for _, action, resource in ABUSE)


def test_the_least_privilege_role_allows_none_of_it():
    assert not any(
        is_allowed(LEAST_PRIVILEGE_ROLE, action, resource) for _, action, resource in ABUSE
    )


def test_nothing_is_allowed_unless_a_statement_allows_it():
    assert not is_allowed({"Statement": []}, "storage:GetObject", "bucket/reports/input/a.csv")
    assert not is_allowed(LEAST_PRIVILEGE_ROLE, "storage:ListBuckets", "*")


def test_the_resource_must_match_as_well_as_the_action():
    assert is_allowed(LEAST_PRIVILEGE_ROLE, "storage:GetObject", "bucket/reports/input/a.csv")
    assert not is_allowed(LEAST_PRIVILEGE_ROLE, "storage:GetObject", "bucket/reports/output/a.pdf")
    assert not is_allowed(LEAST_PRIVILEGE_ROLE, "storage:PutObject", "bucket/reports/input/a.csv")


def test_an_explicit_deny_wins_over_an_allow():
    policy = {
        "Statement": [
            {"Effect": "Allow", "Action": ["storage:*"], "Resource": ["*"]},
            {"Effect": "Deny", "Action": ["storage:DeleteObject"], "Resource": ["*"]},
        ]
    }
    assert is_allowed(policy, "storage:GetObject", "bucket/x")
    assert not is_allowed(policy, "storage:DeleteObject", "bucket/x")


def test_matching_is_case_sensitive():
    assert not is_allowed(LEAST_PRIVILEGE_ROLE, "storage:getobject", "bucket/reports/input/a.csv")


def test_wildcards_are_found_in_the_broad_role_only():
    assert len(wildcard_findings(BROAD_ROLE)) == 5
    assert wildcard_findings(LEAST_PRIVILEGE_ROLE) == []


def test_the_comparison_counts_what_each_role_allows():
    text = compare()
    assert "report-worker (broad): 8 of 8 requests allowed" in text
    assert "report-worker (least privilege): 2 of 8 requests allowed" in text
