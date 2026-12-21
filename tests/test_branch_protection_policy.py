"""Regression tests for the canonical GitHub branch-protection request shape."""
from __future__ import annotations

import json
from pathlib import Path


POLICY = Path(__file__).resolve().parents[1] / "security" / "main-branch-protection.json"


def test_required_status_checks_uses_exactly_one_github_schema_variant() -> None:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    status_checks = policy["required_status_checks"]

    has_contexts = "contexts" in status_checks
    has_checks = "checks" in status_checks

    assert has_contexts ^ has_checks, (
        "GitHub branch-protection PUT requires exactly one required-status-check "
        "variant: legacy 'contexts' or app-bound 'checks', never both."
    )


def test_app_bound_checks_are_used_for_required_status_checks() -> None:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    status_checks = policy["required_status_checks"]

    assert "checks" in status_checks
    assert "contexts" not in status_checks
    assert status_checks["checks"]

    for check in status_checks["checks"]:
        assert isinstance(check["context"], str) and check["context"]
        assert isinstance(check["app_id"], int)

def test_required_checks_cover_pr_executed_python_and_public_base_jobs() -> None:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    contexts = {
        check["context"]
        for check in policy["required_status_checks"]["checks"]
    }

    expected_python = {f"tests ({minor})" for minor in ("3.11", "3.12", "3.13", "3.14", "3.15")}
    expected_public_candidates = {
        "Evaluate alpine-current",
        "Evaluate python-alpine-3.25",
        "Evaluate debian-bookworm",
        "Evaluate debian-trixie",
        "Evaluate chainguard-dev",
    }
    private_dhi_candidates = {
        "Evaluate docker-hardened-dev",
        "Evaluate docker-hardened-alpine",
    }

    assert expected_python <= contexts
    assert {name for name in contexts if name.startswith("Evaluate ")} == expected_public_candidates
    assert not (contexts & private_dhi_candidates), (
        "Private DHI jobs run only on protected main and are post-merge release "
        "gates; skipped pull-request jobs must not masquerade as pre-merge evidence."
    )

EXPECTED_CHECKS = {
    "tests (3.11)": 15368,
    "tests (3.12)": 15368,
    "tests (3.13)": 15368,
    "tests (3.14)": 15368,
    "tests (3.15)": 15368,
    "static": 15368,
    "CodeQL (Python)": 15368,
    "CodeQL": 57789,
    "CodeQL original TLS regression gate": 15368,
    "image": 15368,
    "reference": 15368,
    "Evaluate alpine-current": 15368,
    "Evaluate python-alpine-3.25": 15368,
    "Evaluate debian-bookworm": 15368,
    "Evaluate debian-trixie": 15368,
    "Evaluate chainguard-dev": 15368
}
ROOT = Path(__file__).resolve().parents[1]
DHI_WORKFLOW = ROOT / ".github" / "workflows" / "dhi-evaluation.yml"


def test_required_checks_match_the_exact_pull_request_check_contract() -> None:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    checks = policy["required_status_checks"]["checks"]

    assert len(checks) == len(EXPECTED_CHECKS)
    actual = {check["context"]: check["app_id"] for check in checks}
    assert actual == EXPECTED_CHECKS
    assert len(actual) == len(checks), "Required check contexts must be unique."


def test_canonical_policy_cannot_weaken_branch_protection_controls() -> None:
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    reviews = policy["required_pull_request_reviews"]

    assert policy["required_status_checks"]["strict"] is True
    assert policy["enforce_admins"] is True
    assert reviews["dismiss_stale_reviews"] is True
    assert reviews["required_approving_review_count"] >= 1
    assert reviews["require_last_push_approval"] is True
    assert isinstance(reviews["require_code_owner_reviews"], bool)
    assert policy["required_linear_history"] is True
    assert policy["allow_force_pushes"] is False
    assert policy["allow_deletions"] is False
    assert policy["required_conversation_resolution"] is True
    assert policy["restrictions"] is None
    assert policy["block_creations"] is False
    assert policy["lock_branch"] is False
    assert policy["allow_fork_syncing"] is False


def test_private_dhi_evaluations_are_main_only_not_pr_required_checks() -> None:
    workflow = DHI_WORKFLOW.read_text(encoding="utf-8")
    for context in ("Evaluate docker-hardened-dev", "Evaluate docker-hardened-alpine"):
        job_block = workflow.split(f"name: {context}", maxsplit=1)[1].split("\n  ", maxsplit=1)[0]
        assert "if: github.ref == 'refs/heads/main'" in job_block
        assert context not in EXPECTED_CHECKS
