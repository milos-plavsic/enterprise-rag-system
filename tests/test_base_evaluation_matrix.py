"""Regression tests for base-image runtime probe dispatch and required-check parity."""
from __future__ import annotations

import json
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "base-evaluation.yml"
POLICY = ROOT / "security" / "main-branch-protection.json"

EXPECTED_PACKAGE_MANAGERS = {
    "alpine-current": "apk",
    "python-alpine-3.25": "apk",
    "debian-bookworm": "dpkg",
    "debian-trixie": "dpkg",
    "docker-hardened-dev": "dpkg",
    "docker-hardened-alpine": "apk",
    "chainguard-dev": "apk",
}


def _matrix_candidates(workflow: str) -> dict[str, str]:
    entries = re.findall(
        r"(?ms)^\s{10}- name: ([a-z0-9][a-z0-9.-]*)\n"
        r"(.*?)(?=^\s{10}- name: |^    env:)",
        workflow,
    )
    candidates: dict[str, str] = {}
    for name, block in entries:
        match = re.search(r"(?m)^\s{12}package_manager: (apk|dpkg)\s*$", block)
        assert match is not None, f"{name} must declare its package_manager explicitly"
        candidates[name] = match.group(1)
    return candidates


def test_every_matrix_candidate_declares_the_correct_package_manager() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert _matrix_candidates(workflow) == EXPECTED_PACKAGE_MANAGERS


def test_runtime_probe_dispatches_only_on_explicit_package_manager() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    runtime_step = workflow.split("id: runtime", 1)[1].split(
        "- name: Exercise identical deployment smoke", 1
    )[0]

    assert "PACKAGE_MANAGER:" in workflow
    assert 'case "$PACKAGE_MANAGER" in' in runtime_step
    assert re.search(r"(?m)^\s+apk\)", runtime_step)
    assert re.search(r"(?m)^\s+dpkg\)", runtime_step)
    assert re.search(r"(?m)^\s+\*\)", runtime_step)
    assert "Unsupported package manager" in runtime_step
    assert "RUNTIME_BASE_TAG" not in runtime_step, (
        "Runtime package-manager selection must not depend on image-tag substrings."
    )


def test_matrix_candidates_match_required_check_policy() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    candidates = _matrix_candidates(workflow)
    required = {
        item["context"]
        for item in policy["required_status_checks"]["checks"]
        if item["context"].startswith("Evaluate ")
    }

    assert set(candidates) == set(EXPECTED_PACKAGE_MANAGERS)
    # python-alpine-3.25 is an exploratory comparison, not a required gate.
    required_candidates = set(candidates) - {"python-alpine-3.25"}
    assert required == {f"Evaluate {name}" for name in required_candidates}
    for check in policy["required_status_checks"]["checks"]:
        if check["context"].startswith("Evaluate "):
            assert check["app_id"] == 15368



def test_dpkg_probe_uses_standard_status_database_for_all_debian_candidates() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    runtime_step = workflow.split("id: runtime", 1)[1].split(
        "- name: Exercise identical deployment smoke", 1
    )[0]

    assert 'scripts/debian_package_status.py:/tmp/debian_package_status.py:ro' in runtime_step
    assert 'from debian_package_status import parse_status' in runtime_step
    assert 'parse_status(Path("/var/lib/dpkg/status").read_text(), "libsqlite3-0")' in runtime_step
    assert 'state=="install ok installed"' in runtime_step
    assert 'status.d/libsqlite3-0' not in runtime_step
    assert 'line.startswith("Version:")' not in runtime_step
    assert 'line.startswith("Status:")' not in runtime_step


def test_generic_candidate_build_dispatches_package_manager_and_runtime_uid() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile.candidate").read_text(encoding="utf-8")

    assert 'PACKAGE_MANAGER: ${{ matrix.package_manager }}' in workflow
    assert "RUNTIME_UID: ${{ matrix.package_manager == 'dpkg' && '10001' || '65532' }}" in workflow
    assert "PURGE_BUSYBOX: ${{ matrix.name != 'chainguard-dev' }}" in workflow
    assert '--build-arg "PURGE_BUSYBOX=$PURGE_BUSYBOX"' in workflow
    assert "ARG PURGE_BUSYBOX=true" in dockerfile
    assert 'if [ "$PURGE_BUSYBOX" = "true" ]; then' in dockerfile

    assert '--build-arg "PACKAGE_MANAGER=$PACKAGE_MANAGER"' in workflow
    assert '--build-arg "RUNTIME_UID=$RUNTIME_UID"' in workflow
    assert 'RAG_UID: ${{ matrix.package_manager' in workflow
    assert 'RAG_GID: ${{ matrix.package_manager' in workflow
    assert 'elif [ "$PACKAGE_MANAGER" = "dpkg" ]; then' in dockerfile
    assert 'apk update && apk upgrade --no-cache' in dockerfile
    assert 'apt-get update && apt-get -y upgrade --no-install-recommends' in dockerfile
    assert 'USER ${RUNTIME_UID}:${RUNTIME_UID}' in dockerfile


def test_apk_candidates_have_a_runtime_probe() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    runtime_step = workflow.split("id: runtime", 1)[1].split(
        "- name: Exercise identical deployment smoke", 1
    )[0]

    assert re.search(r"(?m)^\s+apk\)", runtime_step)
    assert 'Path("/lib/apk/db/installed")' in runtime_step
    assert 'sqlite3.sqlite_version_info >= (3,54,1)' in runtime_step
    assert 'os.getuid()==os.getgid()==65532' in runtime_step


def test_candidate_scan_is_bound_to_saved_image_archive_before_policy_gate() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert 'docker save "$CANDIDATE" --output evaluation/image.tar' in workflow
    assert "scripts/image_identity.py" in workflow
    assert "image: docker-archive:evaluation/image.tar" in workflow
    assert workflow.count("--provenance=false --load") == 3
    assert "--scanner-reference evaluation/image.tar" in workflow
    assert "evaluation/image.tar evaluation/image-identity.json" in workflow
    assert "steps.identity.outcome == 'success'" in workflow
    assert 'IDENTITY: ${{ steps.identity.outcome }}' in workflow
    assert '"IDENTITY"' in workflow
    assert '[[ "$IDENTITY" == success ]]' in workflow
    assert "for stage in RUNTIME SMOKE GATE; do" in workflow
    assert "for stage in RUNTIME SMOKE IDENTITY GATE; do" not in workflow
    assert "evaluation/image.tar" in workflow


def test_pull_request_base_evaluation_never_receives_registry_secrets() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")

    # This workflow executes code from the PR merge ref. Keep it credential-free.
    assert "secrets." not in workflow
    assert "docker login" not in workflow
    assert "REGISTRY_TOKEN" not in workflow
    assert "DOCKERHUB_TOKEN" not in workflow


def test_dhi_candidates_keep_required_contexts_but_skip_untrusted_pull_requests() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    required = {
        item["context"]
        for item in policy["required_status_checks"]["checks"]
        if item["context"].startswith("Evaluate ")
    }

    # The matrix names remain stable so GitHub's required check contexts do not drift.
    assert "Evaluate docker-hardened-dev" in required
    assert "Evaluate docker-hardened-alpine" in required
    assert "push:" in workflow and "branches: [main]" in workflow
    job_definition = workflow.split("  evaluate:", 1)[1].split("    steps:", 1)[0]
    assert "if:" not in job_definition, "matrix context is unavailable in a job-level if"
    assert "Record why private DHI evaluation is skipped on pull requests" in workflow
    assert "github.ref == 'refs/heads/main'" in workflow
    assert "workflow_dispatch:" in workflow
    assert "github.ref == 'refs/heads/main'" in workflow
    assert "steps.build.outcome == 'success'" in workflow


def test_dhi_auth_is_oidc_only_pull_only_and_limited_to_protected_main() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "id-token: write" in workflow
    assert "permissions:" in workflow
    assert "vars.DOCKER_ORG" in workflow
    assert "vars.DOCKER_OIDC_CONNECTION_ID" in workflow
    assert "scripts/docker_oidc_login.py" in workflow
    assert "docker logout dhi.io" in workflow
    assert "rm -rf -- \"$DOCKER_CONFIG\"" in workflow
    assert "secrets." not in workflow
    assert "REGISTRY_TOKEN" not in workflow
    assert "DOCKERHUB_TOKEN" not in workflow


def test_dhi_bases_are_pulled_and_digest_pinned_before_candidate_build() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    pull = workflow.index("name: Pull and pin both DHI bases")
    build = workflow.index("name: Resolve candidate and record build outcome")
    assert pull < build
    assert 'docker pull --platform linux/amd64 "$BASE_TAG"' in workflow
    assert 'docker pull --platform linux/amd64 "$RUNTIME_BASE_TAG"' in workflow
    assert '${DHI_BUILD_BASE:?DHI build base was not pulled and pinned}' in workflow
    assert '${DHI_RUNTIME_BASE:?DHI runtime base was not pulled and pinned}' in workflow
    assert "--pull=false" in workflow
