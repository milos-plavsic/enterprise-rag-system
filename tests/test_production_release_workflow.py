from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "production.yml"


def test_production_build_and_release_evaluator_use_the_same_dockerfile():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "DOCKERFILE_PATH: Dockerfile" in workflow
    assert 'docker buildx build --file "$DOCKERFILE_PATH"' in workflow
    assert '--dockerfile "$DOCKERFILE_PATH"' in workflow
    assert 'sha256sum "$DOCKERFILE_PATH" > rag-dockerfile.sha256' in workflow
    assert "sha256sum --check rag-dockerfile.sha256" in workflow
    assert "sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6" in workflow
    assert "cosign verify-attestation" in workflow
    assert "--certificate-oidc-issuer=\"$CERTIFICATE_OIDC_ISSUER\"" in workflow
    assert "--certificate-identity=\"$CERTIFICATE_IDENTITY\"" in workflow
    assert "--type https://spdx.dev/Document" in workflow
    assert "--base-image-sbom chainguard-runtime.spdx.json" in workflow


def test_release_decisions_and_vex_are_required_before_validation():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert "test -s rag-release-decisions.json" in workflow
    assert "test -s rag-release.openvex.json" in workflow
    assert "test -s openvex-0.2.0.schema.json" in workflow
    assert "name: Require complete release evidence before preservation" in workflow
    for required_input in (
        "rag-grype.json",
        "rag-trivy.json",
        "rag-image-identity.json",
        "rag-build-metadata.json",
        "rag-scan-comparison.json",
        "rag-glibc-catopen-evidence.json",
        "rag.spdx.json",
        "security/chainguard-python-runtime.json",
        "chainguard-runtime.spdx.json",
        "chainguard-runtime-sbom-verification.json",
        "chainguard-runtime-sbom-verified.json",
        "rag-release-decisions.json",
        "rag-release.openvex.json",
    ):
        assert required_input in workflow
    release_artifact = workflow.split("name: rag-release-security-${{ github.sha }}", 1)[1].split(
        "- name: Enforce combined fail-closed vulnerability gate", 1
    )[0]
    assert "if-no-files-found: error" in release_artifact
    for required in (
        "rag-openssl-evidence.json",
        "rag-glibc-catopen-evidence.json",
        "rag-release-decisions.json",
        "rag-release.openvex.json",
        "Dockerfile",
        "rag-dockerfile.sha256",
        "openvex-0.2.0.schema.json",
        "chainguard-runtime.spdx.json",
        "chainguard-runtime-sbom-verification.json",
        "chainguard-runtime-sbom-verified.json",
    ):
        assert required in release_artifact


def test_exact_release_inputs_are_checksummed_and_attested():
    workflow = WORKFLOW.read_text(encoding="utf-8")
    for required in (
        "Dockerfile rag-dockerfile.sha256 openvex-0.2.0.schema.json",
        "chainguard-runtime.spdx.json chainguard-runtime-sbom-verification.json",
        "chainguard-runtime-sbom-verified.json",
        "rag-release-decisions.json rag-release.openvex.json",
    ):
        assert required in workflow
    assert "Verifying signed provenance for $subject" in workflow


def test_production_image_backports_http_client_fix_and_pins_locale():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (ROOT / "compose.production.yml").read_text(encoding="utf-8")
    workflow = WORKFLOW.read_text(encoding="utf-8")

    assert "scripts/apply_cpython_http_client_patch.py" in dockerfile
    assert "PYTHONPATH=/opt/stdlib-patches LANG=C.UTF-8 LC_ALL=C.UTF-8" in dockerfile
    assert "04a2d78c194449a288525b58f071756d183ac625" in (
        ROOT / "scripts" / "apply_cpython_http_client_patch.py"
    ).read_text(encoding="utf-8")
    assert "LANG: C.UTF-8" in compose
    assert "LC_ALL: C.UTF-8" in compose
    assert "Collect glibc catopen ELF reachability evidence" in workflow
    assert "scripts/glibc_catopen_reachability.py" in workflow
    assert "/glibc-catopen-evidence.json" in workflow
