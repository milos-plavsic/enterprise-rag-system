import hashlib
import json
from pathlib import Path

import pytest

from scripts.evaluate_release_findings import (
    evaluate,
    input_evidence_sha256,
    release_vex,
)


ROOT = Path(__file__).resolve().parents[1]
CONFIG = "sha256:" + "a" * 64
MANIFEST = "sha256:" + "b" * 64
SCANNER_MANIFEST = "sha256:" + "c" * 64
SOURCE_DIGEST = "sha256:" + hashlib.sha256(b"application-source").hexdigest()
PYTHON_VERSION = "3.15.3_git20261211-r0"


def evidence():
    return {
        "schema": 1,
        "source_tree_sha256": SOURCE_DIGEST,
        "dependency_tree_sha256": "sha256:" + hashlib.sha256(b"installed-dependencies").hexdigest(),
        "runtime_python": "3.15.3",
        "runtime_openssl": "OpenSSL 4.0.4 1 Dec 2026",
        "runtime_sqlite": "3.55.0",
        "runtime_uid": 65532,
        "runtime_gid": 65532,
        "runtime_ca_file": "/etc/ssl/cert.pem",
        "runtime_ca_dir": None,
        "runtime_libraries": {
            "libcrypto": ["/usr/lib/libcrypto.so.4"],
            "libssl": ["/usr/lib/libssl.so.4"],
            "sqlite": ["/usr/lib/libsqlite3.so.0"],
        },
        "stdlib_security_paths": {
            "ssl_get_server_certificate_absent": True,
        },
        "invariants": {
            "sqlite_cli_absent": True,
            "sqlite_runtime_patched": True,
            "openssl_runtime_verified": True,
            "system_openssl_mapped": True,
            "ca_trust_available": True,
            "no_shell": True,
            "no_package_manager": True,
            "no_busybox": True,
            "no_pip": True,
            "no_setuptools": True,
            "runtime_user_nonroot": True,
            "ssl_get_server_certificate_not_in_execute_path": True,
        },
    }


def policy():
    return json.loads((ROOT / "security/chainguard-python-runtime.json").read_text())


def sbom():
    return {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"name": "python-3.15-runtime", "versionInfo": PYTHON_VERSION},
            {"name": "cpython", "versionInfo": "3f91effd72e814adca4b4694cd35b8d670cec97d"},
            {"name": "openssl-4.0-libcrypto", "versionInfo": "4.0.4-r4"},
            {"name": "openssl-4.0-libssl", "versionInfo": "4.0.4-r4"},
            {"name": "sqlite-libs", "versionInfo": "3.55.0-r0"},
            {"name": "ca-certificates-bundle", "versionInfo": "20261118-r0"},
        ],
    }


def dockerfile_raw():
    p = policy()
    return (
        "# syntax=docker/dockerfile:1\\n"
        f"FROM {p['base_images']['build']} AS build\\n"
        f"FROM {p['base_images']['runtime']} AS runtime\\n"
    ).encode()


def identity():
    return {
        "config_digest": CONFIG,
        "manifest_digest": MANIFEST,
        "scanner_manifest_digest": SCANNER_MANIFEST,
        "product_id": "https://github.com/milos-plavsic/enterprise-rag-system/image/" + "b" * 64,
    }


def gmatch(cve, package, version, severity="Medium", package_type="apk"):
    return {
        "vulnerability": {"id": cve, "severity": severity},
        "artifact": {"name": package, "version": version, "type": package_type},
    }


def tmatch(cve, package, version, severity="MEDIUM"):
    return {
        "VulnerabilityID": cve,
        "Severity": severity,
        "PkgName": package,
        "InstalledVersion": version,
    }


def grype(*matches):
    return {
        "source": {
            "type": "image",
            "target": {"imageID": CONFIG, "manifestDigest": SCANNER_MANIFEST},
        },
        "matches": list(matches),
    }


def trivy(*matches):
    return {
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": CONFIG},
        "Results": [{
            "Class": "os-pkgs",
            "Type": "wolfi",
            "Vulnerabilities": list(matches),
        }],
    }


def test_exact_fixed_and_not_affected_cves_are_accounted():
    result = evaluate(
        grype(
            gmatch("CVE-2026-115559", "python-3.15", PYTHON_VERSION),
            gmatch("CVE-2026-16052", "python-3.15", PYTHON_VERSION, "Low"),
        ),
        trivy(
            tmatch("CVE-2026-19552", "python-3.15-runtime", PYTHON_VERSION, "NEGLIGIBLE"),
            tmatch("CVE-2026-119586", "sqlite-libs", "3.55.0-r0", "HIGH"),
        ),
        evidence(), policy(), identity(), sbom(), dockerfile_raw(),
    )
    assert result["unresolved"] == []
    assert len(result["resolved"]) == 4
    assert {row["id"]: row["disposition"] for row in result["resolved"]} == {
        "CVE-2026-115559": "fixed",
        "CVE-2026-16052": "fixed",
        "CVE-2026-19552": "not_affected",
        "CVE-2026-119586": "not_affected",
    }


def test_unreviewed_python_cve_remains_unresolved():
    result = evaluate(
        grype(gmatch("CVE-2026-999999", "python-3.15", PYTHON_VERSION)),
        trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw(),
    )
    assert result["resolved"] == []
    assert result["unresolved"][0]["id"] == "CVE-2026-999999"


@pytest.mark.parametrize(
    "match",
    [
        gmatch("CVE-2026-115559", "python-3.15", "3.15.2_git20261211-r0"),
        gmatch("CVE-2026-115559", "python", PYTHON_VERSION),
        gmatch("CVE-2026-115559", "python-3.15", PYTHON_VERSION, package_type="binary"),
    ],
)
def test_python_fix_requires_exact_package_version_and_type(match):
    result = evaluate(grype(match), trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw())
    assert result["unresolved"][0]["id"] == "CVE-2026-115559"


def test_not_affected_ssl_api_requires_source_path_evidence():
    broken = evidence()
    broken["stdlib_security_paths"]["ssl_get_server_certificate_absent"] = False
    broken["invariants"]["ssl_get_server_certificate_not_in_execute_path"] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate(
            grype(gmatch("CVE-2026-19552", "python-3.15", PYTHON_VERSION)),
            trivy(), broken, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_sqlite_not_affected_requires_cli_absent():
    broken = evidence()
    broken["invariants"]["sqlite_cli_absent"] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate(
            grype(gmatch("CVE-2026-119586", "sqlite-libs", "3.55.0-r0")),
            trivy(), broken, policy(), identity(), sbom(), dockerfile_raw(),
        )


@pytest.mark.parametrize(
    "package",
    [
        {"name": "python-3.15-runtime", "versionInfo": "3.15.2_git20261211-r0"},
        {"name": "openssl-4.0-libcrypto", "versionInfo": "4.0.3-r0"},
        {"name": "sqlite-libs", "versionInfo": "3.54.1-r0"},
    ],
)
def test_sbom_must_bind_exact_runtime_package_versions(package):
    broken = sbom()
    name = package["name"]
    broken["packages"] = [p for p in broken["packages"] if p["name"] != name]
    broken["packages"].append(package)
    with pytest.raises(ValueError, match="exact package"):
        evaluate(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_sbom_must_exclude_build_and_shell_packages():
    broken = sbom()
    broken["packages"].append({"name": "busybox", "versionInfo": "1.38.0-r9"})
    with pytest.raises(ValueError, match="build or shell packages"):
        evaluate(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_sbom_must_bind_python_to_reviewed_source_commit():
    broken = sbom()
    next(p for p in broken["packages"] if p["name"] == "cpython")["versionInfo"] = "0" * 40
    with pytest.raises(ValueError, match="source commit"):
        evaluate(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


@pytest.mark.parametrize("invariant", list(evidence()["invariants"]))
def test_runtime_invariants_fail_closed(invariant):
    broken = evidence()
    broken["invariants"][invariant] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate(grype(), trivy(), broken, policy(), identity(), sbom(), dockerfile_raw())


def test_scanner_identity_mismatch_fails_closed():
    bad_grype = grype()
    bad_grype["source"]["target"]["imageID"] = "sha256:" + "d" * 64
    with pytest.raises(ValueError, match="Grype identity mismatch"):
        evaluate(bad_grype, trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw())

    bad_trivy = trivy()
    bad_trivy["Metadata"]["ImageID"] = "sha256:" + "e" * 64
    with pytest.raises(ValueError, match="Trivy identity mismatch"):
        evaluate(grype(), bad_trivy, evidence(), policy(), identity(), sbom(), dockerfile_raw())


def test_invalid_scanner_severity_fails_closed():
    with pytest.raises(ValueError, match="unrecognized scanner severity"):
        evaluate(
            grype(gmatch("CVE-2026-999999", "python-3.15", PYTHON_VERSION, "BLOCKER")),
            trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_release_vex_binds_runtime_components_and_justifications():
    p = policy()
    e = evidence()
    i = identity()
    sbom_digest = "sha256:" + hashlib.sha256(b"sbom").hexdigest()
    vex = release_vex(
        p, e, i,
        "sha256:" + hashlib.sha256(b"policy").hexdigest(),
        "sha256:" + hashlib.sha256(b"generator").hexdigest(),
        sbom_digest,
        "sha256:" + hashlib.sha256(dockerfile_raw()).hexdigest(),
    )
    statements = {row["vulnerability"]["name"]: row for row in vex["statements"]}
    assert set(statements) == {
        "CVE-2026-115559", "CVE-2026-16052",
        "CVE-2026-19552", "CVE-2026-119586",
    }
    assert statements["CVE-2026-115559"]["status"] == "fixed"
    assert statements["CVE-2026-16052"]["status"] == "fixed"
    assert "justification" not in statements["CVE-2026-115559"]
    assert statements["CVE-2026-19552"]["status"] == "not_affected"
    assert statements["CVE-2026-19552"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert statements["CVE-2026-119586"]["status"] == "not_affected"
    assert statements["CVE-2026-119586"]["justification"] == "vulnerable_code_not_present"
    python_purl = "pkg:apk/wolfi/python-3.15-runtime@" + PYTHON_VERSION + "?arch=x86_64"
    sqlite_purl = "pkg:apk/wolfi/sqlite-libs@3.55.0-r0?arch=x86_64"
    assert statements["CVE-2026-115559"]["products"][0]["subcomponents"][0]["@id"] == python_purl
    assert statements["CVE-2026-119586"]["products"][0]["subcomponents"][0]["@id"] == sqlite_purl
    assert SOURCE_DIGEST in statements["CVE-2026-19552"]["status_notes"]
    assert sbom_digest in statements["CVE-2026-19552"]["status_notes"]
    dockerfile_digest = "sha256:" + hashlib.sha256(dockerfile_raw()).hexdigest()
    assert dockerfile_digest in statements["CVE-2026-19552"]["status_notes"]
    assert evidence()["dependency_tree_sha256"] in statements["CVE-2026-19552"]["status_notes"]


def test_evidence_hashes_cover_all_inputs_including_sbom():
    hashes = input_evidence_sha256(b"g", b"t", b"r", b"p", b"i", b"s", b"d", b"c")
    assert set(hashes) == {
        "grype_report", "trivy_report", "runtime_evidence",
        "release_policy", "image_identity", "sbom_report", "dockerfile", "decision_generator",
    }
    assert hashes["sbom_report"] == "sha256:" + hashlib.sha256(b"s").hexdigest()


def test_dockerfile_requires_exact_pinned_build_and_runtime_digests():
    wrong = dockerfile_raw().replace(b"sha256:dd08", b"sha256:ee08")
    with pytest.raises(ValueError, match="Dockerfile FROM stages"):
        evaluate(grype(), trivy(), evidence(), policy(), identity(), sbom(), wrong)


def test_policy_review_sources_are_https():
    assert all(url.startswith("https://") for url in policy()["reviewed_against"])
