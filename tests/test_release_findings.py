import base64
import hashlib
import json
from pathlib import Path

import pytest

from scripts.evaluate_release_findings import (
    evaluate as evaluate_impl,
    input_evidence_sha256,
    release_vex,
    _sbom_package_purls,
)
from scripts.extract_chainguard_sbom import (
    CHAINGUARD_CERTIFICATE_IDENTITY,
    CHAINGUARD_CERTIFICATE_OIDC_ISSUER,
    SPDX_PREDICATE_TYPE,
    extract_verified_sbom,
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
            "catopen_not_in_runtime_elf_imports": True,
            "glibc_regex_api_not_loaded_by_application": True,
            "lang_environment_fixed": True,
            "http_client_conflicting_content_lengths_rejected": True,
        },
        "runtime_lang": "C.UTF-8",
        "runtime_lc_all": "C.UTF-8",
        "http_client_security_patch": {
            "upstream_commit": "04a2d78c194449a288525b58f071756d183ac625",
            "module_path": "/opt/stdlib-patches/http/client.py",
            "module_sha256": "sha256:" + hashlib.sha256(b"patched-client").hexdigest(),
            "conflicting_content_lengths_rejected": True,
            "identical_content_lengths_accepted": True,
        },
        "glibc_catopen_evidence": {
            "schema": 1,
            "rootfs_tar_sha256": "sha256:" + hashlib.sha256(b"rootfs").hexdigest(),
            "elf_files_scanned": 17,
            "catopen_undefined_imports": [],
            "catopen_dynamic_string_references": [],
            "libc_provider_catopen_definitions": ["usr/lib/libc.so.6"],
            "dynamic_loader_api_imports": [],
            "dynamic_loader_api_dynamic_string_references": [],
            "libc_provider_loader_definitions": [],
            "regex_api_undefined_imports": [
                {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
            ],
            "regex_api_dynamic_string_references": [
                {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
            ],
            "elf_without_dynamic_section": [],
            "catopen_not_in_runtime_elf_imports": True,
            "glibc_regex_not_in_runtime_elf_imports": False,
        },
        "glibc_regex_runtime_evidence": {
            "scanner_callers": [
                {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
                {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
                {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
            ],
            "mapped_libraries": [],
            "source_dynamic_loading_absent": True,
            "application_modules_imported": [
                "app.api", "rag_service", "auth_oidc", "document_source",
                "reference_answer", "reference_ranking", "production_admin",
                "production_runtime", "production_store", "disaster_recovery",
                "pdf_transport", "pdf_worker", "pdf_daemon",
            ],
        },
    }


def policy():
    return json.loads((ROOT / "security/chainguard-python-runtime.json").read_text())


def test_glibc_catopen_disposition_discloses_vendor_pending_fix_and_exact_advisories():
    scope = next(item for item in policy()["not_affected_cves"] if item["id"] == "CVE-2026-146837")
    assert "pending upstream fix" in scope["evidence"].lower()
    assert "not a package-level fix claim" in scope["evidence"].lower()
    reviewed = set(policy()["reviewed_against"])
    assert "https://www.cve.org/CVERecord?id=CVE-2026-146837" in reviewed
    assert "https://sourceware.org/git/?p=glibc.git;a=blob_plain;f=advisories/GLIBC-SA-2026-0035;hb=HEAD" in reviewed
    assert "https://advisories.cgr.dev/chainguard/v3/osv/CGA-xmhc-x696-2775.json" in reviewed

def sbom():
    runtime_packages = [
        ("python-3.15-runtime", PYTHON_VERSION, "python-3.15"),
        ("openssl-4.0-libcrypto", "4.0.4-r4", "openssl-4.0"),
        ("openssl-4.0-libssl", "4.0.4-r4", "openssl-4.0"),
        ("sqlite-libs", "3.55.0-r0", "sqlite"),
        ("ca-certificates-bundle", "20261118-r0", "ca-certificates"),
        ("glibc-2.44", "2.44-r35", None),
        ("glibc-2.44-locale-posix", "2.44-r35", "glibc-2.44"),
        ("libstdc++", "16.2.0-r5", "gcc"),
    ]
    return {
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {
                "name": name,
                "versionInfo": version,
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        f"pkg:apk/wolfi/{name.replace('+', '%2B')}@{version}"
                        "?arch=x86_64&distro=wolfi-20230201"
                        + (f"&upstream={upstream}" if upstream else "")
                    ),
                }],
            }
            for name, version, upstream in runtime_packages
        ],
    }


def base_image_verified_attestation(source_commit=None):
    p = policy()
    source_commit = source_commit or p["python_source_commit"]
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": SPDX_PREDICATE_TYPE,
        "subject": [{
            "name": "cgr.dev/chainguard/python",
            "digest": {"sha256": p["base_images"]["runtime"].split("@sha256:", 1)[1]},
        }],
        "predicate": {
            "spdxVersion": "SPDX-2.3",
            "packages": [{
                "name": "cpython",
                "versionInfo": source_commit,
                "primaryPackagePurpose": "SOURCE",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:github/python/cpython@{source_commit}",
                }],
            }],
            "relationships": [],
        },
    }
    payload = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()
    return json.dumps({"payload": payload}).encode()


def base_image_inputs(source_commit=None):
    p = policy()
    verified_raw = base_image_verified_attestation(source_commit)
    source_commit = source_commit or p["python_source_commit"]
    base_sbom, receipt = extract_verified_sbom(
        verified_raw,
        p["base_images"]["runtime"],
        source_commit,
        CHAINGUARD_CERTIFICATE_IDENTITY,
        CHAINGUARD_CERTIFICATE_OIDC_ISSUER,
    )
    sbom_raw = (json.dumps(base_sbom, indent=2, sort_keys=True) + "\n").encode()
    receipt_raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
    return base_sbom, receipt, sbom_raw, receipt_raw, verified_raw


def evaluate_release(
    grype_data,
    trivy_data,
    evidence_data=None,
    policy_data=None,
    identity_data=None,
    sbom_data=None,
    dockerfile_data=None,
    base_source_commit=None,
    base_receipt_override=None,
):
    p = policy_data or policy()
    base_sbom, receipt, base_sbom_raw, receipt_raw, verified_raw = base_image_inputs(base_source_commit)
    if base_receipt_override is not None:
        receipt = base_receipt_override
        receipt_raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
    return evaluate_impl(
        grype_data,
        trivy_data,
        evidence_data or evidence(),
        p,
        identity_data or identity(),
        sbom_data or sbom(),
        dockerfile_data or dockerfile_raw(),
        base_sbom,
        receipt,
        base_sbom_raw,
        receipt_raw,
        verified_raw,
    )


def dockerfile_raw():
    p = policy()
    return (
        "# syntax=docker/dockerfile:1\n"
        f"FROM {p['base_images']['build']} AS build\n"
        f"FROM {p['base_images']['runtime']} AS runtime\n"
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


def test_release_policy_rejects_unapproved_fixed_cve_disposition():
    candidate = policy()
    candidate["fixed_cves"].append({
        "id": "CVE-2026-999991",
        "package": "python-3.15",
        "version": PYTHON_VERSION,
        "type": "apk",
        "reviewed_against": "https://docs.python.org/3.15/whatsnew/changelog.html",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
    })
    with pytest.raises(ValueError, match="unapproved fixed CVE disposition"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_rejects_unapproved_not_affected_cve_disposition():
    candidate = policy()
    candidate["not_affected_cves"].append({
        "id": "CVE-2026-999992",
        "package": "python-3.15",
        "version": PYTHON_VERSION,
        "type": "apk",
        "justification": "vulnerable_code_not_present",
        "evidence": "An arbitrary assertion is not an approved disposition.",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
    })
    with pytest.raises(ValueError, match="unapproved not-affected CVE disposition"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_rejects_changed_package_scope_for_approved_cve():
    candidate = policy()
    item = next(row for row in candidate["not_affected_cves"] if row["id"] == "CVE-2026-19552")
    item["package"] = "sqlite-libs"
    with pytest.raises(ValueError, match="differs from reviewed allowlist"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_requires_the_complete_reviewed_disposition_set():
    candidate = policy()
    candidate["not_affected_cves"] = [
        row for row in candidate["not_affected_cves"] if row["id"] != "CVE-2026-119586"
    ]
    with pytest.raises(ValueError, match="allowlist is incomplete"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_rejects_unreviewed_disposition_fields():
    candidate = policy()
    item = next(row for row in candidate["fixed_cves"] if row["id"] == "CVE-2026-115559")
    item["waiver"] = "temporary exception"
    with pytest.raises(ValueError, match="missing or unreviewed fields"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_exact_fixed_and_not_affected_cves_are_accounted():
    result = evaluate_release(
        grype(
            gmatch("CVE-2026-115559", "python-3.15", PYTHON_VERSION),
            gmatch("CVE-2026-16052", "python-3.15", PYTHON_VERSION, "Low"),
            gmatch("CVE-2026-147483", "python-3.15", PYTHON_VERSION, "Medium"),
            gmatch("CVE-2026-146837", "glibc-2.44", "2.44-r35", "High"),
            gmatch("CVE-2026-145112", "glibc-2.44", "2.44-r35", "Low"),
        ),
        trivy(
            tmatch("CVE-2026-19552", "python-3.15-runtime", PYTHON_VERSION, "NEGLIGIBLE"),
            tmatch("CVE-2026-119586", "sqlite-libs", "3.55.0-r0", "HIGH"),
        ),
        evidence(), policy(), identity(), sbom(), dockerfile_raw(),
    )
    assert result["unresolved"] == []
    assert len(result["resolved"]) == 7
    assert {row["id"]: row["disposition"] for row in result["resolved"]} == {
        "CVE-2026-115559": "fixed",
        "CVE-2026-16052": "fixed",
        "CVE-2026-147483": "fixed",
        "CVE-2026-19552": "not_affected",
        "CVE-2026-119586": "not_affected",
        "CVE-2026-146837": "not_affected",
        "CVE-2026-145112": "not_affected",
    }


def test_glibc_catopen_disposition_fails_closed_without_elf_evidence():
    runtime = evidence()
    runtime["invariants"]["catopen_not_in_runtime_elf_imports"] = False
    runtime["glibc_catopen_evidence"]["catopen_undefined_imports"] = [
        {"path": "usr/lib/libexample.so", "kind": "undefined-dynamic-symbol"}
    ]
    with pytest.raises(ValueError, match="runtime hardening invariants are incomplete"):
        evaluate_release(
            grype(gmatch("CVE-2026-146837", "glibc-2.44", "2.44-r35", "High")),
            trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_glibc_regex_disposition_fails_closed_when_caller_is_loaded():
    runtime = evidence()
    runtime["invariants"]["glibc_regex_api_not_loaded_by_application"] = False
    runtime["glibc_regex_runtime_evidence"]["mapped_libraries"] = [
        "/usr/lib/libform.so.6.6"
    ]
    with pytest.raises(ValueError, match="runtime hardening invariants are incomplete"):
        evaluate_release(
            grype(gmatch("CVE-2026-145112", "glibc-2.44", "2.44-r35", "Low")),
            trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_glibc_regex_disposition_rejects_unexpected_elf_callers():
    runtime = evidence()
    runtime["glibc_catopen_evidence"]["regex_api_undefined_imports"].append(
        {"path": "usr/lib/libunexpected.so", "symbol": "regcomp"}
    )
    with pytest.raises(ValueError, match="runtime reachability evidence"):
        evaluate_release(
            grype(gmatch("CVE-2026-145112", "glibc-2.44", "2.44-r35", "Low")),
            trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_cpython_http_client_disposition_fails_closed_without_runtime_probe():
    runtime = evidence()
    runtime["invariants"]["http_client_conflicting_content_lengths_rejected"] = False
    runtime["http_client_security_patch"]["conflicting_content_lengths_rejected"] = False
    with pytest.raises(ValueError, match="runtime hardening invariants are incomplete|CVE-2026-147483"):
        evaluate_release(
            grype(gmatch("CVE-2026-147483", "python-3.15", PYTHON_VERSION)),
            trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_unreviewed_python_cve_remains_unresolved():
    result = evaluate_release(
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
        gmatch("CVE-2026-115559", "python-3.15", PYTHON_VERSION, package_type="rpm"),
        gmatch("CVE-2026-115559", "python-3.15", PYTHON_VERSION, package_type="deb"),
    ],
)
def test_python_fix_requires_exact_package_version_and_type(match):
    result = evaluate_release(grype(match), trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw())
    assert result["unresolved"][0]["id"] == "CVE-2026-115559"


def test_not_affected_ssl_api_requires_source_path_evidence():
    broken = evidence()
    broken["stdlib_security_paths"]["ssl_get_server_certificate_absent"] = False
    broken["invariants"]["ssl_get_server_certificate_not_in_execute_path"] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate_release(
            grype(gmatch("CVE-2026-19552", "python-3.15", PYTHON_VERSION)),
            trivy(), broken, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_catopen_not_affected_allows_unrelated_dynamic_loader_usage():
    runtime = evidence()
    runtime["glibc_catopen_evidence"]["dynamic_loader_api_imports"] = [
        {"path": "usr/lib/python3.15/site-packages/native.so", "symbol": "dlsym"}
    ]
    # Other runtime components use dynamic loading, but no catopen lookup is present.
    evaluate_release(
        grype(gmatch("CVE-2026-146837", "glibc-2.44", "2.44-r35")),
        trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
    )


def test_catopen_not_affected_rejects_dynamic_lookup_string():
    runtime = evidence()
    runtime["glibc_catopen_evidence"]["dynamic_loader_api_imports"] = [
        {"path": "usr/lib/python3.15/site-packages/native.so", "symbol": "dlsym"}
    ]
    runtime["glibc_catopen_evidence"]["catopen_dynamic_string_references"] = [
        "usr/lib/python3.15/site-packages/native.so"
    ]
    with pytest.raises(ValueError, match="runtime reachability evidence"):
        evaluate_release(
            grype(gmatch("CVE-2026-146837", "glibc-2.44", "2.44-r35")),
            trivy(), runtime, policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_sqlite_not_affected_requires_cli_absent():
    broken = evidence()
    broken["invariants"]["sqlite_cli_absent"] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate_release(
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
        evaluate_release(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_sbom_purl_must_match_exact_spdx_package_identity():
    broken = sbom()
    broken["packages"][0]["externalRefs"][0]["referenceLocator"] = (
        "pkg:apk/wolfi/python-3.15-runtime@3.15.2_git20261211-r0?arch=x86_64&distro=wolfi-20230201&upstream=python-3.15"
    )
    with pytest.raises(ValueError, match="PURL does not match package identity"):
        evaluate_release(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_sbom_accepts_wolfi_distro_upstream_and_encoded_names():
    purls = _sbom_package_purls(sbom())
    assert purls[("libstdc++", "16.2.0-r5")] == (
        "pkg:apk/wolfi/libstdc%2B%2B@16.2.0-r5"
        "?arch=x86_64&distro=wolfi-20230201&upstream=gcc"
    )


def test_sbom_missing_runtime_package_purl_fails_closed():
    broken = sbom()
    del broken["packages"][0]["externalRefs"]
    with pytest.raises(ValueError, match="exact package PURL"):
        evaluate_release(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_sbom_must_exclude_build_and_shell_packages():
    broken = sbom()
    broken["packages"].append({"name": "busybox", "versionInfo": "1.38.0-r9"})
    with pytest.raises(ValueError, match="build or shell packages"):
        evaluate_release(grype(), trivy(), evidence(), policy(), identity(), broken, dockerfile_raw())


def test_final_runtime_sbom_does_not_need_a_source_only_cpython_package():
    assert not any(p["name"] == "cpython" for p in sbom()["packages"])
    result = evaluate_release(grype(), trivy())
    assert result["unresolved"] == []


def test_signed_base_image_sbom_must_bind_the_reviewed_cpython_source_commit():
    with pytest.raises(ValueError, match="source commit"):
        evaluate_release(grype(), trivy(), base_source_commit="0" * 40)


def test_base_image_sbom_receipt_must_bind_the_verified_attestation():
    _, receipt, _, _, _ = base_image_inputs()
    receipt["subject_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValueError, match="receipt"):
        evaluate_release(grype(), trivy(), base_receipt_override=receipt)


@pytest.mark.parametrize("invariant", list(evidence()["invariants"]))
def test_runtime_invariants_fail_closed(invariant):
    broken = evidence()
    broken["invariants"][invariant] = False
    with pytest.raises(ValueError, match="runtime hardening invariants"):
        evaluate_release(grype(), trivy(), broken, policy(), identity(), sbom(), dockerfile_raw())


def test_scanner_identity_mismatch_fails_closed():
    bad_grype = grype()
    bad_grype["source"]["target"]["imageID"] = "sha256:" + "d" * 64
    with pytest.raises(ValueError, match="Grype identity mismatch"):
        evaluate_release(bad_grype, trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw())

    bad_trivy = trivy()
    bad_trivy["Metadata"]["ImageID"] = "sha256:" + "e" * 64
    with pytest.raises(ValueError, match="Trivy identity mismatch"):
        evaluate_release(grype(), bad_trivy, evidence(), policy(), identity(), sbom(), dockerfile_raw())


def test_invalid_scanner_severity_fails_closed():
    with pytest.raises(ValueError, match="unrecognized scanner severity"):
        evaluate_release(
            grype(gmatch("CVE-2026-999999", "python-3.15", PYTHON_VERSION, "BLOCKER")),
            trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw(),
        )


def test_release_vex_binds_runtime_components_and_justifications():
    p = policy()
    e = evidence()
    i = identity()
    sbom_digest = "sha256:" + hashlib.sha256(b"sbom").hexdigest()
    base_sbom_raw = base_image_inputs()[2]
    verified_attestation_raw = base_image_inputs()[4]
    base_sbom_digest = "sha256:" + hashlib.sha256(base_sbom_raw).hexdigest()
    verified_attestation_digest = "sha256:" + hashlib.sha256(verified_attestation_raw).hexdigest()
    vex = release_vex(
        p, e, i,
        "sha256:" + hashlib.sha256(b"policy").hexdigest(),
        "sha256:" + hashlib.sha256(b"generator").hexdigest(),
        sbom_digest,
        "sha256:" + hashlib.sha256(dockerfile_raw()).hexdigest(),
        base_sbom_digest,
        verified_attestation_digest,
        sbom(),
    )
    assert vex["timestamp"] == p["issued_at"]
    statements = {row["vulnerability"]["name"]: row for row in vex["statements"]}
    assert set(statements) == {
        "CVE-2026-115559", "CVE-2026-16052", "CVE-2026-147483",
        "CVE-2026-19552", "CVE-2026-119586", "CVE-2026-146837",
        "CVE-2026-145112",
    }
    assert statements["CVE-2026-115559"]["status"] == "fixed"
    assert statements["CVE-2026-16052"]["status"] == "fixed"
    assert statements["CVE-2026-147483"]["status"] == "fixed"
    assert "conflicting-header regression probe passes" in statements["CVE-2026-147483"]["impact_statement"]
    assert statements["CVE-2026-146837"]["status"] == "not_affected"
    assert statements["CVE-2026-146837"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert statements["CVE-2026-145112"]["status"] == "not_affected"
    assert statements["CVE-2026-145112"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert "justification" not in statements["CVE-2026-115559"]
    assert statements["CVE-2026-19552"]["status"] == "not_affected"
    assert statements["CVE-2026-19552"]["justification"] == "vulnerable_code_not_in_execute_path"
    assert statements["CVE-2026-119586"]["status"] == "not_affected"
    assert statements["CVE-2026-119586"]["justification"] == "vulnerable_code_not_present"
    python_purl = (
        "pkg:apk/wolfi/python-3.15-runtime@" + PYTHON_VERSION
        + "?arch=x86_64&distro=wolfi-20230201&upstream=python-3.15"
    )
    sqlite_purl = (
        "pkg:apk/wolfi/sqlite-libs@3.55.0-r0"
        "?arch=x86_64&distro=wolfi-20230201&upstream=sqlite"
    )
    assert statements["CVE-2026-115559"]["products"][0]["subcomponents"][0]["@id"] == python_purl
    assert statements["CVE-2026-119586"]["products"][0]["subcomponents"][0]["@id"] == sqlite_purl
    assert SOURCE_DIGEST in statements["CVE-2026-19552"]["status_notes"]
    assert sbom_digest in statements["CVE-2026-19552"]["status_notes"]
    dockerfile_digest = "sha256:" + hashlib.sha256(dockerfile_raw()).hexdigest()
    assert dockerfile_digest in statements["CVE-2026-19552"]["status_notes"]
    assert evidence()["dependency_tree_sha256"] in statements["CVE-2026-19552"]["status_notes"]
    assert base_sbom_digest in statements["CVE-2026-19552"]["status_notes"]
    assert verified_attestation_digest in statements["CVE-2026-19552"]["status_notes"]


def test_evidence_hashes_cover_all_inputs_including_sbom():
    hashes = input_evidence_sha256(b"g", b"t", b"r", b"p", b"i", b"s", b"d", b"c", b"b", b"v", b"a")
    assert set(hashes) == {
        "grype_report", "trivy_report", "runtime_evidence",
        "release_policy", "image_identity", "sbom_report", "base_image_sbom", "base_image_sbom_receipt", "base_image_verified_attestation", "dockerfile", "decision_generator",
    }
    assert hashes["sbom_report"] == "sha256:" + hashlib.sha256(b"s").hexdigest()
    assert hashes["base_image_sbom"] == "sha256:" + hashlib.sha256(b"b").hexdigest()
    assert hashes["base_image_sbom_receipt"] == "sha256:" + hashlib.sha256(b"v").hexdigest()
    assert hashes["base_image_verified_attestation"] == "sha256:" + hashlib.sha256(b"a").hexdigest()


def test_dockerfile_requires_exact_pinned_build_and_runtime_digests():
    wrong = dockerfile_raw().replace(b"sha256:dd08", b"sha256:ee08")
    with pytest.raises(ValueError, match="Dockerfile FROM stages"):
        evaluate_release(grype(), trivy(), evidence(), policy(), identity(), sbom(), wrong)


def test_policy_review_sources_are_https():
    assert all(url.startswith("https://") for url in policy()["reviewed_against"])


def test_release_policy_rejects_modified_not_affected_evidence():
    candidate = policy()
    item = next(row for row in candidate["not_affected_cves"] if row["id"] == "CVE-2026-19552")
    item["evidence"] = "An arbitrary assertion replacing the reviewed runtime evidence."
    with pytest.raises(ValueError, match="differs from reviewed allowlist"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_rejects_modified_fixed_cve_evidence():
    candidate = policy()
    item = next(row for row in candidate["fixed_cves"] if row["id"] == "CVE-2026-147483")
    item["evidence"] = "A different, unreviewed patch claim."
    with pytest.raises(ValueError, match="differs from reviewed allowlist"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


def test_release_policy_rejects_unreviewed_source_urls():
    candidate = policy()
    candidate["reviewed_against"].append("https://example.invalid/unreviewed-security-claim")
    with pytest.raises(ValueError, match="exact reviewed source allowlist"):
        evaluate_release(grype(), trivy(), policy_data=candidate)


@pytest.mark.parametrize("scanner_type", ["apk", "wolfi", "alpine"])
def test_apk_family_aliases_are_explicitly_canonicalized(scanner_type):
    result = evaluate_release(
        grype(gmatch(
            "CVE-2026-115559", "python-3.15", PYTHON_VERSION,
            package_type=scanner_type,
        )),
        trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw(),
    )
    assert result["unresolved"] == []
    assert result["resolved"][0]["disposition"] == "fixed"


def test_unrelated_package_ecosystem_cannot_match_apk_disposition():
    result = evaluate_release(
        grype(gmatch(
            "CVE-2026-115559", "python-3.15", PYTHON_VERSION,
            package_type="deb",
        )),
        trivy(), evidence(), policy(), identity(), sbom(), dockerfile_raw(),
    )
    assert result["resolved"] == []
    assert result["unresolved"][0]["id"] == "CVE-2026-115559"
