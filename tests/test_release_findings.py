import copy
import hashlib
import json

import pytest

from scripts.evaluate_release_findings import evaluate, input_evidence_sha256, release_vex

CONFIG = "sha256:" + "a" * 64
MANIFEST = "sha256:" + "b" * 64
SCANNER_MANIFEST = "sha256:" + "f" * 64
GENERATOR = "sha256:" + "e" * 64
FIXED_CVES = [
    "CVE-2026-35190", "CVE-2026-84785", "CVE-2026-84786",
    "CVE-2026-88822", "CVE-2026-88823", "CVE-2026-95691",
    "CVE-2026-95692", "CVE-2026-107493", "CVE-2026-107494",
    "CVE-2026-107496", "CVE-2026-120666", "CVE-2026-121482",
    "CVE-2026-124709",
]


def identity():
    return {
        "config_digest": CONFIG,
        "manifest_digest": MANIFEST,
        "scanner_manifest_digest": SCANNER_MANIFEST,
        "product_id": (
            "https://github.com/milos-plavsic/enterprise-rag-system/"
            "container-images/sha256/" + "b" * 64
        ),
    }


def evidence():
    return {
        "schema": 1,
        "source_tree_sha256": "sha256:" + "c" * 64,
        "runtime_python": "3.13.18",
        "runtime_pip": "26.3.1",
        "openssl": "OpenSSL 3.5.10 1 Dec 2026",
        "packages": {"libcrypto3": "3.5.10-r0", "libssl3": "3.5.10-r0"},
        "additional_packages": {"busybox": "1.38.0-r9", "busybox-binsh": "1.38.0-r9", "ssl_client": "1.38.0-r9", "sqlite-libs": "3.54.1-r0"},
        "invariants": {"sqlite_cli_absent": True, "sqlite_runtime_patched": True},
    }


def policy():
    return {
        "schema": 1,
        "author": "https://github.com/milos-plavsic",
        "role": "Product Security Maintainer",
        "issued_at": "2026-12-08T00:00:00Z",
        "component": {
            "packages": ["libcrypto3", "libssl3"],
            "version": "3.5.10-r0",
            "type": "apk",
            "upstream": "OpenSSL 3.5.10",
            "origin": "openssl",
            "branch": "v3.25",
            "repository": "main",
            "architecture": "x86_64",
        },
        "reviewed_against": "https://www.openssl-library.org/news/openssl-3.5-notes/",
        "alpine_repository": "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/",
        "fixed_cves": list(FIXED_CVES),
        "additional_fixed_components": [{
            "source_package": "busybox",
            "source_purl": "pkg:apk/alpine/busybox?arch=source",
            "binary_packages": ["busybox", "busybox-binsh", "ssl_client"],
            "version": "1.38.0-r9", "type": "apk", "branch": "v3.25",
            "repository": "main", "architecture": "x86_64",
            "fixed_cves": ["CVE-2026-140044"],
            "reviewed_against": "https://security.alpinelinux.org/vuln/CVE-2026-140044",
            "package_mapping_evidence": [
                "https://osv.dev/vulnerability/ALPINE-CVE-2026-140044",
                "https://www.tenable.com/plugins/container-security/486245",
            ],
        }],
    }


def grype(*rows):
    return {
        "source": {
            "type": "image",
            "target": {"imageID": CONFIG, "manifestDigest": SCANNER_MANIFEST},
        },
        "matches": list(rows),
    }


def gmatch(ident="CVE-2026-124709", package="libssl3",
           version="3.5.10-r0", severity="High", package_type="apk"):
    return {
        "vulnerability": {"id": ident, "severity": severity},
        "artifact": {"name": package, "version": version, "type": package_type},
    }


def trivy(*rows):
    return {
        "ArtifactType": "container_image",
        "Metadata": {"ImageID": CONFIG},
        "Results": [{
            "Class": "os-pkgs",
            "Type": "alpine",
            "Vulnerabilities": list(rows),
        }],
    }


def tmatch(ident="CVE-2026-124709", package="libcrypto3",
           version="3.5.10-r0", severity="HIGH"):
    return {
        "VulnerabilityID": ident,
        "PkgName": package,
        "InstalledVersion": version,
        "Severity": severity,
    }


def test_decision_receipt_hashes_every_scanner_policy_runtime_identity_and_generator_input():
    raw = [b"grype", b"trivy", b"runtime", b"policy", b"identity", b"generator"]
    receipt = input_evidence_sha256(*raw)
    assert set(receipt) == {
        "grype_report", "trivy_report", "runtime_evidence",
        "release_policy", "image_identity", "decision_generator",
    }
    assert receipt["grype_report"] == "sha256:" + hashlib.sha256(b"grype").hexdigest()
    assert receipt["release_policy"] == "sha256:" + hashlib.sha256(b"policy").hexdigest()
    assert receipt["decision_generator"] == "sha256:" + hashlib.sha256(b"generator").hexdigest()


def test_exact_evidence_resolves_both_scanners_as_fixed():
    result = evaluate(grype(gmatch()), trivy(tmatch()), evidence(), policy(), identity())
    assert not result["unresolved"]
    assert {row["scanner"] for row in result["resolved"]} == {"grype", "trivy"}
    assert all(row["disposition"] == "fixed" for row in result["resolved"])


@pytest.mark.parametrize("severity", ["negligible", "low", "medium", "high", "critical", "unknown"])
def test_every_recognized_severity_is_preserved_as_resolved_or_unresolved(severity):
    # A finding outside every exact fixed/not-affected scope must never vanish
    # merely because its scanner severity is below the release-blocking cutoff.
    grype_row = gmatch("CVE-2099-9999", "unrelated-grype", "1.0", severity, "apk")
    trivy_row = tmatch("CVE-2099-9999", "unrelated-trivy", "1.0", severity.upper())
    result = evaluate(grype(grype_row), trivy(trivy_row), evidence(), policy(), identity())

    assert len(result["unresolved"]) == 2
    assert {row["scanner"] for row in result["unresolved"]} == {"grype", "trivy"}
    assert {row["severity"] for row in result["unresolved"]} == {severity}


def test_low_and_medium_findings_in_exact_fixed_scope_are_still_accounted_for():
    result = evaluate(
        grype(gmatch("CVE-2026-124709", "libssl3", "3.5.10-r0", "Medium")),
        trivy(tmatch("CVE-2026-124709", "libcrypto3", "3.5.10-r0", "LOW")),
        evidence(), policy(), identity(),
    )
    assert len(result["resolved"]) == 2
    assert {row["severity"] for row in result["resolved"]} == {"medium", "low"}
    assert not result["unresolved"]


def test_sqlite_disposition_requires_runtime_invariants():
    result = evaluate(
        grype(gmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        trivy(tmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        evidence(), policy(), identity(),
    )
    assert not result["unresolved"]
    assert all(
        row["evidence"] == "sqlite_cli_absent_and_runtime_patched"
        for row in result["resolved"]
    )

    broken = evidence()
    broken["invariants"]["sqlite_cli_absent"] = False
    result = evaluate(
        grype(gmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        trivy(tmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        broken, policy(), identity(),
    )
    assert len(result["unresolved"]) == 2


@pytest.mark.parametrize("change", ["cve", "version", "package", "type"])
def test_openssl_scope_drift_fails_closed(change):
    row = gmatch()
    if change == "cve":
        row["vulnerability"]["id"] = "CVE-2099-9999"
    elif change == "version":
        row["artifact"]["version"] = "3.5.9-r1"
    elif change == "package":
        row["artifact"]["name"] = "other"
    else:
        row["artifact"]["type"] = "deb"
    result = evaluate(grype(row), trivy(), evidence(), policy(), identity())
    assert result["unresolved"]


@pytest.mark.parametrize("mutation", ["missing", "extra", "duplicate"])
def test_fixed_cve_set_must_match_complete_upstream_scope(mutation):
    scoped = policy()
    if mutation == "missing":
        scoped["fixed_cves"].pop()
    elif mutation == "extra":
        scoped["fixed_cves"].append("CVE-2099-9999")
    else:
        scoped["fixed_cves"].append(scoped["fixed_cves"][0])
    with pytest.raises(ValueError, match="complete OpenSSL 3.5.10"):
        evaluate(grype(gmatch()), trivy(tmatch()), evidence(), scoped, identity())



def test_busybox_fixed_scope_requires_exact_runtime_packages_and_scanner_identity():
    result = evaluate(
        grype(gmatch("CVE-2026-140044", "busybox", "1.38.0-r9")),
        trivy(tmatch("CVE-2026-140044", "busybox-binsh", "1.38.0-r9")),
        evidence(), policy(), identity(),
    )
    assert not result["unresolved"]
    assert all(row["disposition"] == "fixed" for row in result["resolved"])

    broken = evidence()
    broken["additional_packages"]["ssl_client"] = "1.37.0-r31"
    with pytest.raises(ValueError, match="BusyBox package evidence"):
        evaluate(grype(), trivy(), broken, policy(), identity())

    unresolved = evaluate(
        grype(gmatch("CVE-2026-140044", "busybox", "1.37.0-r31")),
        trivy(), evidence(), policy(), identity(),
    )
    assert unresolved["unresolved"][0]["version"] == "1.37.0-r31"



def test_runtime_python_and_pip_versions_are_mandatory():
    broken = evidence()
    broken["runtime_python"] = "3.12.16"
    with pytest.raises(ValueError, match="runtime Python or pip"):
        evaluate(grype(), trivy(), broken, policy(), identity())

    broken = evidence()
    broken["runtime_pip"] = "25.0.1"
    with pytest.raises(ValueError, match="runtime Python or pip"):
        evaluate(grype(), trivy(), broken, policy(), identity())


def test_runtime_sqlite_package_version_is_mandatory():
    broken = evidence()
    broken["additional_packages"]["sqlite-libs"] = "3.54.1-r2"
    with pytest.raises(ValueError, match="runtime SQLite package evidence"):
        evaluate(grype(), trivy(), broken, policy(), identity())

def test_runtime_package_pair_and_library_version_are_mandatory():
    broken = evidence()
    broken["packages"]["libssl3"] = "3.5.9-r1"
    with pytest.raises(ValueError, match="exact Alpine OpenSSL"):
        evaluate(grype(), trivy(), broken, policy(), identity())

    broken = evidence()
    broken["openssl"] = "OpenSSL 3.5.9 29 Sep 2026"
    with pytest.raises(ValueError, match="runtime OpenSSL library"):
        evaluate(grype(), trivy(), broken, policy(), identity())


def test_scanner_identity_drift_rejected():
    report = grype(gmatch())
    report["source"]["target"]["manifestDigest"] = "sha256:" + "d" * 64
    with pytest.raises(ValueError, match="manifest mismatch"):
        evaluate(report, trivy(tmatch()), evidence(), policy(), identity())


def test_runtime_source_digest_is_mandatory():
    broken = evidence()
    broken["source_tree_sha256"] = "not-a-digest"
    with pytest.raises(ValueError, match="source digest"):
        evaluate(grype(), trivy(), broken, policy(), identity())


def test_release_vex_is_manifest_bound_stable_and_marks_fixes():
    current_policy = policy()
    current_evidence = evidence()
    current_identity = identity()
    raw = json.dumps(current_policy, sort_keys=True).encode()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    first = release_vex(current_policy, current_evidence, current_identity, digest, GENERATOR)
    second = release_vex(
        copy.deepcopy(current_policy), copy.deepcopy(current_evidence),
        copy.deepcopy(current_identity), digest, GENERATOR,
    )
    assert first == second
    assert first["author"] == "https://github.com/milos-plavsic"
    assert len(first["statements"]) == 14
    assert all(row["status"] == "fixed" for row in first["statements"])
    assert all("justification" not in row for row in first["statements"])
    assert not any(
        row["vulnerability"]["name"] == "CVE-2026-119586"
        for row in first["statements"]
    )
    product = first["statements"][0]["products"][0]
    assert product["hashes"]["sha-256"] == "b" * 64
    assert all(component["@id"].startswith("pkg:apk/alpine/") for component in product["subcomponents"])
    assert all("@id" in row["vulnerability"] for row in first["statements"])
    busybox_statement = next(row for row in first["statements"] if row["vulnerability"]["name"] == "CVE-2026-140044")
    busybox_components = busybox_statement["products"][0]["subcomponents"]
    assert {row["@id"] for row in busybox_components} == {
        "pkg:apk/alpine/busybox@1.38.0-r9?arch=x86_64",
        "pkg:apk/alpine/busybox-binsh@1.38.0-r9?arch=x86_64",
        "pkg:apk/alpine/ssl_client@1.38.0-r9?arch=x86_64",
    }


def test_sqlite_not_affected_is_authoritative_in_decisions_not_release_vex():
    decisions = evaluate(
        grype(gmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        trivy(tmatch("CVE-2026-119586", "sqlite-libs", "3.54.1-r0")),
        evidence(), policy(), identity(),
    )
    assert len(decisions["resolved"]) == 2
    assert all(row["disposition"] == "not_affected" for row in decisions["resolved"])
    assert not decisions["unresolved"]

    vex = release_vex(policy(), evidence(), identity(), GENERATOR, GENERATOR)
    assert not any(
        row["vulnerability"]["name"] == "CVE-2026-119586"
        for row in vex["statements"]
    )


def test_release_vex_generator_change_changes_document_id():
    current_policy = policy()
    current_evidence = evidence()
    current_identity = identity()
    digest = "sha256:" + "f" * 64
    first = release_vex(current_policy, current_evidence, current_identity, digest, "sha256:" + "1" * 64)
    second = release_vex(current_policy, current_evidence, current_identity, digest, "sha256:" + "2" * 64)
    assert first["@id"] != second["@id"]
    assert first["tooling"] != second["tooling"]


def test_canonical_manifest_remains_distinct_from_scanner_reconstruction():
    decisions = evaluate(grype(gmatch()), trivy(tmatch()), evidence(), policy(), identity())
    assert decisions["image_manifest_digest"] == MANIFEST
    assert decisions["scanner_manifest_digest"] == SCANNER_MANIFEST
    vex = release_vex(policy(), evidence(), identity(), GENERATOR, GENERATOR)
    assert vex["statements"][0]["products"][0]["hashes"]["sha-256"] == MANIFEST[7:]



@pytest.mark.parametrize("package", ["busybox", "busybox-binsh", "ssl_client"])
def test_busybox_source_advisory_maps_only_documented_binary_packages(package):
    result = evaluate(
        grype(gmatch("CVE-2026-140044", package, "1.38.0-r9")),
        trivy(), evidence(), policy(), identity(),
    )
    assert len(result["resolved"]) == 1
    assert result["resolved"][0]["package"] == package
    assert not result["unresolved"]


@pytest.mark.parametrize("package", ["busybox-extras-openrc", "busybox-httpd", "unrelated"])
def test_busybox_advisory_rejects_unmapped_binary_package(package):
    result = evaluate(
        grype(gmatch("CVE-2026-140044", package, "1.38.0-r9")),
        trivy(), evidence(), policy(), identity(),
    )
    assert not result["resolved"]
    assert result["unresolved"][0]["package"] == package


def test_busybox_vex_declares_source_package_and_only_verified_binary_outputs():
    current_policy = policy()
    digest = "sha256:" + hashlib.sha256(json.dumps(current_policy, sort_keys=True).encode()).hexdigest()
    vex = release_vex(current_policy, evidence(), identity(), digest, GENERATOR)
    statement = next(row for row in vex["statements"] if row["vulnerability"]["name"] == "CVE-2026-140044")
    product = statement["products"][0]
    assert {row["@id"] for row in product["subcomponents"]} == {
        "pkg:apk/alpine/busybox@1.38.0-r9?arch=x86_64",
        "pkg:apk/alpine/busybox-binsh@1.38.0-r9?arch=x86_64",
        "pkg:apk/alpine/ssl_client@1.38.0-r9?arch=x86_64",
    }
    assert "busybox source package" in statement["impact_statement"].lower()
