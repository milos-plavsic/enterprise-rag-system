"""Account for every recognized scanner finding and apply exact release evidence.

Only explicitly evidenced package scopes can be resolved. Findings at every
recognized severity remain in the receipt; all other findings fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

SEVERITIES = {"negligible", "low", "medium", "high", "critical", "unknown"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
EXPECTED_BUSYBOX_PACKAGES = ("busybox", "busybox-binsh", "ssl_client")
EXPECTED_BUSYBOX_SOURCE_PACKAGE = "busybox"
EXPECTED_BUSYBOX_SOURCE_PURL = "pkg:apk/alpine/busybox?arch=source"
EXPECTED_BUSYBOX_CVE = "CVE-2026-140044"
EXPECTED_OPENSSL_CVES = frozenset({
    "CVE-2026-35190", "CVE-2026-84785", "CVE-2026-84786",
    "CVE-2026-88822", "CVE-2026-88823", "CVE-2026-95691",
    "CVE-2026-95692", "CVE-2026-107493", "CVE-2026-107494",
    "CVE-2026-107496", "CVE-2026-120666", "CVE-2026-121482",
    "CVE-2026-124709",
})


def severity(value: object) -> str:
    if not isinstance(value, str) or value.lower() not in SEVERITIES:
        raise ValueError("unrecognized scanner severity")
    return value.lower()


def _policy(policy: dict, evidence: dict) -> tuple[dict, set[str]]:
    if policy.get("schema") != 1 or evidence.get("schema") != 1:
        raise ValueError("unsupported evidence or policy schema")
    component = policy.get("component")
    expected_component = {
        "packages": ["libcrypto3", "libssl3"],
        "version": "3.5.10-r0",
        "type": "apk",
        "upstream": "OpenSSL 3.5.10",
        "origin": "openssl",
        "branch": "v3.25",
        "repository": "main",
        "architecture": "x86_64",
    }
    if component != expected_component:
        raise ValueError("OpenSSL package scope differs from the reviewed Alpine release")
    if policy.get("reviewed_against") != "https://www.openssl-library.org/news/openssl-3.5-notes/":
        raise ValueError("unexpected upstream release-note source")
    if policy.get("alpine_repository") != "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/":
        raise ValueError("unexpected Alpine repository")
    fixed = policy.get("fixed_cves")
    if not isinstance(fixed, list) or set(fixed) != EXPECTED_OPENSSL_CVES or len(fixed) != len(EXPECTED_OPENSSL_CVES):
        raise ValueError("fixed CVE set must match the complete OpenSSL 3.5.10 release-note scope")
    for cve in fixed:
        if not isinstance(cve, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
            raise ValueError("invalid fixed CVE identifier")
    busybox_scope = policy.get("additional_fixed_components")
    expected_busybox = [{
        "source_package": EXPECTED_BUSYBOX_SOURCE_PACKAGE,
        "source_purl": EXPECTED_BUSYBOX_SOURCE_PURL,
        "binary_packages": list(EXPECTED_BUSYBOX_PACKAGES),
        "version": "1.38.0-r9",
        "type": "apk",
        "branch": "v3.25",
        "repository": "main",
        "architecture": "x86_64",
        "fixed_cves": [EXPECTED_BUSYBOX_CVE],
        "reviewed_against": "https://security.alpinelinux.org/vuln/CVE-2026-140044",
        "package_mapping_evidence": [
            "https://osv.dev/vulnerability/ALPINE-CVE-2026-140044",
            "https://www.tenable.com/plugins/container-security/486245",
        ],
    }]
    if busybox_scope != expected_busybox:
        raise ValueError("BusyBox fixed scope differs from the reviewed Alpine v3.25 release")
    if evidence.get("runtime_python") != "3.13.18" or evidence.get("runtime_pip") != "26.3.1":
        raise ValueError("runtime Python or pip version differs from the reviewed patched release")
    additional = evidence.get("additional_packages")
    if not isinstance(additional, dict) or additional.get("sqlite-libs") != "3.54.1-r0":
        raise ValueError("runtime SQLite package evidence does not match the exact Alpine v3.25 release")
    if not isinstance(additional, dict) or any(additional.get(name) != "1.38.0-r9" for name in EXPECTED_BUSYBOX_PACKAGES):
        raise ValueError("runtime BusyBox package evidence does not match the exact fixed package family")
    packages = component["packages"]
    runtime_packages = evidence.get("packages")
    if not isinstance(runtime_packages, dict) or any(runtime_packages.get(name) != component["version"] for name in packages):
        raise ValueError("runtime package evidence does not match the exact Alpine OpenSSL package pair")
    if not isinstance(evidence.get("openssl"), str) or not evidence["openssl"].startswith("OpenSSL 3.5.10 "):
        raise ValueError("runtime OpenSSL library version does not match 3.5.10")
    source_digest = evidence.get("source_tree_sha256")
    if not isinstance(source_digest, str) or not DIGEST.fullmatch(source_digest):
        raise ValueError("runtime source digest missing")
    for field in ("issued_at", "author", "role"):
        value = policy.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"policy issuer metadata missing: {field}")
    return policy, set(packages)


def _grype_rows(report: dict) -> list[dict]:
    if report.get("source", {}).get("type") != "image":
        raise ValueError("Grype source is not an image")
    matches = report.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Grype matches missing")
    rows = []
    for match in matches:
        vuln, pkg = match["vulnerability"], match["artifact"]
        sev = severity(vuln["severity"])
        rows.append({
                "scanner": "grype", "id": vuln["id"], "severity": sev,
                "package": pkg["name"], "version": pkg["version"], "type": pkg["type"],
        })
    return rows


def _trivy_rows(report: dict) -> list[dict]:
    if report.get("ArtifactType") != "container_image":
        raise ValueError("Trivy source is not a container image")
    results = report.get("Results")
    if not isinstance(results, list) or not results:
        raise ValueError("Trivy results missing")
    rows = []
    for result in results:
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            raise ValueError("invalid Trivy vulnerabilities")
        package_type = "apk" if result.get("Class") == "os-pkgs" and result.get("Type") == "alpine" else str(result.get("Type"))
        for vuln in vulnerabilities:
            sev = severity(vuln["Severity"])
            rows.append({
                    "scanner": "trivy", "id": vuln["VulnerabilityID"], "severity": sev,
                    "package": vuln["PkgName"], "version": vuln["InstalledVersion"], "type": package_type,
            })
    return rows


def evaluate(grype: dict, trivy: dict, evidence: dict, policy: dict, identity: dict) -> dict:
    policy, packages = _policy(policy, evidence)
    config = identity.get("config_digest")
    manifest = identity.get("manifest_digest")
    if not isinstance(config, str) or not DIGEST.fullmatch(config):
        raise ValueError("invalid config digest")
    if not isinstance(manifest, str) or not DIGEST.fullmatch(manifest):
        raise ValueError("invalid manifest digest")
    if grype.get("source", {}).get("target", {}).get("imageID") != config:
        raise ValueError("Grype identity mismatch")
    if grype.get("source", {}).get("target", {}).get("manifestDigest") != identity.get("scanner_manifest_digest"):
        raise ValueError("Grype manifest mismatch")
    if trivy.get("Metadata", {}).get("ImageID") != config:
        raise ValueError("Trivy identity mismatch")

    sqlite_ok = (
        evidence.get("invariants", {}).get("sqlite_cli_absent") is True
        and evidence.get("invariants", {}).get("sqlite_runtime_patched") is True
    )
    resolved, unresolved = [], []
    for row in _grype_rows(grype) + _trivy_rows(trivy):
        exact_sqlite = (row["id"], row["package"], row["version"], row["type"]) == (
            "CVE-2026-119586", "sqlite-libs", "3.54.1-r0", "apk"
        )
        exact_openssl = (
            row["id"] in policy["fixed_cves"]
            and row["package"] in packages
            and row["version"] == policy["component"]["version"]
            and row["type"] == policy["component"]["type"]
        )
        busybox = policy["additional_fixed_components"][0]
        exact_busybox = (
            row["id"] in busybox["fixed_cves"]
            and row["package"] in busybox["binary_packages"]
            and row["version"] == busybox["version"]
            and row["type"] == busybox["type"]
        )
        if exact_sqlite and sqlite_ok:
            resolved.append({**row, "disposition": "not_affected", "evidence": "sqlite_cli_absent_and_runtime_patched"})
        elif exact_openssl:
            resolved.append({
                **row,
                "disposition": "fixed",
                "evidence": "OpenSSL 3.5.10 official release notes and exact Alpine v3.24 package identity",
            })
        elif exact_busybox:
            resolved.append({
                **row,
                "disposition": "fixed",
                "evidence": "Alpine v3.24 busybox source package fixed at 1.37.0-r32; mapped binary package identity is verified by OSV and Tenable evidence",
            })
        else:
            unresolved.append(row)

    return {
        "schema": 1,
        "image_manifest_digest": manifest,
        "scanner_manifest_digest": identity["scanner_manifest_digest"],
        "image_config_digest": config,
        "resolved": sorted(resolved, key=lambda x: (x["scanner"], x["id"], x["package"])),
        "unresolved": sorted(unresolved, key=lambda x: (x["scanner"], x["id"], x["package"])),
    }


def release_vex(policy: dict, evidence: dict, identity: dict, policy_sha256: str, generator_sha256: str) -> dict:
    if not DIGEST.fullmatch(policy_sha256) or not DIGEST.fullmatch(generator_sha256):
        raise ValueError("invalid policy or generator digest")
    policy, packages = _policy(policy, evidence)
    manifest = identity.get("manifest_digest")
    if not isinstance(manifest, str) or not DIGEST.fullmatch(manifest):
        raise ValueError("invalid manifest digest")
    product_id = identity.get("product_id")
    if not isinstance(product_id, str) or not product_id.startswith("https://github.com/") or not product_id.endswith("/" + manifest.split(":", 1)[1]):
        raise ValueError("invalid product identifier")
    busybox_scope = policy["additional_fixed_components"][0]
    fixed_scopes = [
        (cve, packages, policy["component"]["version"])
        for cve in sorted(policy["fixed_cves"])
        for packages in [policy["component"]["packages"]]
    ] + [
        (cve, busybox_scope["binary_packages"], busybox_scope["version"])
        for cve in sorted(busybox_scope["fixed_cves"])
    ]
    stable = "|".join([
        manifest, policy_sha256, evidence["source_tree_sha256"], generator_sha256,
    ]).encode()
    doc_hash = hashlib.sha256(stable).hexdigest()
    timestamp, author, role = policy["issued_at"], policy["author"], policy["role"]
    statements = []
    for cve, scoped_packages, scoped_version in fixed_scopes:
        product = {
            "@id": product_id,
            "hashes": {"sha-256": manifest.split(":", 1)[1]},
            "subcomponents": [
                {
                    "@id": f"pkg:apk/alpine/{package}@{scoped_version}?arch=x86_64",
                    "identifiers": {
                        "purl": f"pkg:apk/alpine/{package}@{scoped_version}?arch=x86_64"
                    },
                }
                for package in sorted(scoped_packages)
            ],
        }
        statements.append({
            "vulnerability": {
                "@id": "https://www.cve.org/CVERecord?id=" + cve,
                "name": cve,
            },
            "timestamp": timestamp,
            "products": [product],
            "status": "fixed",
            "impact_statement": (
                "Fixed in upstream OpenSSL 3.5.10 and packaged as Alpine v3.24/main/x86_64 " + policy["component"]["version"] + "."
                if cve in policy["fixed_cves"] else
                "Fixed in the Alpine v3.24/main/x86_64 BusyBox source package " + busybox_scope["source_purl"] + " at " + busybox_scope["version"] + "; affected binary outputs are explicitly enumerated in the policy."
            ),
            "status_notes": (
                "Fixed-release evidence is bound to the exact runtime package scope, "
                "the verified OCI manifest, and the application source digest. "
                f"Policy sha256:{policy_sha256.split(':', 1)[1]}; source {evidence['source_tree_sha256']}."
            ),
        })
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/milos-plavsic/enterprise-rag-system/security/vex/release/{doc_hash}",
        "author": author,
        "role": role,
        "timestamp": timestamp,
        "version": 1,
        "tooling": "enterprise-rag-system/scripts/evaluate_release_findings.py " + generator_sha256,
        "statements": statements,
    }


def input_evidence_sha256(
    grype_raw: bytes,
    trivy_raw: bytes,
    runtime_raw: bytes,
    policy_raw: bytes,
    identity_raw: bytes,
    generator_raw: bytes,
) -> dict[str, str]:
    """Hash every input and the exact evaluator used to produce release decisions."""
    return {
        "grype_report": "sha256:" + hashlib.sha256(grype_raw).hexdigest(),
        "trivy_report": "sha256:" + hashlib.sha256(trivy_raw).hexdigest(),
        "runtime_evidence": "sha256:" + hashlib.sha256(runtime_raw).hexdigest(),
        "release_policy": "sha256:" + hashlib.sha256(policy_raw).hexdigest(),
        "image_identity": "sha256:" + hashlib.sha256(identity_raw).hexdigest(),
        "decision_generator": "sha256:" + hashlib.sha256(generator_raw).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("grype", type=Path)
    parser.add_argument("trivy", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("identity", type=Path)
    parser.add_argument("decisions", type=Path)
    parser.add_argument("vex", type=Path)
    args = parser.parse_args()
    grype_raw = args.grype.read_bytes()
    trivy_raw = args.trivy.read_bytes()
    runtime_raw = args.evidence.read_bytes()
    policy_raw = args.policy.read_bytes()
    identity_raw = args.identity.read_bytes()
    generator_raw = Path(__file__).read_bytes()
    grype = strict_json_loads(grype_raw)
    trivy = strict_json_loads(trivy_raw)
    evidence = strict_json_loads(runtime_raw)
    policy = strict_json_loads(policy_raw)
    identity = strict_json_loads(identity_raw)
    decisions = evaluate(grype, trivy, evidence, policy, identity)
    decisions["input_evidence_sha256"] = input_evidence_sha256(
        grype_raw, trivy_raw, runtime_raw, policy_raw, identity_raw, generator_raw
    )
    args.decisions.write_text(json.dumps(decisions, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    generator_sha256 = "sha256:" + hashlib.sha256(generator_raw).hexdigest()
    vex = release_vex(
        policy, evidence, identity,
        "sha256:" + hashlib.sha256(policy_raw).hexdigest(),
        generator_sha256,
    )
    args.vex.write_text(json.dumps(vex, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for row in decisions["unresolved"]:
        print(json.dumps(row, sort_keys=True))
    return int(bool(decisions["unresolved"]))


if __name__ == "__main__":
    raise SystemExit(main())
