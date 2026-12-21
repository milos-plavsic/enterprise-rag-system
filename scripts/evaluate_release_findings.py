"""Account for every recognized scanner finding against the pinned minimal runtime.

Only exact, source-reviewed CPython fixes and narrowly scoped not-affected
dispositions are accepted. All other findings fail closed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import parse_qsl, unquote

if __package__:
    from .strict_json import loads as strict_json_loads
    from .extract_chainguard_sbom import (
        CHAINGUARD_CERTIFICATE_IDENTITY,
        CHAINGUARD_CERTIFICATE_OIDC_ISSUER,
        extract_verified_sbom,
    )
else:
    from strict_json import loads as strict_json_loads
    from extract_chainguard_sbom import (
        CHAINGUARD_CERTIFICATE_IDENTITY,
        CHAINGUARD_CERTIFICATE_OIDC_ISSUER,
        extract_verified_sbom,
    )

SEVERITIES = {"negligible", "low", "medium", "high", "critical", "unknown"}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
SPDX_APK_PURL = re.compile(r"pkg:apk/wolfi/([^/@?]+)@([^?]+)\?(.+)\Z")
PACKAGE_TYPES = {"apk", "wolfi"}
# The policy describes the package-manager family. Grype and Trivy can label
# APK-family entries as apk, alpine, or wolfi; only these reviewed aliases are
# canonicalised. Other ecosystems remain distinct and cannot inherit a waiver.
_PACKAGE_TYPE_ALIASES = {"apk": "apk", "alpine": "apk", "wolfi": "apk"}


def _canonical_package_type(value: object) -> object:
    return _PACKAGE_TYPE_ALIASES.get(value, value) if isinstance(value, str) else value
PYTHON_PACKAGE_NAMES = {"python-3.15", "python-3.15-runtime"}

# Release dispositions are deliberately an exact, code-reviewed allowlist.
# Adding a CVE waiver or fixed claim requires changing this table and reviewing
# the corresponding evidence and regression tests in the same code change.
APPROVED_FIXED_DISPOSITIONS = {
    "CVE-2026-115559": {
        "package": "python-3.15",
        "version": "3.15.3_git20261211-r0",
        "type": "apk",
        "reviewed_against": "https://docs.python.org/3.15/whatsnew/changelog.html#python-3-15-3",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
    },
    "CVE-2026-16052": {
        "package": "python-3.15",
        "version": "3.15.3_git20261211-r0",
        "type": "apk",
        "reviewed_against": "https://docs.python.org/3.15/whatsnew/changelog.html#python-3-15-3",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
    },
    "CVE-2026-147483": {
        "package": "python-3.15",
        "version": "3.15.3_git20261211-r0",
        "type": "apk",
        "reviewed_against": "https://github.com/python/cpython/commit/04a2d78c194449a288525b58f071756d183ac625",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
        "upstream_patch_commit": "04a2d78c194449a288525b58f071756d183ac625",
        "evidence": (
            "The exact upstream CPython fix is backported to the pinned CPython 3.15.3 stdlib "
            "after verifying the original Lib/http/client.py Git blob. Runtime regression tests "
            "prove conflicting Content-Length values are rejected and identical duplicates remain accepted."
        ),
    },
}

APPROVED_NOT_AFFECTED_DISPOSITIONS = {
    "CVE-2026-19552": {
        "package": "python-3.15",
        "version": "3.15.3_git20261211-r0",
        "type": "apk",
        "justification": "vulnerable_code_not_in_execute_path",
        "purl_package": "python-3.15-runtime",
        "scanner_packages": ["python-3.15", "python-3.15-runtime"],
        "evidence": (
            "The application and installed dependency Python sources contain no call to "
            "ssl.get_server_certificate; the runtime evidence hashes both source inventories "
            "and verifies this condition."
        ),
    },
    "CVE-2026-119586": {
        "package": "sqlite-libs",
        "version": "3.55.0-r0",
        "type": "apk",
        "justification": "vulnerable_code_not_present",
        "evidence": (
            "The vulnerability is in the SQLite shell .recover command; the runtime image "
            "has sqlite-libs but no sqlite3 executable."
        ),
    },
    "CVE-2026-146837": {
        "package": "glibc-2.44",
        "version": "2.44-r35",
        "type": "apk",
        "justification": "vulnerable_code_not_in_execute_path",
        "purl_package": "glibc-2.44",
        "scanner_packages": ["glibc-2.44"],
        "evidence": (
            "The upstream GNU C Library advisory GLIBC-SA-2026-0035 and Chainguard advisory "
            "CGA-xmhc-x696-2775 list glibc-2.44 2.44-r35 as affected, with vendor status pending "
            "upstream fix; this is not a package-level fix claim. The product-level not_affected "
            "disposition is limited to this exact image: the immutable runtime rootfs scanner "
            "inspects every ELF, including consumer executables and shared objects that depend "
            "on libc, for undefined catopen imports and catopen dynamic strings. This catches a "
            "consumer performing dlsym(\\"catopen\\") because the literal lookup name is present "
            "in the consumer ELF; generic dlopen/dlsym imports and strings are recorded as "
            "contextual evidence but are not themselves treated as catopen lookups. The libc "
            "provider's own defined catopen symbol is separately identified rather than mistaken "
            "for an application lookup. Any consumer catopen import or lookup string, or any ELF "
            "omitted from the dynamic-section scan, fails the disposition. LANG and LC_ALL are "
            "pinned to C.UTF-8 in the image and production Compose service, and network-facing "
            "requests cannot change the process environment. Re-evaluate this disposition whenever "
            "the image, runtime binaries, application/dependency code, or locale configuration "
            "changes, and replace it with the vendor-fixed package once available."
        ),
    },
    "CVE-2026-145112": {
        "package": "glibc-2.44",
        "version": "2.44-r35",
        "type": "apk",
        "justification": "vulnerable_code_not_in_execute_path",
        "purl_package": "glibc-2.44",
        "scanner_packages": ["glibc-2.44"],
        "evidence": (
            "The immutable runtime scan finds regcomp/regexec callers only in ncurses "
            "libform.so.6.6 and libformw.so.6.6. The production API and worker modules are "
            "explicitly imported before the process map is inspected; neither caller library "
            "is mapped. The complete application source is audited to exclude curses imports, "
            "ncurses/libform references, and dynamic-library loader calls. The vulnerability's "
            "glibc regex path is therefore not loaded or executed by the service process."
        ),
    },
}

APPROVED_REVIEWED_SOURCES = [
    "https://docs.python.org/3.15/whatsnew/changelog.html#python-3-15-3",
    "https://images.chainguard.dev/directory/image/python/sbom",
    "https://www.cve.org/CVERecord?id=CVE-2026-19552",
    "https://www.cve.org/CVERecord?id=CVE-2026-119586",
    "https://mail.python.org/archives/list/security-announce@python.org/message/SXBD6BGHDBTGM4KSUMQEWYIQ5RO4BQ76/",
    "https://github.com/python/cpython/commit/04a2d78c194449a288525b58f071756d183ac625",
    "https://sourceware.org/git/?p=glibc.git;a=blob_plain;f=advisories/GLIBC-SA-2026-0034;hb=HEAD",
    "https://www.cve.org/CVERecord?id=CVE-2026-146837",
    "https://sourceware.org/git/?p=glibc.git;a=blob_plain;f=advisories/GLIBC-SA-2026-0035;hb=HEAD",
    "https://advisories.cgr.dev/chainguard/v3/osv/CGA-xmhc-x696-2775.json",
]


def _validate_approved_dispositions(
    entries: object,
    approved: dict[str, dict],
    label: str,
    *,
    evidence_required: set[str],
) -> None:
    """Accept only exact CVE/package scopes explicitly reviewed in code."""
    if not isinstance(entries, list):
        raise ValueError(f"{label} CVE dispositions must be a list")

    seen: set[str] = set()
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError(f"invalid {label} CVE disposition")
        identifier = item["id"]
        expected = approved.get(identifier)
        if expected is None:
            raise ValueError(f"unapproved {label} CVE disposition: {identifier}")
        if identifier in seen:
            raise ValueError(f"duplicate {label} CVE disposition: {identifier}")
        seen.add(identifier)

        requires_evidence = identifier in evidence_required
        expected_fields = {"id", *expected.keys()}
        if requires_evidence:
            expected_fields.add("evidence")
        if set(item) != expected_fields:
            raise ValueError(
                f"{label} CVE disposition has missing or unreviewed fields: {identifier}"
            )
        for field, expected_value in expected.items():
            if item.get(field) != expected_value:
                raise ValueError(
                    f"{label} CVE disposition differs from reviewed allowlist: "
                    f"{identifier}.{field}"
                )
        if requires_evidence:
            evidence = item.get("evidence")
            if not isinstance(evidence, str) or not evidence.strip():
                raise ValueError(f"{label} CVE disposition lacks required evidence: {identifier}")

    missing = set(approved) - seen
    if missing:
        raise ValueError(
            f"{label} CVE disposition allowlist is incomplete: {', '.join(sorted(missing))}"
        )


def severity(value: object) -> str:
    if not isinstance(value, str) or value.lower() not in SEVERITIES:
        raise ValueError("unrecognized scanner severity")
    return value.lower()


def _sbom_packages(sbom: dict) -> set[tuple[str, str]]:
    packages = sbom.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ValueError("SPDX SBOM packages missing")
    result = set()
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("invalid SPDX package entry")
        name, version = package.get("name"), package.get("versionInfo")
        if isinstance(name, str) and isinstance(version, str):
            result.add((name, version))
    return result


def _sbom_package_purls(sbom: dict) -> dict[tuple[str, str], str]:
    """Map package identity to its exact SPDX PURL after strict Wolfi validation."""
    packages = sbom.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ValueError("SPDX SBOM packages missing")
    result: dict[tuple[str, str], str] = {}
    for package in packages:
        if not isinstance(package, dict):
            raise ValueError("invalid SPDX package entry")
        refs = package.get("externalRefs", [])
        if not isinstance(refs, list):
            raise ValueError("invalid SPDX externalRefs")
        for ref in refs:
            if not isinstance(ref, dict):
                raise ValueError("invalid SPDX external reference")
            if ref.get("referenceType") != "purl":
                continue
            locator = ref.get("referenceLocator")
            if not isinstance(locator, str):
                raise ValueError("SPDX package PURL is missing")
            if not locator.startswith("pkg:apk/wolfi/"):
                continue
            match = SPDX_APK_PURL.fullmatch(locator)
            if match is None:
                raise ValueError("SPDX package PURL is malformed")
            encoded_name, version, encoded_qualifiers = match.groups()
            component_pattern = re.compile(r"(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+")
            if component_pattern.fullmatch(encoded_name) is None:
                raise ValueError("SPDX package PURL name encoding is malformed")
            try:
                package_name = unquote(encoded_name, errors="strict")
                qualifier_pairs = parse_qsl(
                    encoded_qualifiers,
                    keep_blank_values=True,
                    strict_parsing=True,
                    encoding="utf-8",
                    errors="strict",
                )
            except (UnicodeDecodeError, ValueError) as exc:
                raise ValueError("SPDX package PURL encoding or qualifiers are malformed") from exc
            qualifiers = dict(qualifier_pairs)
            distro = qualifiers.get("distro")
            upstream = qualifiers.get("upstream")
            if (
                len(qualifier_pairs) != len(qualifiers)
                or set(qualifiers) - {"arch", "distro", "upstream"}
                or qualifiers.get("arch") != "x86_64"
                or not isinstance(distro, str)
                or re.fullmatch(r"wolfi-[0-9]{8}", distro) is None
                or (
                    upstream is not None
                    and re.fullmatch(r"[A-Za-z0-9._+-]+", upstream) is None
                )
            ):
                raise ValueError("SPDX package PURL has unreviewed architecture or qualifiers")
            identity = (package_name, version)
            if (
                ref.get("referenceCategory") != "PACKAGE-MANAGER"
                or package.get("name") != identity[0]
                or package.get("versionInfo") != identity[1]
            ):
                raise ValueError("SPDX package PURL does not match package identity")
            if identity in result:
                raise ValueError("duplicate SPDX package PURL identity")
            result[identity] = locator
    return result

def validate_chainguard_base_image_sbom(
    policy: dict,
    base_sbom: dict,
    receipt: dict,
    base_sbom_raw: bytes,
    receipt_raw: bytes,
    verified_attestation_raw: bytes,
) -> dict[str, str]:
    source_commit = policy.get("python_source_commit")
    expected_sbom, expected_receipt = extract_verified_sbom(
        verified_attestation_raw,
        policy["base_images"]["runtime"],
        source_commit,
        CHAINGUARD_CERTIFICATE_IDENTITY,
        CHAINGUARD_CERTIFICATE_OIDC_ISSUER,
    )
    expected_sbom_raw = (json.dumps(expected_sbom, indent=2, sort_keys=True) + "\n").encode("utf-8")
    expected_receipt_raw = (json.dumps(expected_receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if base_sbom != expected_sbom or base_sbom_raw != expected_sbom_raw:
        raise ValueError("base-image SBOM does not match the verified Chainguard SPDX attestation")
    if receipt != expected_receipt or receipt_raw != expected_receipt_raw:
        raise ValueError("base-image SBOM verification receipt does not match the verified attestation")
    return {
        "base_image_sbom": "sha256:" + hashlib.sha256(base_sbom_raw).hexdigest(),
        "base_image_sbom_receipt": "sha256:" + hashlib.sha256(receipt_raw).hexdigest(),
        "base_image_verified_attestation": "sha256:" + hashlib.sha256(verified_attestation_raw).hexdigest(),
    }


def validate_dockerfile(policy: dict, dockerfile_raw: bytes) -> str:
    try:
        dockerfile_text = dockerfile_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Dockerfile is not UTF-8") from exc
    from_lines = [
        line.strip()
        for line in dockerfile_text.splitlines()
        if line.strip().startswith("FROM ")
    ]
    expected = [
        f"FROM {policy['base_images']['build']} AS build",
        f"FROM {policy['base_images']['runtime']} AS runtime",
    ]
    if from_lines != expected:
        raise ValueError("Dockerfile FROM stages do not match the exact reviewed base-image digests")
    return "sha256:" + hashlib.sha256(dockerfile_raw).hexdigest()


def _policy(policy: dict, evidence: dict, sbom: dict) -> tuple[dict, set[tuple[str, str]]]:
    if policy.get("schema") != 1 or evidence.get("schema") != 1:
        raise ValueError("unsupported evidence or policy schema")

    expected_base_images = {
        "build": "cgr.dev/chainguard/python:latest-dev@sha256:debc96cee31cdff9b5b26fb8cc95c5bf7ebcd3ed13ec8f4f04d010ade64ef4e6",
        "runtime": "cgr.dev/chainguard/python:latest@sha256:dd08a27c51a87d7a29f8c77c7795828a97f642bcd230359419e8e7e46ca1a2fd",
    }
    if policy.get("base_images") != expected_base_images:
        raise ValueError("base image digests differ from the reviewed Chainguard images")

    expected_runtime_packages = {
        "python-3.15-runtime": "3.15.3_git20261211-r0",
        "openssl-4.0-libcrypto": "4.0.4-r4",
        "openssl-4.0-libssl": "4.0.4-r4",
        "sqlite-libs": "3.55.0-r0",
        "ca-certificates-bundle": "20261118-r0",
        "glibc-2.44": "2.44-r35",
        "glibc-2.44-locale-posix": "2.44-r35",
    }
    if policy.get("runtime_packages") != expected_runtime_packages:
        raise ValueError("runtime package policy differs from the reviewed SBOM package set")

    packages = _sbom_packages(sbom)
    sbom_purls = _sbom_package_purls(sbom)
    for name, version in expected_runtime_packages.items():
        if (name, version) not in packages:
            raise ValueError(f"runtime SBOM does not contain exact package {name}={version}")
        if (name, version) not in sbom_purls:
            raise ValueError(f"runtime SBOM does not contain exact package PURL for {name}={version}")
    forbidden_packages = {"busybox", "bash", "pip", "setuptools", "uv"}
    present_forbidden = sorted(name for name, _ in packages if name.lower() in forbidden_packages)
    if present_forbidden:
        raise ValueError("runtime SBOM contains build or shell packages: " + ", ".join(present_forbidden))

    invariants = evidence.get("invariants")
    required_invariants = {
        "sqlite_cli_absent", "sqlite_runtime_patched", "openssl_runtime_verified",
        "system_openssl_mapped", "ca_trust_available", "no_shell",
        "no_package_manager", "no_busybox", "no_pip", "no_setuptools",
        "runtime_user_nonroot", "ssl_get_server_certificate_not_in_execute_path",
        "catopen_not_in_runtime_elf_imports", "glibc_regex_api_not_loaded_by_application", "lang_environment_fixed",
        "http_client_conflicting_content_lengths_rejected",
    }
    if not isinstance(invariants, dict) or any(invariants.get(name) is not True for name in required_invariants):
        raise ValueError("runtime hardening invariants are incomplete")
    if evidence.get("runtime_python") != "3.15.3":
        raise ValueError("runtime Python version differs from the pinned source release")
    if not isinstance(evidence.get("runtime_openssl"), str) or not evidence["runtime_openssl"].startswith("OpenSSL 4.0.4 "):
        raise ValueError("runtime OpenSSL version differs from the reviewed runtime")
    if evidence.get("runtime_sqlite") != "3.55.0":
        raise ValueError("runtime SQLite version differs from the reviewed runtime")
    if evidence.get("runtime_uid") != 65532 or evidence.get("runtime_gid") != 65532:
        raise ValueError("runtime user differs from the Chainguard nonroot identity")

    if evidence.get("runtime_lang") != "C.UTF-8" or evidence.get("runtime_lc_all") != "C.UTF-8":
        raise ValueError("runtime LANG and LC_ALL must be pinned to C.UTF-8")
    http_patch = evidence.get("http_client_security_patch")
    if (
        not isinstance(http_patch, dict)
        or http_patch.get("upstream_commit") != "04a2d78c194449a288525b58f071756d183ac625"
        or http_patch.get("module_path") != "/opt/stdlib-patches/http/client.py"
        or not isinstance(http_patch.get("module_sha256"), str)
        or not DIGEST.fullmatch(http_patch["module_sha256"])
        or http_patch.get("conflicting_content_lengths_rejected") is not True
        or http_patch.get("identical_content_lengths_accepted") is not True
        or invariants.get("http_client_conflicting_content_lengths_rejected") is not True
    ):
        raise ValueError("CVE-2026-147483 runtime patch evidence is missing or invalid")
    catopen = evidence.get("glibc_catopen_evidence")
    expected_regex_callers = [
        {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
        {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
        {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
        {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
    ]
    regex_runtime = evidence.get("glibc_regex_runtime_evidence")
    expected_application_modules = [
        "app.api", "rag_service", "auth_oidc", "document_source",
        "reference_answer", "reference_ranking", "production_admin",
        "production_runtime", "production_store", "disaster_recovery",
        "pdf_transport", "pdf_worker", "pdf_daemon",
    ]
    if (
        not isinstance(catopen, dict)
        or catopen.get("schema") != 1
        or not isinstance(catopen.get("rootfs_tar_sha256"), str)
        or not DIGEST.fullmatch(catopen["rootfs_tar_sha256"])
        or catopen.get("elf_files_scanned", 0) <= 0
        or catopen.get("catopen_undefined_imports") != []
        or catopen.get("catopen_dynamic_string_references") != []
        or catopen.get("regex_api_undefined_imports") != expected_regex_callers
        or catopen.get("regex_api_dynamic_string_references") != expected_regex_callers
        or catopen.get("glibc_regex_not_in_runtime_elf_imports") is not False
        or catopen.get("elf_without_dynamic_section") != []
        or catopen.get("catopen_not_in_runtime_elf_imports") is not True
        or not isinstance(regex_runtime, dict)
        or regex_runtime.get("scanner_callers") != expected_regex_callers
        or regex_runtime.get("mapped_libraries") != []
        or regex_runtime.get("source_dynamic_loading_absent") is not True
        or regex_runtime.get("application_modules_imported") != expected_application_modules
        or invariants.get("catopen_not_in_runtime_elf_imports") is not True
        or invariants.get("glibc_regex_api_not_loaded_by_application") is not True
        or invariants.get("lang_environment_fixed") is not True
    ):
        raise ValueError("CVE-2026-146837/145112 runtime reachability evidence is missing or invalid")
    if evidence.get("stdlib_security_paths", {}).get("ssl_get_server_certificate_absent") is not True:
        raise ValueError("application source does not prove the ssl.get_server_certificate path absent")
    source_digest = evidence.get("source_tree_sha256")
    dependency_digest = evidence.get("dependency_tree_sha256")
    if not isinstance(source_digest, str) or not DIGEST.fullmatch(source_digest):
        raise ValueError("runtime source digest missing")
    if not isinstance(dependency_digest, str) or not DIGEST.fullmatch(dependency_digest):
        raise ValueError("runtime dependency digest missing")

    fixed = policy.get("fixed_cves")
    _validate_approved_dispositions(
        fixed, APPROVED_FIXED_DISPOSITIONS, "fixed",
        evidence_required=set(),
    )
    fixed_ids = set()
    for item in fixed:
        if not isinstance(item, dict) or item.get("package") not in PYTHON_PACKAGE_NAMES:
            raise ValueError("invalid Python fixed-CVE package scope")
        if item.get("version") != "3.15.3_git20261211-r0" or item.get("type") not in PACKAGE_TYPES:
            raise ValueError("Python fixed-CVE scope is not bound to the exact runtime package")
        scanner_packages = item.get("scanner_packages", [item["package"]])
        if not isinstance(scanner_packages, list) or not scanner_packages or not set(scanner_packages).issubset(PYTHON_PACKAGE_NAMES):
            raise ValueError("Python scanner package aliases are not exact runtime components")
        if not isinstance(item.get("id"), str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", item["id"]):
            raise ValueError("invalid Python fixed-CVE identifier")
        if item["id"] == "CVE-2026-147483":
            expected_patch = "https://github.com/python/cpython/commit/04a2d78c194449a288525b58f071756d183ac625"
            if item.get("reviewed_against") != expected_patch or item.get("upstream_patch_commit") != "04a2d78c194449a288525b58f071756d183ac625":
                raise ValueError("HTTP response-splitting fix is not bound to the exact upstream CPython commit")
            if evidence["invariants"].get("http_client_conflicting_content_lengths_rejected") is not True:
                raise ValueError("HTTP response-splitting runtime patch was not verified")
        elif not isinstance(item.get("reviewed_against"), str) or "docs.python.org/3.15/" not in item["reviewed_against"]:
            raise ValueError("Python fix lacks official 3.15 release evidence")
        if item["id"] in fixed_ids:
            raise ValueError("duplicate Python fixed-CVE entry")
        fixed_ids.add(item["id"])

    not_affected = policy.get("not_affected_cves")
    _validate_approved_dispositions(
        not_affected, APPROVED_NOT_AFFECTED_DISPOSITIONS, "not-affected",
        evidence_required=set(),
    )
    not_affected_ids = set()
    for item in not_affected:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("invalid not-affected CVE entry")
        if item["id"] in not_affected_ids or item["id"] in fixed_ids:
            raise ValueError("duplicate or conflicting CVE disposition")
        not_affected_ids.add(item["id"])
        if item.get("justification") not in {"vulnerable_code_not_in_execute_path", "vulnerable_code_not_present"}:
            raise ValueError("unsupported not-affected justification")
        if not isinstance(item.get("evidence"), str) or not item["evidence"].strip():
            raise ValueError("not-affected disposition lacks evidence")
        if item.get("version") not in {"3.15.3_git20261211-r0", "3.55.0-r0", "2.44-r35"}:
            raise ValueError("not-affected disposition has an unreviewed package version")
        if item.get("package") == "glibc-2.44":
            if (
                item.get("id") not in {"CVE-2026-146837", "CVE-2026-145112"}
                or item.get("version") != "2.44-r35"
                or item.get("type") != "apk"
                or item.get("justification") != "vulnerable_code_not_in_execute_path"
                or item.get("scanner_packages") != ["glibc-2.44"]
            ):
                raise ValueError("glibc not-affected disposition is not an exact runtime reachability scope")
        elif item.get("version") == "2.44-r35":
            raise ValueError("glibc version cannot be used for another not-affected CVE")
        if item.get("package") in PYTHON_PACKAGE_NAMES:
            scanner_packages = item.get("scanner_packages", [item["package"]])
            if not isinstance(scanner_packages, list) or not scanner_packages or not set(scanner_packages).issubset(PYTHON_PACKAGE_NAMES):
                raise ValueError("Python not-affected scanner package aliases are not exact runtime components")

    for field in ("issued_at", "author", "role"):
        value = policy.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"policy issuer metadata missing: {field}")
    reviewed = policy.get("reviewed_against")
    if reviewed != APPROVED_REVIEWED_SOURCES:
        raise ValueError("policy review sources differ from the exact reviewed source allowlist")
    return policy, packages


def _grype_rows(report: dict) -> list[dict]:
    if report.get("source", {}).get("type") != "image":
        raise ValueError("Grype source is not an image")
    matches = report.get("matches")
    if not isinstance(matches, list):
        raise ValueError("Grype matches missing")
    rows = []
    for match in matches:
        vuln, pkg = match["vulnerability"], match["artifact"]
        rows.append({
            "scanner": "grype", "id": vuln["id"], "severity": severity(vuln["severity"]),
            "package": pkg["name"], "version": pkg["version"], "type": _canonical_package_type(pkg["type"]),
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
        package_type = (
            _canonical_package_type(result.get("Type"))
            if result.get("Class") == "os-pkgs" else str(result.get("Type"))
        )
        for vuln in vulnerabilities:
            rows.append({
                "scanner": "trivy", "id": vuln["VulnerabilityID"], "severity": severity(vuln["Severity"]),
                "package": vuln["PkgName"], "version": vuln["InstalledVersion"], "type": package_type,
            })
    return rows


def _match_scope(row: dict, scope: dict) -> bool:
    packages = scope.get("scanner_packages", scope.get("packages", [scope.get("package")]))
    return (
        row["id"] == scope.get("id")
        and row["package"] in packages
        and row["version"] == scope.get("version")
        and _canonical_package_type(row["type"]) == _canonical_package_type(scope.get("type"))
        and _canonical_package_type(row["type"]) in PACKAGE_TYPES
    )


def evaluate(
    grype: dict,
    trivy: dict,
    evidence: dict,
    policy: dict,
    identity: dict,
    sbom: dict,
    dockerfile_raw: bytes,
    base_image_sbom: dict,
    base_image_sbom_receipt: dict,
    base_image_sbom_raw: bytes,
    base_image_sbom_receipt_raw: bytes,
    base_image_verified_attestation_raw: bytes,
) -> dict:
    policy, _ = _policy(policy, evidence, sbom)
    base_image_evidence = validate_chainguard_base_image_sbom(
        policy,
        base_image_sbom,
        base_image_sbom_receipt,
        base_image_sbom_raw,
        base_image_sbom_receipt_raw,
        base_image_verified_attestation_raw,
    )
    dockerfile_sha256 = validate_dockerfile(policy, dockerfile_raw)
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

    resolved, unresolved = [], []
    scopes = policy["fixed_cves"] + policy["not_affected_cves"]
    for row in _grype_rows(grype) + _trivy_rows(trivy):
        matched = next((scope for scope in scopes if _match_scope(row, scope)), None)
        if matched is None:
            unresolved.append(row)
            continue
        disposition = "fixed" if matched in policy["fixed_cves"] else "not_affected"
        if disposition == "not_affected" and matched["id"] == "CVE-2026-19552":
            if evidence["invariants"]["ssl_get_server_certificate_not_in_execute_path"] is not True:
                unresolved.append(row)
                continue
        if disposition == "not_affected" and matched["id"] == "CVE-2026-119586":
            if evidence["invariants"]["sqlite_cli_absent"] is not True:
                unresolved.append(row)
                continue
        if disposition == "not_affected" and matched["id"] == "CVE-2026-146837":
            if (
                evidence["invariants"]["catopen_not_in_runtime_elf_imports"] is not True
                or evidence["invariants"]["lang_environment_fixed"] is not True
            ):
                unresolved.append(row)
                continue
        if disposition == "not_affected" and matched["id"] == "CVE-2026-145112":
            if evidence["invariants"]["glibc_regex_api_not_loaded_by_application"] is not True:
                unresolved.append(row)
                continue
        if disposition == "fixed" and matched["id"] == "CVE-2026-147483":
            if evidence["invariants"]["http_client_conflicting_content_lengths_rejected"] is not True:
                unresolved.append(row)
                continue
        resolved.append({
            **row,
            "disposition": disposition,
            "justification": matched.get("justification"),
            "evidence": matched.get("evidence", matched.get("reviewed_against")),
        })

    return {
        "schema": 1,
        "image_manifest_digest": manifest,
        "scanner_manifest_digest": identity["scanner_manifest_digest"],
        "image_config_digest": config,
        "dockerfile_sha256": dockerfile_sha256,
        **{f"{key}_sha256": value for key, value in base_image_evidence.items()},
        "python_source_commit": policy["python_source_commit"],
        "resolved": sorted(resolved, key=lambda x: (x["scanner"], x["id"], x["package"])),
        "unresolved": sorted(unresolved, key=lambda x: (x["scanner"], x["id"], x["package"])),
    }


def release_vex(
    policy: dict,
    evidence: dict,
    identity: dict,
    policy_sha256: str,
    generator_sha256: str,
    sbom_sha256: str,
    dockerfile_sha256: str,
    base_image_sbom_sha256: str,
    base_image_attestation_sha256: str,
    runtime_sbom: dict,
) -> dict:
    if any(not DIGEST.fullmatch(value) for value in (
        policy_sha256, generator_sha256, sbom_sha256, dockerfile_sha256,
        base_image_sbom_sha256, base_image_attestation_sha256,
    )):
        raise ValueError("invalid policy, generator, SBOM or Dockerfile digest")
    manifest = identity.get("manifest_digest")
    if not isinstance(manifest, str) or not DIGEST.fullmatch(manifest):
        raise ValueError("invalid manifest digest")
    product_id = identity.get("product_id")
    if not isinstance(product_id, str) or not product_id.startswith("https://github.com/") or not product_id.endswith("/" + manifest.split(":", 1)[1]):
        raise ValueError("invalid product identifier")

    doc_hash = hashlib.sha256("|".join([
        manifest, policy_sha256, sbom_sha256, dockerfile_sha256,
        base_image_sbom_sha256, base_image_attestation_sha256,
        evidence["source_tree_sha256"], evidence["dependency_tree_sha256"], generator_sha256,
    ]).encode()).hexdigest()
    statements = []
    sbom_purls = _sbom_package_purls(runtime_sbom)
    scopes = [(item, "fixed") for item in policy["fixed_cves"]] + [
        (item, "not_affected") for item in policy["not_affected_cves"]
    ]
    for scope, status in scopes:
        packages = scope.get("packages", [scope.get("package")])
        purl_package = scope.get("purl_package")
        purls = []
        for package in sorted(packages):
            package_identity = (purl_package or package, scope["version"])
            purl = sbom_purls.get(package_identity)
            if purl is None:
                raise ValueError(
                    "release VEX component is not present in runtime SBOM: "
                    f"{package_identity[0]}={package_identity[1]}"
                )
            purls.append(purl)
        statement = {
            "vulnerability": {
                "@id": "https://www.cve.org/CVERecord?id=" + scope["id"],
                "name": scope["id"],
            },
            "timestamp": policy["issued_at"],
            "products": [{
                "@id": product_id,
                "hashes": {"sha-256": manifest.split(":", 1)[1]},
                "subcomponents": [
                    {"@id": purl, "identifiers": {"purl": purl}}
                    for purl in purls
                ],
            }],
            "status": status,
            "impact_statement": (
                (
                    "Fixed by backporting the exact upstream CPython http.client security patch "
                    "into the pinned runtime; the in-container conflicting-header regression probe passes."
                    if scope["id"] == "CVE-2026-147483"
                    else "Fixed by the reviewed CPython 3.15.3 source release."
                )
                if status == "fixed" else scope["evidence"]
            ),
            "status_notes": (
                "Disposition is bound to the exact runtime SBOM, OCI manifest, "
                f"and application/dependency source digests. Policy sha256:{policy_sha256.split(':', 1)[1]}; SBOM {sbom_sha256}; "
                f"application {evidence['source_tree_sha256']}; dependencies {evidence['dependency_tree_sha256']}; Dockerfile {dockerfile_sha256}; "
                f"Chainguard base SBOM {base_image_sbom_sha256}; verified attestation {base_image_attestation_sha256}; "
                f"CPython source commit {policy['python_source_commit']}; "
                f"HTTP client patch {evidence['http_client_security_patch']['module_sha256']}; "
                f"glibc rootfs scan {evidence['glibc_catopen_evidence']['rootfs_tar_sha256']}; "
                f"locale LANG={evidence['runtime_lang']} LC_ALL={evidence['runtime_lc_all']}."
            ),
        }
        if status == "not_affected":
            statement["justification"] = scope["justification"]
        statements.append(statement)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/milos-plavsic/enterprise-rag-system/security/vex/release/{doc_hash}",
        "author": policy["author"],
        "role": policy["role"],
        "timestamp": policy["issued_at"],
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
    sbom_raw: bytes,
    dockerfile_raw: bytes,
    generator_raw: bytes,
    base_image_sbom_raw: bytes,
    base_image_sbom_receipt_raw: bytes,
    base_image_verified_attestation_raw: bytes,
) -> dict[str, str]:
    return {
        "grype_report": "sha256:" + hashlib.sha256(grype_raw).hexdigest(),
        "trivy_report": "sha256:" + hashlib.sha256(trivy_raw).hexdigest(),
        "runtime_evidence": "sha256:" + hashlib.sha256(runtime_raw).hexdigest(),
        "release_policy": "sha256:" + hashlib.sha256(policy_raw).hexdigest(),
        "image_identity": "sha256:" + hashlib.sha256(identity_raw).hexdigest(),
        "sbom_report": "sha256:" + hashlib.sha256(sbom_raw).hexdigest(),
        "base_image_sbom": "sha256:" + hashlib.sha256(base_image_sbom_raw).hexdigest(),
        "base_image_sbom_receipt": "sha256:" + hashlib.sha256(base_image_sbom_receipt_raw).hexdigest(),
        "base_image_verified_attestation": "sha256:" + hashlib.sha256(base_image_verified_attestation_raw).hexdigest(),
        "dockerfile": "sha256:" + hashlib.sha256(dockerfile_raw).hexdigest(),
        "decision_generator": "sha256:" + hashlib.sha256(generator_raw).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("grype", type=Path)
    parser.add_argument("trivy", type=Path)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("identity", type=Path)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--base-image-sbom", type=Path, required=True)
    parser.add_argument("--base-image-sbom-receipt", type=Path, required=True)
    parser.add_argument("--base-image-sbom-verified-attestation", type=Path, required=True)
    parser.add_argument("--dockerfile", type=Path, required=True)
    parser.add_argument("decisions", type=Path)
    parser.add_argument("vex", type=Path)
    args = parser.parse_args()

    grype_raw = args.grype.read_bytes()
    trivy_raw = args.trivy.read_bytes()
    runtime_raw = args.evidence.read_bytes()
    policy_raw = args.policy.read_bytes()
    identity_raw = args.identity.read_bytes()
    sbom_raw = args.sbom.read_bytes()
    base_image_sbom_raw = args.base_image_sbom.read_bytes()
    base_image_sbom_receipt_raw = args.base_image_sbom_receipt.read_bytes()
    base_image_verified_attestation_raw = args.base_image_sbom_verified_attestation.read_bytes()
    dockerfile_raw = args.dockerfile.read_bytes()
    generator_raw = Path(__file__).read_bytes()
    grype = strict_json_loads(grype_raw)
    trivy = strict_json_loads(trivy_raw)
    evidence = strict_json_loads(runtime_raw)
    policy = strict_json_loads(policy_raw)
    identity = strict_json_loads(identity_raw)
    sbom = strict_json_loads(sbom_raw)
    base_image_sbom = strict_json_loads(base_image_sbom_raw)
    base_image_sbom_receipt = strict_json_loads(base_image_sbom_receipt_raw)

    decisions = evaluate(
        grype, trivy, evidence, policy, identity, sbom, dockerfile_raw,
        base_image_sbom, base_image_sbom_receipt, base_image_sbom_raw,
        base_image_sbom_receipt_raw, base_image_verified_attestation_raw,
    )
    decisions["input_evidence_sha256"] = input_evidence_sha256(
        grype_raw, trivy_raw, runtime_raw, policy_raw, identity_raw, sbom_raw,
        dockerfile_raw, generator_raw, base_image_sbom_raw,
        base_image_sbom_receipt_raw, base_image_verified_attestation_raw,
    )
    args.decisions.write_text(json.dumps(decisions, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    generator_sha256 = "sha256:" + hashlib.sha256(generator_raw).hexdigest()
    sbom_sha256 = "sha256:" + hashlib.sha256(sbom_raw).hexdigest()
    dockerfile_sha256 = "sha256:" + hashlib.sha256(dockerfile_raw).hexdigest()
    base_image_sbom_sha256 = "sha256:" + hashlib.sha256(base_image_sbom_raw).hexdigest()
    base_image_attestation_sha256 = "sha256:" + hashlib.sha256(base_image_verified_attestation_raw).hexdigest()
    vex = release_vex(
        policy, evidence, identity,
        "sha256:" + hashlib.sha256(policy_raw).hexdigest(),
        generator_sha256,
        sbom_sha256,
        dockerfile_sha256,
        base_image_sbom_sha256,
        base_image_attestation_sha256,
        sbom,
    )
    args.vex.write_text(json.dumps(vex, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for row in decisions["unresolved"]:
        print(json.dumps(row, sort_keys=True))
    return int(bool(decisions["unresolved"]))


if __name__ == "__main__":
    raise SystemExit(main())
