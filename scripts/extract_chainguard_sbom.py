"""Extract the SPDX predicate from a Cosign-verified Chainguard image attestation."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

SPDX_PREDICATE_TYPE = "https://spdx.dev/Document"
CHAINGUARD_CERTIFICATE_IDENTITY = (
    "https://github.com/chainguard-images/images/.github/workflows/"
    "release.yaml@refs/heads/main"
)
CHAINGUARD_CERTIFICATE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
IMAGE_DIGEST = re.compile(r"@sha256:([0-9a-f]{64})\Z")
SOURCE_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
CPYTHON_PURL_PREFIX = "pkg:github/python/cpython.git@"


def _records(value: object) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    raise ValueError("Cosign verified attestation output must be a JSON object or array")


def _decode_statement(record: dict) -> dict | None:
    payload = record.get("payload")
    if not isinstance(payload, str):
        return None
    try:
        decoded = base64.b64decode(payload, validate=True)
        statement = strict_json_loads(decoded)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid Cosign verified attestation payload") from exc
    if not isinstance(statement, dict):
        raise ValueError("Cosign verified attestation payload must be an object")
    return statement


def extract_verified_sbom(
    verified_attestation_raw: bytes,
    image_reference: str,
    source_commit: str,
    certificate_identity: str,
    certificate_oidc_issuer: str,
) -> tuple[dict, dict]:
    """Validate the verified in-toto statement and return its SPDX predicate and receipt.

    The caller must run `cosign verify-attestation` with the supplied signer
    identity and issuer before passing its JSON output here.
    """
    match = IMAGE_DIGEST.search(image_reference)
    if not match:
        raise ValueError("pinned base image reference must end in an immutable sha256 digest")
    expected_digest = match.group(1)
    if not isinstance(source_commit, str) or not SOURCE_COMMIT.fullmatch(source_commit):
        raise ValueError("expected CPython source commit must be a 40-character Git SHA")
    if certificate_identity != CHAINGUARD_CERTIFICATE_IDENTITY:
        raise ValueError("unexpected Chainguard certificate identity")
    if certificate_oidc_issuer != CHAINGUARD_CERTIFICATE_OIDC_ISSUER:
        raise ValueError("unexpected Chainguard OIDC issuer")

    try:
        raw_value = strict_json_loads(verified_attestation_raw)
    except ValueError as exc:
        raise ValueError("Cosign verified attestation output is not strict JSON") from exc

    expected_repository = image_reference.split("@", 1)[0].split(":", 1)[0]
    matching_statements = []
    payload_count = 0
    matching_subject_count = 0
    predicate_type_mismatch = False
    for record in _records(raw_value):
        statement = _decode_statement(record)
        if statement is None:
            continue
        payload_count += 1
        if statement.get("_type") not in {
            "https://in-toto.io/Statement/v0.1",
            "https://in-toto.io/Statement/v1",
        }:
            raise ValueError("verified attestation has an unsupported in-toto statement type")
        subjects = statement.get("subject")
        if not isinstance(subjects, list):
            continue
        matching_subjects = []
        for subject in subjects:
            if not isinstance(subject, dict):
                continue
            name = subject.get("name")
            digest = subject.get("digest")
            if not isinstance(name, str) or not isinstance(digest, dict):
                continue
            subject_repository = name.split("@", 1)[0].split(":", 1)[0]
            if subject_repository == expected_repository and digest.get("sha256") == expected_digest:
                matching_subjects.append(name)
        if not matching_subjects:
            continue
        if len(subjects) != 1 or len(matching_subjects) != 1:
            raise ValueError("verified SPDX attestation must contain exactly one subject")
        matching_subject_count += 1
        if statement.get("predicateType") != SPDX_PREDICATE_TYPE:
            predicate_type_mismatch = True
            continue
        matching_statements.append((matching_subjects[0], statement))

    if payload_count == 0:
        raise ValueError("verified attestation payload missing")
    if not matching_statements and predicate_type_mismatch and matching_subject_count:
        raise ValueError("verified attestation predicate type mismatch")
    if len(matching_statements) != 1 or matching_subject_count != 1:
        raise ValueError("verified SPDX attestation must contain exactly one matching subject digest")

    subject_name, statement = matching_statements[0]
    predicate = statement.get("predicate")
    if not isinstance(predicate, dict) or predicate.get("spdxVersion") != "SPDX-2.3":
        raise ValueError("verified Chainguard predicate is not an SPDX-2.3 document")
    packages = predicate.get("packages")
    if not isinstance(packages, list) or not packages:
        raise ValueError("verified Chainguard SPDX package inventory is missing")

    source_packages = [
        package for package in packages
        if isinstance(package, dict)
        and package.get("name") == "cpython"
        and package.get("primaryPackagePurpose") == "SOURCE"
    ]
    if len(source_packages) != 1:
        raise ValueError("verified Chainguard SBOM must contain exactly one CPython SOURCE package")
    source_package = source_packages[0]
    if source_package.get("versionInfo") != source_commit:
        raise ValueError("verified Chainguard SBOM CPython source commit does not match policy")

    expected_purl = CPYTHON_PURL_PREFIX + source_commit
    external_refs = source_package.get("externalRefs")
    if not isinstance(external_refs, list):
        raise ValueError("verified Chainguard SBOM CPython source PURL is missing")
    purls = [
        ref.get("referenceLocator")
        for ref in external_refs
        if isinstance(ref, dict) and ref.get("referenceType") == "purl"
    ]
    if purls.count(expected_purl) != 1:
        raise ValueError("verified Chainguard SBOM CPython source PURL does not match policy")

    sbom_raw = (json.dumps(predicate, indent=2, sort_keys=True) + "\n").encode("utf-8")
    receipt = {
        "schema": 1,
        "verified": True,
        "image_reference": image_reference,
        "subject_name": subject_name,
        "subject_digest": "sha256:" + expected_digest,
        "predicate_type": SPDX_PREDICATE_TYPE,
        "certificate_identity": certificate_identity,
        "certificate_oidc_issuer": certificate_oidc_issuer,
        "source_commit": source_commit,
        "sbom_sha256": "sha256:" + hashlib.sha256(sbom_raw).hexdigest(),
        "verified_attestation_sha256": "sha256:" + hashlib.sha256(verified_attestation_raw).hexdigest(),
    }
    return predicate, receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verified_attestation", type=Path)
    parser.add_argument("image_reference")
    parser.add_argument("source_commit")
    parser.add_argument("certificate_identity")
    parser.add_argument("certificate_oidc_issuer")
    parser.add_argument("sbom_output", type=Path)
    parser.add_argument("receipt_output", type=Path)
    args = parser.parse_args()

    try:
        sbom, receipt = extract_verified_sbom(
            args.verified_attestation.read_bytes(),
            args.image_reference,
            args.source_commit,
            args.certificate_identity,
            args.certificate_oidc_issuer,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    args.sbom_output.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.receipt_output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
