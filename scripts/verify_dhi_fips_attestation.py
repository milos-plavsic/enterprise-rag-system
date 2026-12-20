"""Verify the signed Docker Hardened Images FIPS predicate for one pinned image."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import re
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

PREDICATE_TYPE = "https://docker.com/dhi/fips/v0.1"
IMAGE_DIGEST = re.compile(r"@sha256:([0-9a-f]{64})\Z")
STATEMENT_TYPES = {
    "https://in-toto.io/Statement/v0.1",
    "https://in-toto.io/Statement/v1",
}
EXPECTED_MODULE = {
    "name": "OpenSSL FIPS Provider",
    "package": "pkg:dhi/openssl-provider-fips@3.1.2",
    "version": "3.1.2",
    "standard": "FIPS 140-3",
    "certification": "CMVP #4985",
    "status": "active",
}


def _records(value: object) -> list[dict]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    raise ValueError("Cosign verification output must be an object or array")


def _decode_statement(record: dict) -> dict | None:
    payload = record.get("payload")
    if not isinstance(payload, str):
        return None
    try:
        statement_raw = base64.b64decode(payload, validate=True)
        statement = strict_json_loads(statement_raw)
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid verified in-toto payload") from exc
    if not isinstance(statement, dict):
        raise ValueError("verified in-toto payload must be an object")
    return statement


def verify_dhi_fips_attestation(
    raw: bytes,
    image_reference: str,
    *,
    today: dt.date | None = None,
) -> dict:
    """Validate Cosign-verified predicate contents and bind them to an image digest.

    The caller must run cosign verify-attestation with Docker's pinned public key
    and the expected FIPS predicate type before calling this function.
    """
    match = IMAGE_DIGEST.search(image_reference)
    if not match:
        raise ValueError("DHI image reference must end in an immutable sha256 digest")
    expected_digest = match.group(1)
    expected_repository = image_reference.split("@", 1)[0].split(":", 1)[0]

    try:
        value = strict_json_loads(raw)
    except ValueError as exc:
        raise ValueError("Cosign verification output is not strict JSON") from exc

    matches: list[dict] = []
    payload_count = 0
    for record in _records(value):
        statement = _decode_statement(record)
        if statement is None:
            continue
        payload_count += 1
        if statement.get("_type") not in STATEMENT_TYPES:
            raise ValueError("unsupported in-toto statement type")
        subjects = statement.get("subject")
        if not isinstance(subjects, list):
            continue
        matching_subjects = [
            subject
            for subject in subjects
            if isinstance(subject, dict)
            and isinstance(subject.get("name"), str)
            and subject["name"].split("@", 1)[0].split(":", 1)[0] == expected_repository
            and isinstance(subject.get("digest"), dict)
            and subject["digest"].get("sha256") == expected_digest
        ]
        if not matching_subjects:
            continue
        if len(subjects) != 1 or len(matching_subjects) != 1:
            raise ValueError("FIPS attestation must contain exactly one matching subject")
        if statement.get("predicateType") != PREDICATE_TYPE:
            raise ValueError("FIPS attestation predicate type mismatch")
        predicate = statement.get("predicate")
        if not isinstance(predicate, list) or not predicate:
            raise ValueError("FIPS module predicate must be a non-empty array")
        modules = [
            module
            for module in predicate
            if isinstance(module, dict)
            and module.get("name") == EXPECTED_MODULE["name"]
        ]
        if len(modules) != 1:
            raise ValueError("expected exactly one OpenSSL FIPS Provider module")
        module = modules[0]
        for field, expected in EXPECTED_MODULE.items():
            if module.get(field) != expected:
                raise ValueError(f"FIPS module {field} does not match the approved value")
        sunset = module.get("sunsetDate")
        if not isinstance(sunset, str):
            raise ValueError("FIPS module sunsetDate is missing")
        try:
            sunset_date = dt.date.fromisoformat(sunset)
        except ValueError as exc:
            raise ValueError("FIPS module sunsetDate is invalid") from exc
        current_date = today or dt.date.today()
        if sunset_date <= current_date:
            raise ValueError("FIPS module certification has expired")
        matches.append(
            {
                "subject_name": matching_subjects[0]["name"],
                "predicate": predicate,
                "sunset_date": sunset,
            }
        )

    if payload_count == 0:
        raise ValueError("verified attestation payload missing")
    if len(matches) != 1:
        raise ValueError("expected exactly one verified FIPS attestation for the pinned image")
    module = next(
        item
        for item in matches[0]["predicate"]
        if item["name"] == EXPECTED_MODULE["name"]
    )
    return {
        "schema": 1,
        "verified": True,
        "image_reference": image_reference,
        "subject_name": matches[0]["subject_name"],
        "subject_digest": "sha256:" + expected_digest,
        "predicate_type": PREDICATE_TYPE,
        "module_name": module["name"],
        "module_package": module["package"],
        "module_version": module["version"],
        "standard": module["standard"],
        "certification": module["certification"],
        "status": module["status"],
        "sunset_date": matches[0]["sunset_date"],
        "verified_attestation_sha256": "sha256:" + hashlib.sha256(raw).hexdigest(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verified_attestation", type=Path)
    parser.add_argument("image_reference")
    parser.add_argument("receipt_output", type=Path)
    args = parser.parse_args()
    try:
        receipt = verify_dhi_fips_attestation(
            args.verified_attestation.read_bytes(), args.image_reference
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    args.receipt_output.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
