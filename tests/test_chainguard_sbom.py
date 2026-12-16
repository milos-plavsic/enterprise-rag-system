import base64
import hashlib
import json

import pytest

from scripts.extract_chainguard_sbom import (
    SPDX_PREDICATE_TYPE,
    extract_verified_sbom,
)


IMAGE_REF = (
    "cgr.dev/chainguard/python@sha256:"
    "dd08a27c51a87d7a29f8c77c7795828a97f642bcd230359419e8e7e46ca1a2fd"
)
IMAGE_DIGEST = "dd08a27c51a87d7a29f8c77c7795828a97f642bcd230359419e8e7e46ca1a2fd"
SOURCE_COMMIT = "3f91effd72e814adca4b4694cd35b8d670cec97d"
CERTIFICATE_IDENTITY = (
    "https://github.com/chainguard-images/images/.github/workflows/"
    "release.yaml@refs/heads/main"
)
CERTIFICATE_ISSUER = "https://token.actions.githubusercontent.com"


def verified_payload(
    *,
    digest=IMAGE_DIGEST,
    source_commit=SOURCE_COMMIT,
    predicate_type=SPDX_PREDICATE_TYPE,
    package_purpose="SOURCE",
    purl_commit=None,
):
    purl_commit = source_commit if purl_commit is None else purl_commit
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": predicate_type,
        "subject": [{
            "name": "cgr.dev/chainguard/python",
            "digest": {"sha256": digest},
        }],
        "predicate": {
            "spdxVersion": "SPDX-2.3",
            "packages": [{
                "name": "cpython",
                "versionInfo": source_commit,
                "primaryPackagePurpose": package_purpose,
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": f"pkg:github/python/cpython.git@{purl_commit}",
                }],
            }],
            "relationships": [],
        },
    }
    payload = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()
    return json.dumps({"payload": payload}).encode()


def test_extracts_cpython_source_commit_from_verified_exact_digest_sbom():
    raw = verified_payload()
    sbom, receipt = extract_verified_sbom(
        raw, IMAGE_REF, SOURCE_COMMIT, CERTIFICATE_IDENTITY, CERTIFICATE_ISSUER
    )

    assert sbom["packages"][0]["name"] == "cpython"
    assert sbom["packages"][0]["versionInfo"] == SOURCE_COMMIT
    assert receipt["verified"] is True
    assert receipt["subject_digest"] == f"sha256:{IMAGE_DIGEST}"
    assert receipt["predicate_type"] == SPDX_PREDICATE_TYPE
    assert receipt["certificate_identity"] == CERTIFICATE_IDENTITY
    assert receipt["certificate_oidc_issuer"] == CERTIFICATE_ISSUER
    assert receipt["source_commit"] == SOURCE_COMMIT
    assert receipt["sbom_sha256"].startswith("sha256:")
    assert receipt["verified_attestation_sha256"] == (
        "sha256:" + hashlib.sha256(raw).hexdigest()
    )


def test_accepts_cosign_json_array_of_verified_attestations():
    record = json.loads(verified_payload())
    raw = json.dumps([record]).encode()
    sbom, receipt = extract_verified_sbom(
        raw, IMAGE_REF, SOURCE_COMMIT, CERTIFICATE_IDENTITY, CERTIFICATE_ISSUER
    )
    assert sbom["packages"][0]["versionInfo"] == SOURCE_COMMIT
    assert receipt["verified"] is True


@pytest.mark.parametrize(
    ("raw", "expected_message"),
    [
        (verified_payload(digest="a" * 64), "subject digest"),
        (verified_payload(predicate_type="https://example.invalid/other"), "predicate type"),
        (verified_payload(source_commit="b" * 40), "source commit"),
        (verified_payload(package_purpose="APPLICATION"), "SOURCE package"),
        (verified_payload(purl_commit="c" * 40), "source PURL"),
    ],
)
def test_rejects_unbound_or_mismatched_chainguard_sbom(raw, expected_message):
    with pytest.raises(ValueError, match=expected_message):
        extract_verified_sbom(
            raw, IMAGE_REF, SOURCE_COMMIT, CERTIFICATE_IDENTITY, CERTIFICATE_ISSUER
        )


def test_rejects_missing_cosign_verified_payload():
    with pytest.raises(ValueError, match="verified attestation payload"):
        extract_verified_sbom(
            b"{}", IMAGE_REF, SOURCE_COMMIT, CERTIFICATE_IDENTITY, CERTIFICATE_ISSUER
        )


def test_rejects_attestation_with_additional_subjects():
    raw = json.loads(verified_payload())
    statement = json.loads(base64.b64decode(raw["payload"]))
    statement["subject"].append({
        "name": "other.example/image",
        "digest": {"sha256": "a" * 64},
    })
    raw["payload"] = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()

    with pytest.raises(ValueError, match="exactly one subject"):
        extract_verified_sbom(
            json.dumps(raw).encode(),
            IMAGE_REF,
            SOURCE_COMMIT,
            CERTIFICATE_IDENTITY,
            CERTIFICATE_ISSUER,
        )


def test_rejects_non_in_toto_attestation_statement():
    raw = json.loads(verified_payload())
    statement = json.loads(base64.b64decode(raw["payload"]))
    statement["_type"] = "https://example.invalid/statement"
    raw["payload"] = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()

    with pytest.raises(ValueError, match="in-toto statement type"):
        extract_verified_sbom(
            json.dumps(raw).encode(),
            IMAGE_REF,
            SOURCE_COMMIT,
            CERTIFICATE_IDENTITY,
            CERTIFICATE_ISSUER,
        )


def test_rejects_duplicate_cpython_source_packages():
    raw = json.loads(verified_payload())
    statement = json.loads(base64.b64decode(raw["payload"]))
    statement["predicate"]["packages"].append(statement["predicate"]["packages"][0])
    raw["payload"] = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()

    with pytest.raises(ValueError, match="(?i)exactly one CPython SOURCE package"):
        extract_verified_sbom(
            json.dumps(raw).encode(),
            IMAGE_REF,
            SOURCE_COMMIT,
            CERTIFICATE_IDENTITY,
            CERTIFICATE_ISSUER,
        )
