import base64
import json
from datetime import date

import pytest

from scripts.verify_dhi_fips_attestation import (
    PREDICATE_TYPE,
    verify_dhi_fips_attestation,
)


DIGEST = "a3c99646af26ca18b39cc49941dde8bd89076c8517c1934b80246f7ee992516a"
IMAGE_REF = f"dhi.io/python:3.15.3-alpine3.24-fips@sha256:{DIGEST}"


def verified_payload(*, digest=DIGEST, status="active", certification="CMVP #4985", sunset_date="2030-03-10"):
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": PREDICATE_TYPE,
        "subject": [
            {
                "name": "dhi.io/python",
                "digest": {"sha256": digest},
            }
        ],
        "predicate": [
            {
                "name": "OpenSSL FIPS Provider",
                "package": "pkg:dhi/openssl-provider-fips@3.1.2",
                "version": "3.1.2",
                "standard": "FIPS 140-3",
                "certification": certification,
                "status": status,
                "sunsetDate": sunset_date,
            }
        ],
    }
    payload = base64.b64encode(
        json.dumps(statement, separators=(",", ":")).encode()
    ).decode()
    return json.dumps({"payload": payload}).encode()


def test_accepts_active_openssl_fips_module_bound_to_exact_image_digest():
    receipt = verify_dhi_fips_attestation(
        verified_payload(), IMAGE_REF, today=date(2026, 12, 20)
    )

    assert receipt["verified"] is True
    assert receipt["subject_digest"] == f"sha256:{DIGEST}"
    assert receipt["predicate_type"] == PREDICATE_TYPE
    assert receipt["module_package"] == "pkg:dhi/openssl-provider-fips@3.1.2"
    assert receipt["certification"] == "CMVP #4985"
    assert receipt["status"] == "active"
    assert receipt["sunset_date"] == "2030-03-10"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (verified_payload(digest="b" * 64), "exactly one verified FIPS attestation"),
        (verified_payload(status="inactive"), "status"),
        (verified_payload(certification="CMVP #0000"), "certification"),
    ],
)
def test_rejects_wrong_digest_or_unapproved_fips_module(raw, message):
    with pytest.raises(ValueError, match=message):
        verify_dhi_fips_attestation(raw, IMAGE_REF, today=date(2026, 12, 20))


def test_rejects_expired_module_certificate():
    raw = verified_payload(sunset_date="2026-12-19")

    with pytest.raises(ValueError, match="certification has expired"):
        verify_dhi_fips_attestation(raw, IMAGE_REF, today=date(2026, 12, 20))


def test_rejects_mutable_image_reference():
    with pytest.raises(ValueError, match="immutable sha256 digest"):
        verify_dhi_fips_attestation(verified_payload(), "dhi.io/python:3.15.3-fips")


def test_rejects_missing_verified_payload():
    with pytest.raises(ValueError, match="verified attestation payload missing"):
        verify_dhi_fips_attestation(b"{}", IMAGE_REF, today=date(2026, 12, 20))
