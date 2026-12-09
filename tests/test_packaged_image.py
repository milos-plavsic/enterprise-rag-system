import gzip
import hashlib
import json
import pytest
from scripts.verify_packaged_image import verify_packaged_image

def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()

def test_packaged_image_matches_raw_archive_receipt(tmp_path):
    raw = b"portable docker archive bytes"
    package = tmp_path / "image.tar.gz"
    with package.open("wb") as raw_package:
        with gzip.GzipFile(fileobj=raw_package, mode="wb", mtime=0) as stream:
            stream.write(raw)
    receipt = tmp_path / "identity.json"
    receipt.write_text(json.dumps({"archive_sha256": digest(raw)}), encoding="utf-8")
    assert verify_packaged_image(package, receipt) == digest(raw)

def test_packaged_image_substitution_is_rejected(tmp_path):
    package = tmp_path / "image.tar.gz"
    with gzip.open(package, "wb") as stream:
        stream.write(b"image B")
    receipt = tmp_path / "identity.json"
    receipt.write_text(json.dumps({"archive_sha256": digest(b"image A")}), encoding="utf-8")
    with pytest.raises(ValueError, match="differs from identity receipt"):
        verify_packaged_image(package, receipt)

def test_invalid_or_duplicate_receipt_json_is_rejected(tmp_path):
    package = tmp_path / "image.tar.gz"
    with gzip.open(package, "wb") as stream:
        stream.write(b"archive")
    receipt = tmp_path / "identity.json"
    receipt.write_text('{"archive_sha256":"' + digest(b"archive") + '","archive_sha256":"' + digest(b"other") + '"}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        verify_packaged_image(package, receipt)
