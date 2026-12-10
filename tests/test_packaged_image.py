import gzip
import hashlib
import json
import pytest
import scripts.verify_packaged_image as packaged_image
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



@pytest.mark.parametrize("damage", ["invalid_header", "corrupt_crc", "truncated_trailer"])
def test_corrupt_or_truncated_gzip_package_is_rejected(tmp_path, damage):
    package = tmp_path / "image.tar.gz"
    raw = b"portable archive payload" * 8
    with gzip.open(package, "wb") as stream:
        stream.write(raw)
    data = package.read_bytes()
    if damage == "invalid_header":
        data = b"not-a-gzip-stream"
    elif damage == "corrupt_crc":
        data = data[:-8] + bytes([data[-8] ^ 0x01]) + data[-7:]
    else:
        data = data[:-4]
    package.write_bytes(data)
    receipt = tmp_path / "identity.json"
    receipt.write_text(json.dumps({"archive_sha256": digest(raw)}), encoding="utf-8")
    with pytest.raises(ValueError, match="valid gzip archive"):
        verify_packaged_image(package, receipt)


@pytest.mark.parametrize("invalid_digest", [
    "sha256:" + "A" * 64,
    "sha256:" + "g" * 64,
    "sha256:" + "a" * 63,
    "sha512:" + "a" * 64,
])
def test_invalid_archive_digest_receipt_is_rejected(tmp_path, invalid_digest):
    package = tmp_path / "image.tar.gz"
    with gzip.open(package, "wb") as stream:
        stream.write(b"archive")
    receipt = tmp_path / "identity.json"
    receipt.write_text(json.dumps({"archive_sha256": invalid_digest}), encoding="utf-8")
    with pytest.raises(ValueError, match="invalid archive_sha256"):
        verify_packaged_image(package, receipt)


def test_packaged_image_rejects_aggregate_decompressed_size_over_limit(tmp_path, monkeypatch):
    raw = b"archive payload larger than the configured test budget"
    package = tmp_path / "image.tar.gz"
    with gzip.open(package, "wb") as stream:
        stream.write(raw)
    receipt = tmp_path / "identity.json"
    receipt.write_text(json.dumps({"archive_sha256": digest(raw)}), encoding="utf-8")
    monkeypatch.setattr(packaged_image, "MAX_ARCHIVE_BYTES", 4)
    with pytest.raises(ValueError, match="expanded archive exceeds safety limit"):
        verify_packaged_image(package, receipt)
