import base64
import hashlib
import io
import json
import tarfile

import pytest

import scripts.image_identity as image_identity
from scripts.image_identity import archive_identity, identity
from scripts.strict_json import loads as strict_json_loads

REF = "rag-candidate:test"
CONFIG_BYTES = json.dumps(
    {"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}},
    separators=(",", ":"),
).encode()
CONFIG = "sha256:" + hashlib.sha256(CONFIG_BYTES).hexdigest()
OCI_MANIFEST_BYTES = json.dumps(
    {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json", "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": CONFIG, "size": len(CONFIG_BYTES)}, "layers": []},
    separators=(",", ":"),
).encode()
BUILD_MANIFEST = "sha256:" + hashlib.sha256(OCI_MANIFEST_BYTES).hexdigest()


def build():
    return {
        "containerimage.config.digest": CONFIG,
        "containerimage.digest": BUILD_MANIFEST,
        "containerimage.descriptor": {
            "digest": BUILD_MANIFEST,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "annotations": {"config.digest": CONFIG},
        },
    }


def report():
    raw = json.dumps(
        {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json", "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": CONFIG, "size": len(CONFIG_BYTES)}, "layers": [], "annotations": {"org.opencontainers.image.ref.name": "scanner"}},
        separators=(",", ":"),
    ).encode()
    manifest = "sha256:" + hashlib.sha256(raw).hexdigest()
    return {
        "source": {
            "type": "image",
            "target": {
                "userInput": REF,
                "imageID": CONFIG,
                "manifestDigest": manifest,
                "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "manifest": base64.b64encode(raw).decode(),
            },
        },
        "descriptor": {
            "name": "grype",
            "version": "0.110.0",
            "timestamp": "2026-11-25T10:00:00Z",
        },
    }


def write_member(archive, name, payload):
    info = tarfile.TarInfo(name)
    info.size = len(payload)
    archive.addfile(info, io.BytesIO(payload))


def docker_archive(tmp_path, *, ref=REF, config_bytes=CONFIG_BYTES):
    path = tmp_path / "image.tar"
    config_hex = hashlib.sha256(config_bytes).hexdigest()
    config_name = config_hex + ".json"
    manifest = json.dumps(
        [{"Config": config_name, "RepoTags": [ref], "Layers": []}],
        separators=(",", ":"),
    ).encode()
    index = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": BUILD_MANIFEST, "size": len(OCI_MANIFEST_BYTES)}],
    }, separators=(",", ":")).encode()
    with tarfile.open(path, "w") as archive:
        write_member(archive, "manifest.json", manifest)
        write_member(archive, config_name, config_bytes)
        write_member(archive, "index.json", index)
        write_member(archive, "blobs/sha256/" + BUILD_MANIFEST[7:], OCI_MANIFEST_BYTES)
    return path


def test_archive_hashes_config_bytes_and_selects_exact_tag(tmp_path):
    path = docker_archive(tmp_path)
    receipt = archive_identity(path, REF)
    assert receipt["config_digest"] == CONFIG
    assert receipt["config_member"] == CONFIG.split(":", 1)[1] + ".json"
    assert receipt["archive_sha256"].startswith("sha256:")


def test_links_archive_config_to_validated_scanner_manifest(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    receipt = identity(build(), report(), REF, archive)
    assert receipt["config_digest"] == CONFIG
    assert receipt["buildx_config_digest"] == CONFIG
    assert receipt["buildx_manifest_digest"] == BUILD_MANIFEST
    assert receipt["buildx_metadata_status"] == "verified"
    assert receipt["buildx_metadata_missing_fields"] == []
    assert receipt["manifest_digest"] == BUILD_MANIFEST
    assert receipt["scanner_manifest_digest"] == report()["source"]["target"]["manifestDigest"]
    assert receipt["scanner_manifest_digest"] != receipt["manifest_digest"]
    assert receipt["verified_layer_count"] == 0
    assert receipt["product_id"].endswith(receipt["manifest_digest"].split(":", 1)[1])
    assert receipt["archive_sha256"] == archive["archive_sha256"]


@pytest.mark.parametrize("case", ["config", "manifest_bytes", "reference", "descriptor"])
def test_identity_mismatch_fails_closed(tmp_path, case):
    metadata, scan = build(), report()
    archive = archive_identity(docker_archive(tmp_path), REF)
    if case == "config":
        metadata["containerimage.config.digest"] = "sha256:" + "c" * 64
        metadata["containerimage.descriptor"]["annotations"]["config.digest"] = metadata[
            "containerimage.config.digest"
        ]
    elif case == "manifest_bytes":
        scan["source"]["target"]["manifest"] = base64.b64encode(b"{}").decode()
    elif case == "reference":
        scan["source"]["target"]["userInput"] = "other:image"
    else:
        scan["descriptor"]["name"] = "not-grype"
    with pytest.raises(ValueError):
        identity(metadata, scan, REF, archive)



def _replace_scanner_manifest(scan, manifest):
    raw = json.dumps(manifest, separators=(",", ":")).encode()
    target = scan["source"]["target"]
    target["manifest"] = base64.b64encode(raw).decode()
    target["manifestDigest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    target["mediaType"] = manifest["mediaType"]


def test_scanner_layer_is_bound_to_rootfs_diff_id_across_compression_reencoding(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    archive_diff_id = "sha256:" + "1" * 64
    archive_blob_digest = "sha256:" + "2" * 64
    archive["rootfs_diff_ids"] = [archive_diff_id]
    archive["manifest_layers"] = [{
        "digest": archive_blob_digest,
        "size": 123,
        "mediaType": "application/vnd.docker.image.rootfs.diff.tar.zstd",
    }]
    archive["verified_layer_count"] = 1
    scan = report()
    manifest = json.loads(base64.b64decode(scan["source"]["target"]["manifest"]))
    manifest["layers"] = [{
        "digest": archive_diff_id,
        "size": 123,
        "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }]
    _replace_scanner_manifest(scan, manifest)

    receipt = identity(build(), scan, REF, archive)
    assert receipt["verified_layer_count"] == 1
    assert receipt["rootfs_diff_ids"] == [archive_diff_id]
    assert receipt["scanner_manifest_digest"] != receipt["manifest_digest"]


def test_scanner_layer_digest_must_match_ordered_rootfs_diff_id(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    archive["rootfs_diff_ids"] = ["sha256:" + "1" * 64]
    archive["manifest_layers"] = [{
        "digest": "sha256:" + "2" * 64,
        "size": 123,
        "mediaType": "application/vnd.docker.image.rootfs.diff.tar.zstd",
    }]
    archive["verified_layer_count"] = 1
    scan = report()
    manifest = json.loads(base64.b64decode(scan["source"]["target"]["manifest"]))
    manifest["layers"] = [{
        "digest": "sha256:" + "3" * 64,
        "size": 123,
        "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
    }]
    _replace_scanner_manifest(scan, manifest)

    with pytest.raises(ValueError, match="does not match the corresponding archive rootfs diff ID"):
        identity(build(), scan, REF, archive)


@pytest.mark.parametrize("mutation", [
    "schema", "media_type", "config_media_type", "config_size",
    "layer_count", "layer_digest", "layer_size", "layer_media_type",
])
def test_scanner_manifest_structural_drift_fails_closed(tmp_path, mutation):
    archive = archive_identity(docker_archive(tmp_path), REF)
    layer_media = "application/vnd.docker.image.rootfs.diff.tar.gzip"
    archive["rootfs_diff_ids"] = ["sha256:" + "1" * 64]
    archive["manifest_layers"] = [{
        "digest": "sha256:" + "2" * 64, "size": 123, "mediaType": layer_media,
    }]
    archive["verified_layer_count"] = 1
    scan = report()
    manifest = json.loads(base64.b64decode(scan["source"]["target"]["manifest"]))
    manifest["layers"] = [{
        "digest": archive["rootfs_diff_ids"][0], "size": 123, "mediaType": layer_media,
    }]
    if mutation == "schema":
        manifest["schemaVersion"] = 1
    elif mutation == "media_type":
        manifest["mediaType"] = "application/unknown"
    elif mutation == "config_media_type":
        manifest["config"]["mediaType"] = "application/unknown"
    elif mutation == "config_size":
        manifest["config"]["size"] += 1
    elif mutation == "layer_count":
        manifest["layers"] = []
    elif mutation == "layer_digest":
        manifest["layers"][0]["digest"] = "not-a-digest"
    elif mutation == "layer_size":
        manifest["layers"][0]["size"] = 0
    elif mutation == "layer_media_type":
        manifest["layers"][0]["mediaType"] = "application/unknown"
    _replace_scanner_manifest(scan, manifest)
    with pytest.raises(ValueError):
        identity(build(), scan, REF, archive)

def test_missing_buildx_digest_fields_are_allowed_when_archive_and_grype_agree(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    receipt = identity({}, report(), REF, archive)
    assert receipt["config_digest"] == CONFIG
    assert receipt["buildx_config_digest"] is None
    assert receipt["buildx_manifest_digest"] is None
    assert receipt["buildx_metadata_status"] == "unavailable"
    assert receipt["buildx_descriptor_digest"] is None
    assert receipt["buildx_metadata_missing_fields"] == [
        "containerimage.config.digest", "containerimage.digest"
    ]


def test_partial_buildx_metadata_is_explicitly_recorded(tmp_path):
    metadata = {"containerimage.config.digest": CONFIG}
    archive = archive_identity(docker_archive(tmp_path), REF)
    receipt = identity(metadata, report(), REF, archive)
    assert receipt["buildx_metadata_status"] == "partial"
    assert receipt["buildx_metadata_missing_fields"] == ["containerimage.digest"]
    assert receipt["buildx_config_digest"] == CONFIG
    assert receipt["buildx_manifest_digest"] is None


def test_archive_tag_mismatch_rejected(tmp_path):
    path = docker_archive(tmp_path, ref="other:image")
    with pytest.raises(ValueError, match="expected image"):
        archive_identity(path, REF)


def test_archive_config_filename_and_bytes_must_agree(tmp_path):
    path = tmp_path / "image.tar"
    wrong_name = "d" * 64 + ".json"
    manifest = json.dumps(
        [{"Config": wrong_name, "RepoTags": [REF], "Layers": []}],
        separators=(",", ":"),
    ).encode()
    with tarfile.open(path, "w") as archive:
        write_member(archive, "manifest.json", manifest)
        write_member(archive, wrong_name, CONFIG_BYTES)
    with pytest.raises(ValueError, match="filename and bytes disagree"):
        archive_identity(path, REF)


def test_unsafe_archive_member_rejected(tmp_path):
    path = tmp_path / "image.tar"
    manifest = json.dumps(
        [{"Config": "../config.json", "RepoTags": [REF], "Layers": []}],
        separators=(",", ":"),
    ).encode()
    with tarfile.open(path, "w") as archive:
        write_member(archive, "manifest.json", manifest)
        write_member(archive, "config.json", CONFIG_BYTES)
    with pytest.raises(ValueError, match="unsafe"):
        archive_identity(path, REF)

def test_buildx_manifest_must_match_actual_archive_manifest(tmp_path):
    metadata = build()
    metadata["containerimage.digest"] = "sha256:" + "a" * 64
    metadata["containerimage.descriptor"]["digest"] = metadata["containerimage.digest"]
    with pytest.raises(ValueError, match="Buildx manifest differs"):
        identity(metadata, report(), REF, archive_identity(docker_archive(tmp_path), REF))


def test_descriptor_digest_is_checked_when_top_level_buildx_digest_is_missing(tmp_path):
    metadata = {
        "containerimage.descriptor": {
            "digest": "sha256:" + "a" * 64,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
        }
    }
    archive = archive_identity(docker_archive(tmp_path), REF)
    with pytest.raises(ValueError, match="descriptor differs from archived OCI manifest"):
        identity(metadata, report(), REF, archive)


def test_matching_descriptor_digest_is_retained_as_partial_buildx_evidence(tmp_path):
    metadata = {
        "containerimage.descriptor": {
            "digest": BUILD_MANIFEST,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
        }
    }
    archive = archive_identity(docker_archive(tmp_path), REF)
    receipt = identity(metadata, report(), REF, archive)
    assert receipt["manifest_digest"] == BUILD_MANIFEST
    assert receipt["buildx_metadata_status"] == "unavailable"
    assert receipt["buildx_descriptor_digest"] == BUILD_MANIFEST



def test_strict_json_rejects_duplicate_keys_at_every_object_depth():
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        strict_json_loads('{"containerimage.digest":"sha256:' + "a" * 64 + '","containerimage.digest":"sha256:' + "b" * 64 + '"}')
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        strict_json_loads('{"descriptor":{"digest":"one","digest":"two"}}')


def test_archive_manifest_duplicate_keys_are_rejected(tmp_path):
    path = tmp_path / "duplicate-manifest.tar"
    config_name = hashlib.sha256(CONFIG_BYTES).hexdigest() + ".json"
    manifest = (
        '[{"Config":"' + config_name + '","RepoTags":["' + REF +
        '"],"RepoTags":["' + REF + '"],"Layers":[]}]'
    ).encode()
    index = json.dumps({
        "schemaVersion": 2,
        "manifests": [{"digest": BUILD_MANIFEST, "size": len(OCI_MANIFEST_BYTES)}],
    }, separators=(",", ":")).encode()
    with tarfile.open(path, "w") as archive:
        write_member(archive, "manifest.json", manifest)
        write_member(archive, config_name, CONFIG_BYTES)
        write_member(archive, "index.json", index)
        write_member(archive, "blobs/sha256/" + BUILD_MANIFEST[7:], OCI_MANIFEST_BYTES)
    with pytest.raises(ValueError, match="invalid Docker archive manifest"):
        archive_identity(path, REF)



def test_archive_inspection_uses_the_same_private_snapshot_that_was_hashed(tmp_path, monkeypatch):
    path = docker_archive(tmp_path)
    original_bytes = path.read_bytes()
    original_open = tarfile.open
    observed = {}

    def mutate_source_before_snapshot_inspection(*args, **kwargs):
        observed["fileobj"] = kwargs.get("fileobj")
        path.write_bytes(b"replacement archive after source snapshot")
        return original_open(*args, **kwargs)

    monkeypatch.setattr(tarfile, "open", mutate_source_before_snapshot_inspection)
    receipt = archive_identity(path, REF)

    assert observed["fileobj"] is not None
    assert receipt["archive_sha256"] == "sha256:" + hashlib.sha256(original_bytes).hexdigest()
    assert receipt["config_digest"] == CONFIG


def test_archive_identity_enforces_total_archive_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(image_identity, "MAX_ARCHIVE_BYTES", 1)
    with pytest.raises(ValueError, match="total size safety limit"):
        archive_identity(docker_archive(tmp_path), REF)



def test_identity_binds_grype_archive_source_to_expected_image_config(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    scan = report()
    scan["source"]["target"]["userInput"] = "evaluation/image.tar"

    receipt = identity(
        build(),
        scan,
        REF,
        archive,
        scanner_reference="evaluation/image.tar",
    )

    assert receipt["image_reference"] == REF
    assert receipt["scanner_image_reference"] == "evaluation/image.tar"
    assert receipt["config_digest"] == CONFIG


def test_identity_rejects_unexpected_archive_scanner_reference(tmp_path):
    archive = archive_identity(docker_archive(tmp_path), REF)
    scan = report()
    scan["source"]["target"]["userInput"] = "other.tar"

    with pytest.raises(ValueError, match="unexpected image reference"):
        identity(
            build(),
            scan,
            REF,
            archive,
            scanner_reference="evaluation/image.tar",
        )
