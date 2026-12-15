"""Verify Buildx, a Docker archive and Grype describe one immutable image.

The Docker archive is the portable artifact boundary. Its config bytes are
hashed directly; Grype's embedded manifest bytes are hashed independently and
must reference that exact config digest. Buildx metadata is cross-checked when
the exporter exposes digest fields, but is never assumed to do so.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import tarfile
import tempfile

if __package__:
    from .oci_integrity import MAX_ARCHIVE_BYTES, verify_oci_archive
    from .strict_json import loads as strict_json_loads
else:
    from oci_integrity import MAX_ARCHIVE_BYTES, verify_oci_archive
    from strict_json import loads as strict_json_loads
from pathlib import Path, PurePosixPath

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
REPOSITORY = "milos-plavsic/enterprise-rag-system"
MAX_MANIFEST_BYTES = 1_048_576
MAX_CONFIG_BYTES = 16_777_216


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def _optional_digest(value: object, field: str) -> str | None:
    if value is None:
        return None
    return _digest(value, field)


def _read_member(archive: tarfile.TarFile, name: str, maximum: int) -> bytes:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe Docker archive member path")
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ValueError(f"Docker archive member missing: {name}") from exc
    if not member.isfile() or member.size < 1 or member.size > maximum:
        raise ValueError(f"invalid Docker archive member: {name}")
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"cannot read Docker archive member: {name}")
    data = stream.read(maximum + 1)
    if len(data) != member.size or len(data) > maximum:
        raise ValueError(f"invalid Docker archive member size: {name}")
    return data


def archive_identity(path: Path, expected_ref: str) -> dict:
    # Hash and inspect one private snapshot. Reopening the source path after
    # hashing would permit a replacement between the two operations.
    archive_hash = hashlib.sha256()
    try:
        with path.open("rb") as source, tempfile.TemporaryFile(mode="w+b") as snapshot:
            archive_size = 0
            for block in iter(lambda: source.read(1024 * 1024), b""):
                archive_size += len(block)
                if archive_size > MAX_ARCHIVE_BYTES:
                    raise ValueError("Docker archive exceeds total size safety limit")
                archive_hash.update(block)
                snapshot.write(block)
            snapshot.flush()
            snapshot.seek(0)
            try:
                archive = tarfile.open(fileobj=snapshot, mode="r:")
            except (tarfile.TarError, OSError) as exc:
                raise ValueError("invalid Docker image archive") from exc
            with archive:
                member_names = [member.name for member in archive.getmembers()]
                if len(member_names) != len(set(member_names)):
                    raise ValueError("duplicate Docker archive member names")
                manifest_raw = _read_member(archive, "manifest.json", MAX_MANIFEST_BYTES)
                try:
                    entries = strict_json_loads(manifest_raw)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise ValueError("invalid Docker archive manifest") from exc
                if not isinstance(entries, list):
                    raise ValueError("invalid Docker archive manifest")
                matches = [
                    entry for entry in entries
                    if isinstance(entry, dict)
                    and expected_ref in (entry.get("RepoTags") or [])
                ]
                if len(matches) != 1:
                    raise ValueError("Docker archive does not contain exactly the expected image")
                config_name = matches[0].get("Config")
                if not isinstance(config_name, str):
                    raise ValueError("Docker archive config missing")
                config_raw = _read_member(archive, config_name, MAX_CONFIG_BYTES)
                config_digest = "sha256:" + hashlib.sha256(config_raw).hexdigest()
                basename = PurePosixPath(config_name).name
                if basename.endswith(".json"):
                    basename = basename[:-5]
                if HEX.fullmatch(basename) and config_digest != "sha256:" + basename:
                    raise ValueError("Docker archive config filename and bytes disagree")
                try:
                    config = strict_json_loads(config_raw)
                except (json.JSONDecodeError, ValueError) as exc:
                    raise ValueError("invalid Docker image config JSON") from exc
                if not isinstance(config, dict) or "rootfs" not in config:
                    raise ValueError("Docker image config incomplete")
                canonical_manifest, verified_layer_count = verify_oci_archive(
                    archive, matches[0], config_raw
                )
                canonical_manifest_raw = _read_member(
                    archive,
                    "blobs/sha256/" + canonical_manifest.split(":", 1)[1],
                    MAX_MANIFEST_BYTES,
                )
                canonical_manifest_data = strict_json_loads(canonical_manifest_raw)
                if not isinstance(canonical_manifest_data, dict):
                    raise ValueError("invalid archived OCI manifest structure")
                archived_layers = canonical_manifest_data.get("layers")
                archived_config = canonical_manifest_data.get("config")
                if not isinstance(archived_layers, list) or not isinstance(archived_config, dict):
                    raise ValueError("archived OCI manifest descriptors are incomplete")
                manifest_layers = []
                for index, layer in enumerate(archived_layers):
                    if not isinstance(layer, dict):
                        raise ValueError(f"invalid archived OCI layer descriptor {index}")
                    layer_digest = _digest(layer.get("digest"), f"archived layer {index} digest")
                    layer_size = layer.get("size")
                    layer_media_type = layer.get("mediaType")
                    if type(layer_size) is not int or layer_size <= 0:
                        raise ValueError(f"invalid archived OCI layer {index} size")
                    if not isinstance(layer_media_type, str) or not layer_media_type:
                        raise ValueError(f"invalid archived OCI layer {index} media type")
                    manifest_layers.append({
                        "digest": layer_digest,
                        "size": layer_size,
                        "mediaType": layer_media_type,
                    })
                config_media_type = archived_config.get("mediaType")
                manifest_media_type = canonical_manifest_data.get("mediaType")
                rootfs = config.get("rootfs")
                rootfs_diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
                if (
                    not isinstance(rootfs_diff_ids, list)
                    or len(rootfs_diff_ids) != verified_layer_count
                ):
                    raise ValueError("archive rootfs diff IDs do not match verified OCI layers")
                rootfs_diff_ids = [
                    _digest(value, f"archive rootfs diff ID {index}")
                    for index, value in enumerate(rootfs_diff_ids)
                ]
    except OSError as exc:
        raise ValueError("cannot read Docker image archive") from exc

    return {
        "archive_sha256": "sha256:" + archive_hash.hexdigest(),
        "config_digest": config_digest,
        "config_member": config_name,
        "manifest_digest": canonical_manifest,
        "verified_layer_count": verified_layer_count,
        "config_size": len(config_raw),
        "config_media_type": config_media_type,
        "manifest_media_type": manifest_media_type,
        "manifest_layers": manifest_layers,
        "rootfs_diff_ids": rootfs_diff_ids,
    }


def identity(
    build: dict,
    report: dict,
    expected_ref: str,
    archive_receipt: dict,
    scanner_reference: str | None = None,
) -> dict:
    config = _digest(archive_receipt.get("config_digest"), "archive config digest")
    archive_sha256 = _digest(archive_receipt.get("archive_sha256"), "archive digest")
    canonical_manifest = _digest(
        archive_receipt.get("manifest_digest"), "archived OCI image manifest"
    )

    build_config = _optional_digest(
        build.get("containerimage.config.digest"), "Buildx config digest")
    if build_config is not None and build_config != config:
        raise ValueError("Buildx and archive config digests differ")

    build_manifest = _optional_digest(
        build.get("containerimage.digest"), "Buildx manifest digest")
    if build_manifest is not None and build_manifest != canonical_manifest:
        raise ValueError("Buildx manifest differs from archived OCI manifest")
    descriptor = build.get("containerimage.descriptor")
    if descriptor is not None:
        if not isinstance(descriptor, dict):
            raise ValueError("invalid Buildx descriptor")
        descriptor_digest = _optional_digest(
            descriptor.get("digest"), "Buildx descriptor digest")
        if descriptor_digest is not None and descriptor_digest != canonical_manifest:
            raise ValueError("Buildx descriptor differs from archived OCI manifest")
        annotations = descriptor.get("annotations")
        if annotations is not None and not isinstance(annotations, dict):
            raise ValueError("invalid Buildx descriptor annotations")
        annotated_config = (annotations or {}).get("config.digest")
        if annotated_config is not None and _digest(
                annotated_config, "Buildx annotated config digest") != config:
            raise ValueError("Buildx descriptor and archive config digests differ")

    source = report.get("source")
    if not isinstance(source, dict) or source.get("type") != "image":
        raise ValueError("Grype source is not an image")
    target = source.get("target")
    expected_scanner_reference = scanner_reference or expected_ref
    if not isinstance(target, dict) or target.get("userInput") != expected_scanner_reference:
        raise ValueError("Grype scanned an unexpected image reference")
    grype_config = _digest(target.get("imageID"), "Grype config digest")
    scanner_manifest_digest = _digest(
        target.get("manifestDigest"), "Grype reconstructed manifest digest"
    )
    if grype_config != config:
        raise ValueError("Docker archive and Grype config digests differ")

    encoded = target.get("manifest")
    if not isinstance(encoded, str):
        raise ValueError("Grype manifest bytes missing")
    try:
        manifest_bytes = base64.b64decode(encoded, validate=True)
        manifest = strict_json_loads(manifest_bytes)
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError("invalid Grype manifest payload") from exc
    actual_manifest = "sha256:" + hashlib.sha256(manifest_bytes).hexdigest()
    if actual_manifest != scanner_manifest_digest:
        raise ValueError("Grype manifest digest does not match embedded manifest bytes")
    if not isinstance(manifest, dict) or type(manifest.get("schemaVersion")) is not int or manifest["schemaVersion"] != 2:
        raise ValueError("invalid Grype image manifest schema")
    allowed_manifest_types = {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
    scanner_media_type = manifest.get("mediaType")
    if scanner_media_type not in allowed_manifest_types:
        raise ValueError("unsupported Grype image manifest media type")
    archived_media_type = archive_receipt.get("manifest_media_type")
    if archived_media_type is not None and scanner_media_type != archived_media_type:
        raise ValueError("Grype and archive manifest media types differ")

    scanner_config = manifest.get("config")
    if not isinstance(scanner_config, dict):
        raise ValueError("Grype image config descriptor missing")
    allowed_config_types = {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
    scanner_config_media_type = scanner_config.get("mediaType")
    if scanner_config_media_type not in allowed_config_types:
        raise ValueError("unsupported Grype image config media type")
    archived_config_media_type = archive_receipt.get("config_media_type")
    if archived_config_media_type is not None and scanner_config_media_type != archived_config_media_type:
        raise ValueError("Grype and archive config media types differ")
    if _digest(scanner_config.get("digest"), "Grype config descriptor digest") != config:
        raise ValueError("Grype manifest does not reference the archive config digest")
    scanner_config_size = scanner_config.get("size")
    if type(scanner_config_size) is not int or scanner_config_size <= 0:
        raise ValueError("invalid Grype image config descriptor size")
    if scanner_config_size != archive_receipt.get("config_size"):
        raise ValueError("Grype and archive config descriptor sizes differ")

    scanner_layers = manifest.get("layers")
    archived_layers = archive_receipt.get("manifest_layers")
    if (
        not isinstance(scanner_layers, list)
        or not isinstance(archived_layers, list)
        or len(scanner_layers) != len(archived_layers)
        or len(scanner_layers) != archive_receipt.get("verified_layer_count")
        or len(scanner_layers) > 128
    ):
        raise ValueError("Grype and archive manifest layer counts differ")
    rootfs_diff_ids = archive_receipt.get("rootfs_diff_ids")
    if (
        not isinstance(rootfs_diff_ids, list)
        or len(rootfs_diff_ids) != len(archived_layers)
    ):
        raise ValueError("archive rootfs diff IDs do not match verified OCI layers")
    allowed_layer_types = {
        "application/vnd.oci.image.layer.v1.tar",
        "application/vnd.oci.image.layer.v1.tar+gzip",
        "application/vnd.oci.image.layer.v1.tar+zstd",
        "application/vnd.docker.image.rootfs.diff.tar",
        "application/vnd.docker.image.rootfs.diff.tar.gzip",
        "application/vnd.docker.image.rootfs.diff.tar.zstd",
    }
    for index, (scanner_layer, archive_layer, rootfs_diff_id) in enumerate(
        zip(scanner_layers, archived_layers, rootfs_diff_ids)
    ):
        if not isinstance(scanner_layer, dict) or not isinstance(archive_layer, dict):
            raise ValueError(f"invalid Grype or archive layer descriptor {index}")
        scanner_digest = _digest(scanner_layer.get("digest"), f"Grype layer {index} digest")
        expected_diff_id = _digest(rootfs_diff_id, f"archive rootfs diff ID {index}")
        if scanner_digest != expected_diff_id:
            raise ValueError(
                f"Grype layer {index} digest does not match the corresponding archive rootfs diff ID"
            )
        if type(scanner_layer.get("size")) is not int or scanner_layer["size"] <= 0:
            raise ValueError(f"invalid Grype layer {index} size")
        if scanner_layer.get("mediaType") not in allowed_layer_types:
            raise ValueError(f"unsupported Grype layer {index} media type")
        if scanner_layer["size"] != archive_layer.get("size"):
            raise ValueError(f"Grype and archive layer {index} sizes differ")
        # Grype's reconstructed manifest may describe a layer as gzip while
        # the OCI archive stores the same uncompressed layer in zstd form.
        # The scanner digest is therefore bound to the config's ordered
        # rootfs diff ID, while the archive's compressed blob digest and bytes
        # are independently verified by verify_oci_archive().
        _digest(archive_layer.get("digest"), f"archive layer {index} digest")
        if archive_layer.get("mediaType") not in allowed_layer_types:
            raise ValueError(f"unsupported archive layer {index} media type")

    if target.get("mediaType") != scanner_media_type:
        raise ValueError("Grype target and embedded manifest media types differ")

    scanner = report.get("descriptor")
    if (not isinstance(scanner, dict) or scanner.get("name") != "grype"
            or not isinstance(scanner.get("version"), str)):
        raise ValueError("Grype descriptor missing")
    timestamp = scanner.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.endswith("Z"):
        raise ValueError("Grype timestamp missing")

    manifest_hex = canonical_manifest.split(":", 1)[1]
    buildx_missing_fields = []
    if build_config is None:
        buildx_missing_fields.append("containerimage.config.digest")
    if build_manifest is None:
        buildx_missing_fields.append("containerimage.digest")
    buildx_metadata_status = (
        "verified" if not buildx_missing_fields
        else "partial" if len(buildx_missing_fields) == 1
        else "unavailable"
    )
    return {
        "schema": 1,
        "source_repository": f"https://github.com/{REPOSITORY}",
        "image_reference": expected_ref,
        "scanner_image_reference": expected_scanner_reference,
        "product_id": (
            f"https://github.com/{REPOSITORY}/container-images/sha256/{manifest_hex}"
        ),
        "archive_sha256": archive_sha256,
        "manifest_digest": canonical_manifest,
        "scanner_manifest_digest": scanner_manifest_digest,
        "verified_layer_count": archive_receipt["verified_layer_count"],
        "rootfs_diff_ids": rootfs_diff_ids,
        "config_digest": config,
        "buildx_manifest_digest": build_manifest,
        "buildx_descriptor_digest": (
            descriptor.get("digest") if isinstance(descriptor, dict) else None
        ),
        "buildx_config_digest": build_config,
        "buildx_metadata_status": buildx_metadata_status,
        "buildx_metadata_missing_fields": buildx_missing_fields,
        "buildx_media_type": (
            descriptor.get("mediaType") if isinstance(descriptor, dict) else None
        ),
        "scanner_media_type": target.get("mediaType"),
        "scanner": {
            "name": "grype",
            "version": scanner["version"],
            "timestamp": timestamp,
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_metadata", type=Path)
    parser.add_argument("grype_report", type=Path)
    parser.add_argument("image_reference")
    parser.add_argument("image_archive", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--scanner-reference",
        help="Exact Grype source reference when scanning the archived image directly.",
    )
    args = parser.parse_args()
    archive_receipt = archive_identity(args.image_archive, args.image_reference)
    receipt = identity(
        strict_json_loads(args.build_metadata.read_bytes()),
        strict_json_loads(args.grype_report.read_bytes()),
        args.image_reference,
        archive_receipt,
        args.scanner_reference,
    )
    args.output.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
