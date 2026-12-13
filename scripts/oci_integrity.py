"""Verify the exact OCI manifest, compressed layers and rootfs diff IDs in Docker save."""

from __future__ import annotations

import hashlib
import re
import tarfile
import zlib

try:
    import zstandard
except ImportError:  # zstd is an optional verifier dependency
    zstandard = None

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

from pathlib import PurePosixPath

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_MANIFEST_BYTES = 1_048_576
MAX_LAYER_COUNT = 128
MAX_LAYER_BYTES = 1 << 30
MAX_ZSTD_WINDOW_BYTES = 128 * 1024 * 1024
MAX_EXPANDED_BYTES = 1 << 32
MAX_ARCHIVE_BYTES = 8 << 30
MAX_TOTAL_COMPRESSED_BYTES = 4 << 30
MAX_TOTAL_EXPANDED_BYTES = 8 << 30
COMPRESSED = {
    "application/vnd.docker.image.rootfs.diff.tar.gzip",
    "application/vnd.oci.image.layer.v1.tar+gzip",
}
UNCOMPRESSED = {
    "application/vnd.docker.image.rootfs.diff.tar",
    "application/vnd.oci.image.layer.v1.tar",
}
ZSTD_COMPRESSED = {
    "application/vnd.docker.image.rootfs.diff.tar.zstd",
    "application/vnd.oci.image.layer.v1.tar+zstd",
}


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not DIGEST.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def _read_member(archive: tarfile.TarFile, name: str, limit: int) -> bytes:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("unsafe OCI archive member")
    try:
        member = archive.getmember(name)
    except KeyError as exc:
        raise ValueError(f"missing OCI archive member: {name}") from exc
    if not member.isfile() or not 0 < member.size <= limit:
        raise ValueError("invalid OCI archive member")
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError("unreadable OCI archive member")
    with stream:
        content = stream.read(limit + 1)
    if len(content) != member.size:
        raise ValueError("incomplete OCI archive member")
    return content


class _HashingReader:
    """Hash bytes consumed by a streaming decompressor."""

    def __init__(self, source, digest) -> None:
        self.source = source
        self.digest = digest
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        data = self.source.read(size)
        if data:
            self.digest.update(data)
            self.bytes_read += len(data)
        return data


def verify_oci_archive(
    archive: tarfile.TarFile, entry: dict, config_raw: bytes
) -> tuple[str, int]:
    """Return the verified canonical OCI manifest digest and layer count.

    The scanner can synthesise a different manifest; never use that as the
    deployable image identity. All compressed blobs and uncompressed diff IDs
    are checked against the archive's own OCI manifest and image config.
    """
    index = strict_json_loads(_read_member(archive, "index.json", MAX_MANIFEST_BYTES))
    descriptors = index.get("manifests")
    if (
        index.get("schemaVersion") != 2
        or not isinstance(descriptors, list)
        or len(descriptors) != 1
        or not isinstance(descriptors[0], dict)
    ):
        raise ValueError("OCI index must contain exactly one image descriptor")
    descriptor = descriptors[0]
    allowed_manifests = {
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    }
    if descriptor.get("mediaType") not in (None, *allowed_manifests):
        raise ValueError("unsupported OCI index image descriptor media type")
    platform = descriptor.get("platform")
    if platform is not None and (
        not isinstance(platform, dict)
        or platform.get("os") != "linux"
        or platform.get("architecture") != "amd64"
    ):
        raise ValueError("OCI index platform does not match linux/amd64")
    canonical_digest = _digest(descriptor.get("digest"), "OCI image manifest")
    manifest_raw = _read_member(
        archive, "blobs/sha256/" + canonical_digest.split(":", 1)[1],
        MAX_MANIFEST_BYTES,
    )
    if (
        descriptor.get("size") != len(manifest_raw)
        or "sha256:" + hashlib.sha256(manifest_raw).hexdigest() != canonical_digest
    ):
        raise ValueError("OCI index manifest descriptor does not match blob bytes")
    manifest = strict_json_loads(manifest_raw)
    if (
        not isinstance(manifest, dict)
        or manifest.get("schemaVersion") != 2
        or manifest.get("mediaType") not in (None, *allowed_manifests)
    ):
        raise ValueError("unsupported OCI image manifest schema or media type")
    config_digest = "sha256:" + hashlib.sha256(config_raw).hexdigest()
    manifest_config = manifest.get("config")
    allowed_configs = {
        "application/vnd.oci.image.config.v1+json",
        "application/vnd.docker.container.image.v1+json",
    }
    if (
        not isinstance(manifest_config, dict)
        or manifest_config.get("mediaType") not in (None, *allowed_configs)
        or manifest_config.get("digest") != config_digest
        or manifest_config.get("size") != len(config_raw)
    ):
        raise ValueError("OCI image manifest does not reference archive config")
    config = strict_json_loads(config_raw)
    if (
        not isinstance(config, dict)
        or config.get("os") != "linux"
        or config.get("architecture") != "amd64"
    ):
        raise ValueError("OCI image config platform does not match linux/amd64")
    rootfs = config.get("rootfs")
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    layers = manifest.get("layers")
    archive_layers = entry.get("Layers")
    if (
        not isinstance(rootfs, dict)
        or rootfs.get("type") != "layers"
        or not isinstance(diff_ids, list)
        or not isinstance(layers, list)
        or not isinstance(archive_layers, list)
        or len(layers) != len(diff_ids)
        or len(layers) != len(archive_layers)
        or len(layers) > MAX_LAYER_COUNT
    ):
        raise ValueError("OCI image layer count does not match rootfs diff IDs")
    total_compressed_size = 0
    total_expanded_size = 0
    for idx, (layer, archive_name, diff_id) in enumerate(
        zip(layers, archive_layers, diff_ids)
    ):
        if not isinstance(layer, dict):
            raise ValueError("invalid OCI layer descriptor")
        layer_digest = _digest(layer.get("digest"), f"layer {idx} digest")
        path = "blobs/sha256/" + layer_digest.split(":", 1)[1]
        if archive_name != path or _digest(diff_id, "rootfs diff ID") != diff_id:
            raise ValueError("OCI layer and rootfs descriptor disagreement")
        media_type = layer.get("mediaType")
        if media_type not in COMPRESSED | UNCOMPRESSED | ZSTD_COMPRESSED:
            raise ValueError("unsupported OCI layer media type")
        try:
            member = archive.getmember(path)
        except KeyError as exc:
            raise ValueError("missing OCI image layer") from exc
        if (
            not member.isfile()
            or type(layer.get("size")) is not int
            or layer["size"] != member.size
            or not 0 < member.size <= MAX_LAYER_BYTES
        ):
            raise ValueError("OCI image layer size mismatch")
        total_compressed_size += member.size
        if total_compressed_size > MAX_TOTAL_COMPRESSED_BYTES:
            raise ValueError("aggregate compressed OCI layers exceed safety limit")
        content_hash = hashlib.sha256()
        expanded_hash = hashlib.sha256()
        expanded_size = 0
        if media_type in ZSTD_COMPRESSED:
            if zstandard is None:
                raise ValueError("zstandard decoder is unavailable")
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("unreadable OCI image layer")
            with stream:
                # Inspect the frame header before decoding so even bindings with
                # different max_window_size units cannot allocate an oversized window.
                try:
                    frame_header = stream.read(18)
                    frame_parameters = zstandard.get_frame_parameters(frame_header)
                except zstandard.ZstdError as exc:
                    raise ValueError("invalid OCI zstd frame header") from exc
                if frame_parameters.window_size > MAX_ZSTD_WINDOW_BYTES:
                    raise ValueError("OCI zstd frame window exceeds safety limit")
                stream.seek(0)
                hashed_stream = _HashingReader(stream, content_hash)
                try:
                    decompressor = zstandard.ZstdDecompressor(
                        max_window_size=MAX_ZSTD_WINDOW_BYTES
                    )
                    with decompressor.stream_reader(
                        hashed_stream,
                        read_size=1_048_576,
                        read_across_frames=True,
                        closefd=False,
                    ) as decoded:
                        while data := decoded.read(1_048_576):
                            expanded_size += len(data)
                            total_expanded_size += len(data)
                            if expanded_size > MAX_EXPANDED_BYTES:
                                raise ValueError("expanded OCI layer exceeds safety limit")
                            if total_expanded_size > MAX_TOTAL_EXPANDED_BYTES:
                                raise ValueError("aggregate expanded OCI layers exceed safety limit")
                            expanded_hash.update(data)
                except zstandard.ZstdError as exc:
                    raise ValueError("invalid compressed OCI zstd layer") from exc
            if hashed_stream.bytes_read != member.size:
                raise ValueError("incomplete or ambiguous OCI zstd frame")
            decoder = None
        else:
            decoder = (
                zlib.decompressobj(16 + zlib.MAX_WBITS)
                if media_type in COMPRESSED else None
            )
            stream = archive.extractfile(member)
            if stream is None:
                raise ValueError("unreadable OCI image layer")
            with stream:
                while block := stream.read(1_048_576):
                    content_hash.update(block)
                    if decoder is None:
                        data = block
                    else:
                        try:
                            output_limit = min(
                                MAX_EXPANDED_BYTES - expanded_size + 1,
                                MAX_TOTAL_EXPANDED_BYTES - total_expanded_size + 1,
                            )
                            data = decoder.decompress(block, output_limit)
                        except zlib.error as exc:
                            raise ValueError("invalid compressed OCI layer") from exc
                    expanded_size += len(data)
                    total_expanded_size += len(data)
                    if expanded_size > MAX_EXPANDED_BYTES:
                        raise ValueError("expanded OCI layer exceeds safety limit")
                    if total_expanded_size > MAX_TOTAL_EXPANDED_BYTES:
                        raise ValueError("aggregate expanded OCI layers exceed safety limit")
                    if decoder is not None and decoder.unconsumed_tail:
                        raise ValueError("OCI gzip output exceeds aggregate safety limit")
                    expanded_hash.update(data)
            if decoder is not None:
                try:
                    trailer = decoder.flush()
                except zlib.error as exc:
                    raise ValueError("invalid OCI layer gzip trailer") from exc
                expanded_size += len(trailer)
                total_expanded_size += len(trailer)
                if (
                    expanded_size > MAX_EXPANDED_BYTES
                    or total_expanded_size > MAX_TOTAL_EXPANDED_BYTES
                    or not decoder.eof
                    or decoder.unused_data
                    or decoder.unconsumed_tail
                ):
                    raise ValueError("incomplete or ambiguous OCI gzip member")
                expanded_hash.update(trailer)
        if "sha256:" + content_hash.hexdigest() != layer_digest:
            raise ValueError("OCI image compressed layer digest mismatch")
        if "sha256:" + expanded_hash.hexdigest() != diff_id:
            raise ValueError("OCI rootfs uncompressed diff ID mismatch")
    return canonical_digest, len(layers)
