"""Verify a packaged gzip Docker archive against its raw archive identity receipt."""
from __future__ import annotations
import argparse
import gzip
import hashlib
from pathlib import Path
if __package__:
    from .oci_integrity import MAX_ARCHIVE_BYTES
    from .strict_json import loads as strict_json_loads
else:
    from oci_integrity import MAX_ARCHIVE_BYTES
    from strict_json import loads as strict_json_loads
DIGEST_PREFIX = "sha256:"

def verify_packaged_image(package: Path, identity_path: Path) -> str:
    identity = strict_json_loads(identity_path.read_bytes())
    if not isinstance(identity, dict):
        raise ValueError("image identity receipt must be a JSON object")
    expected = identity.get("archive_sha256")
    if (not isinstance(expected, str) or not expected.startswith(DIGEST_PREFIX)
            or len(expected) != len(DIGEST_PREFIX) + 64
            or any(char not in "0123456789abcdef" for char in expected[len(DIGEST_PREFIX):])):
        raise ValueError("image identity receipt has an invalid archive_sha256")
    actual = hashlib.sha256()
    expanded_size = 0
    try:
        with gzip.open(package, "rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                expanded_size += len(block)
                if expanded_size > MAX_ARCHIVE_BYTES:
                    raise ValueError("packaged image expanded archive exceeds safety limit")
                actual.update(block)
    except (OSError, EOFError) as exc:
        raise ValueError("packaged image is not a valid gzip archive") from exc
    digest = DIGEST_PREFIX + actual.hexdigest()
    if digest != expected:
        raise ValueError("packaged image archive digest differs from identity receipt")
    return digest

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("identity", type=Path)
    args = parser.parse_args()
    print(verify_packaged_image(args.package, args.identity))

if __name__ == "__main__":
    main()
