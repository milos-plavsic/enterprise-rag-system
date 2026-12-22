"""Backport CPython's signed fix for CVE-2026-147483 to the pinned 3.15.3 stdlib."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

UPSTREAM_COMMIT = "04a2d78c194449a288525b58f071756d183ac625"
EXPECTED_SOURCE_GIT_BLOB = "0d7300e51e41a43b941777ed1723618da3ebdf0c"

OLD_BLOCK = """        # do we have a Content-Length?
        # NOTE: RFC 2616, S4.4, #3 says we ignore this if tr_enc is "chunked"
        self.length = None
        length = self.headers.get("content-length")
        if length is not None:
            # RFC 9112, section 5.1: optional whitespace (SP / HTAB) around
            # the field value is not part of the value.
            length = length.strip(' \\t')
        if length and not self.chunked and _is_legal_content_length(length):
            self.length = int(length)
        else:
            self.length = None
"""

NEW_BLOCK = """        # do we have a Content-Length?
        lengths_csv = ",".join(self.headers.get_all("content-length", ()))
        # RFC 9112, section 5.1: optional whitespace (SP / HTAB) around
        # the field value is not part of the value.
        lengths = [v.strip(' \\t') for v in lengths_csv.split(",")]
        length = lengths.pop() if lengths else ""
        if self.chunked:
            # NOTE: RFC 2616, S4.4, #3 says we ignore this if tr_enc is "chunked"
            self.length = None
        elif not all(v == length for v in lengths):
            # RFC 9112, section 6.3: An invalid Content-Length is an
            # unrecoverable error unless it's a comma-separated list of all
            # the same value.
            raise HTTPException("got conflicting Content-Length values")
        elif _is_legal_content_length(length):
            self.length = int(length)
        else:
            self.length = None
"""


def git_blob_sha1(raw: bytes) -> str:
    header = f"blob {len(raw)}\0".encode("ascii")
    return hashlib.sha1(header + raw, usedforsecurity=False).hexdigest()


def patch_source(raw: bytes, *, require_pinned_source: bool = True) -> bytes:
    actual_blob = git_blob_sha1(raw)
    if require_pinned_source and actual_blob != EXPECTED_SOURCE_GIT_BLOB:
        raise ValueError(
            f"unexpected CPython http/client.py source blob: {actual_blob}"
        )
    try:
        source = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("CPython http/client.py is not UTF-8") from exc
    if source.count(OLD_BLOCK) != 1:
        raise ValueError("expected exact vulnerable Content-Length parser block once")
    patched = source.replace(OLD_BLOCK, NEW_BLOCK, 1).encode("utf-8")
    if patched == raw:
        raise ValueError("CPython security patch made no change")
    return patched


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    raw = args.source.read_bytes()
    patched = patch_source(raw)
    args.destination.parent.mkdir(parents=True, exist_ok=True)
    args.destination.write_bytes(patched)
    print(
        "CPython CVE-2026-147483 patch applied "
        f"from {UPSTREAM_COMMIT}; "
        f"original_blob={git_blob_sha1(raw)} "
        f"patched_sha256=sha256:{hashlib.sha256(patched).hexdigest()}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
