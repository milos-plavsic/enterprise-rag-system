from scripts.apply_cpython_http_client_patch import (
    EXPECTED_SOURCE_GIT_BLOB,
    NEW_BLOCK,
    OLD_BLOCK,
    git_blob_sha1,
    patch_source,
)


def test_patch_replaces_exact_conflicting_content_length_parser():
    source = ("header\n" + OLD_BLOCK + "trailer\n").encode()
    patched = patch_source(source, require_pinned_source=False)

    assert NEW_BLOCK.encode() in patched
    assert OLD_BLOCK.encode() not in patched
    assert git_blob_sha1(source) != EXPECTED_SOURCE_GIT_BLOB


def test_patch_fails_closed_when_vulnerable_block_is_missing():
    source = b"def begin(self):\n    pass\n"

    try:
        patch_source(source, require_pinned_source=False)
    except ValueError as exc:
        assert "expected exact vulnerable" in str(exc)
    else:
        raise AssertionError("patch accepted source without the vulnerable block")


def test_patch_rejects_source_that_does_not_match_pinned_cpython_blob():
    source = ("header\n" + OLD_BLOCK + "trailer\n").encode()

    try:
        patch_source(source, require_pinned_source=True)
    except ValueError as exc:
        assert "unexpected CPython" in str(exc)
    else:
        raise AssertionError("patch accepted an unpinned source blob")


def test_production_image_discards_stale_stdlib_bytecode_and_checks_loaded_patch():
    from pathlib import Path

    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")

    assert "find /opt/stdlib-patches/http -type d -name __pycache__" in dockerfile
    assert "-name '*.pyc'" in dockerfile
    assert "python -B -c" in dockerfile
    assert '"/opt/stdlib-patches/http/client.py"' in dockerfile
    assert '"get_all" in code.co_names' in dockerfile
