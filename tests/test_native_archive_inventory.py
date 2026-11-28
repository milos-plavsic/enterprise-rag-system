import io
import json
import tarfile

import pytest
from scripts.native_archive_inventory import consumer_paths, digest, observed_baseline, verify_baseline, safe_name, inventory, sensitive_openssl_imports


def fixture():
    elf = {"ssl": {"sha256": "a", "needed": ["libcrypto.so.3"], "soname": "libssl.so.3"},
           "extension": {"sha256": "b", "needed": ["libssl.so.3"], "soname": "extension.so"},
           "indirect": {"sha256": "c", "needed": ["extension.so"], "soname": None}}
    source = {"a.py": "x"}
    identity = {"source_tree_sha256": "y"}
    baseline = {"elf_count": 3, "elf_inventory_sha256": digest({"ssl": "a", "extension": "b", "indirect": "c"}),
                "python_source_count": 1, "python_inventory_sha256": digest(source),
                "application_source_sha256": "y", "direct_consumers": ["extension", "ssl"]}
    filesystem = {"a.py": ["file", "x", 420, 0, 0]}
    baseline["effective_filesystem_entries"] = 1
    baseline["effective_filesystem_sha256"] = digest(filesystem)
    return elf, source, identity, baseline, filesystem


def test_transitive_consumers():
    elf, source, identity, baseline, filesystem = fixture()
    assert consumer_paths(elf) == (["extension", "ssl"], ["extension", "indirect", "ssl"])
    assert verify_baseline(elf, source, identity, baseline, filesystem)["elf_count"] == 3


def test_observed_baseline_preserves_exact_source_identity():
    elf, source, identity, _, filesystem = fixture()
    identity["source_tree_sha256"] = "sha256:review-this-exact-tree"
    observed = observed_baseline(elf, source, identity, filesystem)
    assert observed["application_source_sha256"] == "sha256:review-this-exact-tree"


def test_all_baseline_drift_dimensions_are_reported():
    elf, source, identity, baseline, filesystem = fixture()
    identity["source_tree_sha256"] = "changed"
    source["a.py"] = "also changed"
    with pytest.raises(ValueError) as caught:
        verify_baseline(elf, source, identity, baseline, filesystem)
    message = str(caught.value)
    assert "python_inventory_sha256" in message
    assert "application_source_sha256" in message


@pytest.mark.parametrize("change", ["elf", "dependency", "application", "new_consumer"])
def test_drift_blocks(change):
    elf, source, identity, baseline, filesystem = fixture()
    if change == "elf":
        elf["ssl"]["sha256"] = "changed"
    elif change == "dependency":
        source["a.py"] = "changed"
    elif change == "application":
        identity["source_tree_sha256"] = "changed"
    else:
        elf["new"] = {"sha256": "d", "needed": ["extension.so"], "soname": None}
    with pytest.raises(ValueError, match="baseline drift"):
        verify_baseline(elf, source, identity, baseline, filesystem)


@pytest.mark.parametrize("path", ["../outside", "/etc/shadow", "a/../../b"])
def test_unsafe_paths(path):
    with pytest.raises(ValueError):
        safe_name(path)

@pytest.mark.parametrize("path,entry", [
    ("python.pth", ["file", "exec startup", 420, 0, 0]),
    ("lib/libssl.so.3", ["symlink", "/tmp/untrusted.so", 511, 0, 0]),
    ("etc/ssl/openssl.cnf", ["file", "modified", 420, 0, 0]),
    ("usr/local/bin/uvicorn", ["file", "bootstrap", 493, 0, 0]),
])
def test_unreviewed_runtime_material_fails(path, entry):
    elf, source, identity, baseline, fs = fixture()
    fs[path] = entry
    with pytest.raises(ValueError, match="effective_filesystem"):
        verify_baseline(elf, source, identity, baseline, fs)


def test_permission_change_fails():
    elf, source, identity, baseline, fs = fixture()
    fs["a.py"][2] = 493
    with pytest.raises(ValueError, match="effective_filesystem"):
        verify_baseline(elf, source, identity, baseline, fs)

@pytest.mark.parametrize("name", [
    "usr/local/lib/python3.12/site-packages/pkg/__pycache__/module.pyc",
    "usr/local/lib/python3.12/site-packages/pkg/module.pyo",
])
def test_compiled_install_bytecode_fails_even_if_other_sources_match(name):
    elf, sources, identity, baseline, fs = fixture()
    fs[name] = ["file", "unreviewed native bytecode", 420, 0, 0]
    with pytest.raises(ValueError, match="bytecode"):
        verify_baseline(elf, sources, identity, baseline, fs)


def test_apk_log_is_rejected():
    elf, sources, identity, baseline, fs = fixture()
    fs["var/log/apk.log"] = ["file", "arbitrary install log", 420, 0, 0]
    with pytest.raises(ValueError, match="APK installation log"):
        verify_baseline(elf, sources, identity, baseline, fs)

def test_injected_site_package_cache_symlink_fails():
    elf, sources, identity, baseline, fs = fixture()
    fs["usr/local/lib/python3.12/site-packages/pkg/__pycache__"] = [
        "symlink", "/usr/lib/hidden", 511, 0, 0]
    with pytest.raises(ValueError, match="cache directories"):
        verify_baseline(elf, sources, identity, baseline, fs)

def make_test_archive(tmp_path, layer_members):
    layer_stream = io.BytesIO()
    with tarfile.open(fileobj=layer_stream, mode="w", format=tarfile.PAX_FORMAT) as layer:
        for item in layer_members:
            blob = b"safe"
            item.size = len(blob)
            layer.addfile(item, io.BytesIO(blob))
    layer_bytes = layer_stream.getvalue()
    outer_path = tmp_path / "image.tar"
    manifest = json.dumps([{"Layers": ["layer.tar"]}]).encode()
    with tarfile.open(outer_path, mode="w") as outer:
        for name, data in (("manifest.json", manifest), ("layer.tar", layer_bytes)):
            record = tarfile.TarInfo(name)
            record.size = len(data)
            outer.addfile(record, io.BytesIO(data))
    return outer_path


def test_extended_attributes_are_rejected(tmp_path):
    item = tarfile.TarInfo("usr/bin/tool")
    item.pax_headers = {"SCHILY.xattr.security.capability": "unexpected"}
    with pytest.raises(ValueError, match="extended attributes"):
        inventory(make_test_archive(tmp_path, [item]))


def test_duplicate_layer_paths_are_rejected(tmp_path):
    with pytest.raises(ValueError, match="duplicate OCI layer"):
        inventory(make_test_archive(tmp_path, [
            tarfile.TarInfo("usr/bin/tool"), tarfile.TarInfo("usr/bin/tool")]))


def make_layered_archive(tmp_path, layers):
    """Construct a real multilayer Docker save for overlay-order regressions."""
    outer_path = tmp_path / "layered-image.tar"
    entries = []
    layer_blobs = []
    for index, records in enumerate(layers):
        name = f"layer-{index}.tar"
        entries.append(name)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as layer:
            for kind, path in records:
                member = tarfile.TarInfo(path)
                if kind == "directory":
                    member.type = tarfile.DIRTYPE
                    member.mode = 0o755
                    layer.addfile(member)
                else:
                    # OCI whiteouts are zero-byte regular files.
                    content = b"" if kind == "whiteout" else ("content:" + path).encode()
                    member.mode = 0o644
                    member.size = len(content)
                    layer.addfile(member, io.BytesIO(content))
        layer_blobs.append((name, buffer.getvalue()))
    manifest = json.dumps([{"Layers": entries}]).encode()
    with tarfile.open(outer_path, mode="w") as archive:
        for name, data in [("manifest.json", manifest), *layer_blobs]:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return outer_path


def test_root_opaque_whiteout_removes_all_lower_layer_entries(tmp_path):
    archive = make_layered_archive(tmp_path, [
        [("file", "etc/secret"), ("file", "usr/bin/old")],
        [("whiteout", ".wh..wh..opq"), ("file", "app/new")],
    ])
    _, _, _, filesystem = inventory(archive)
    assert set(filesystem) == {"app/new"}


def test_nested_opaque_whiteout_removes_only_descendants(tmp_path):
    archive = make_layered_archive(tmp_path, [
        [("directory", "etc"), ("file", "etc/old"),
         ("file", "var/preserved")],
        [("whiteout", "etc/.wh..wh..opq"), ("file", "etc/new")],
    ])
    _, _, _, filesystem = inventory(archive)
    assert set(filesystem) == {"etc", "etc/new", "var/preserved"}


def test_regular_file_replacing_directory_removes_lower_children(tmp_path):
    archive = make_layered_archive(tmp_path, [
        [("directory", "var/node"), ("file", "var/node/secret")],
        [("file", "var/node")],
    ])
    _, _, _, filesystem = inventory(archive)
    assert filesystem["var/node"][0] == "file"
    assert "var/node/secret" not in filesystem


def test_directory_replacing_file_has_no_stale_file_entry(tmp_path):
    archive = make_layered_archive(tmp_path, [
        [("file", "var/node")],
        [("directory", "var/node"), ("file", "var/node/current")],
    ])
    _, _, _, filesystem = inventory(archive)
    assert filesystem["var/node"][0] == "directory"
    assert "var/node/current" in filesystem


def test_same_path_directory_metadata_update_keeps_lower_children(tmp_path):
    archive = make_layered_archive(tmp_path, [
        [("directory", "var/node"), ("file", "var/node/current")],
        [("directory", "var/node")],
    ])
    _, _, _, filesystem = inventory(archive)
    assert filesystem["var/node"][0] == "directory"
    assert "var/node/current" in filesystem


@pytest.mark.parametrize("symbol", [
    "PEM_X509_INFO_read_bio", "PEM_X509_INFO_read",
    "CMS_verify", "PKCS7_verify", "SSL_dane_enable",
    "SSL_CTX_set_cert_flags", "OSSL_QUIC_client_method",
    "SSL_new_stream", "SSL_accept_stream",
    "SSL_stream_conclude", "SSL_handle_events",
    "SSL_set_initial_peer_addr",
])
def test_full_elf_inventory_blocks_affected_openssl_api_imports(symbol):
    elf, sources, identity, baseline, filesystem = fixture()
    elf["extension"]["undefined_symbols"] = [symbol]
    assert sensitive_openssl_imports(elf) == {"extension": [symbol]}
    with pytest.raises(ValueError, match="disallowed OpenSSL API imports"):
        verify_baseline(elf, sources, identity, baseline, filesystem)


def test_unrelated_openssl_imports_do_not_bypass_drift_checks():
    elf, sources, identity, baseline, filesystem = fixture()
    elf["ssl"]["undefined_symbols"] = ["SSL_new", "EVP_DigestUpdate"]
    assert sensitive_openssl_imports(elf) == {}
    verify_baseline(elf, sources, identity, baseline, filesystem)
