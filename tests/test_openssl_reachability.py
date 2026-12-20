import json

import pytest

from scripts import openssl_reachability as reachability


def test_source_inventory_hashes_relative_paths_and_contents(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "APP", tmp_path)
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "module.py").write_text("value = 42\n")
    digest, source = reachability.source_inventory()
    assert digest.startswith("sha256:")
    assert len(digest) == len("sha256:") + 64
    assert "value = 42" in source


def test_source_inventory_accepts_explicit_installed_dependency_root(tmp_path):
    dependency_root = tmp_path / "site-packages"
    dependency_root.mkdir()
    (dependency_root / "dependency.py").write_text("import ssl\\n")
    digest, source = reachability.source_inventory(dependency_root)
    assert digest.startswith("sha256:")
    assert "import ssl" in source


def test_source_inventory_fails_closed_when_application_tree_is_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(reachability, "APP", tmp_path)
    with pytest.raises(RuntimeError, match="source tree is empty"):
        reachability.source_inventory()


def test_ssl_get_server_certificate_is_detected_in_source():
    assert reachability.ssl_get_server_certificate_absent("import ssl\nssl.create_default_context()")
    assert not reachability.ssl_get_server_certificate_absent("import ssl\nssl.get_server_certificate(host)")
    assert not reachability.ssl_get_server_certificate_absent("from ssl import get_server_certificate as get_cert\nget_cert(host)")
    assert not reachability.ssl_get_server_certificate_absent('getattr(ssl, "get_server_certificate")(host)')


def test_source_tree_api_scan_covers_installed_dependencies(tmp_path):
    (tmp_path / "safe.py").write_text("import ssl\nssl.create_default_context()\n")
    assert reachability.source_tree_avoids_ssl_get_server_certificate(tmp_path)
    (tmp_path / "unsafe.py").write_text("import ssl\nssl.get_server_certificate(host)\n")
    assert not reachability.source_tree_avoids_ssl_get_server_certificate(tmp_path)

def test_command_absent_checks_path_and_known_locations(monkeypatch, tmp_path):
    monkeypatch.setattr(reachability.shutil, "which", lambda _name: None)
    assert reachability.command_absent("missing-command", (str(tmp_path / "missing"),))
    present = tmp_path / "present"
    present.write_text("x")
    assert not reachability.command_absent("missing-command", (str(present),))


def test_command_absent_rejects_command_on_path(monkeypatch):
    monkeypatch.setattr(reachability.shutil, "which", lambda _name: "/usr/bin/command")
    assert not reachability.command_absent("command", ())


def test_distribution_absent_checks_installed_metadata(monkeypatch):
    def missing(_name):
        raise reachability.importlib.metadata.PackageNotFoundError

    monkeypatch.setattr(reachability.importlib.metadata, "version", missing)
    assert reachability.distribution_absent("missing-distribution")
    monkeypatch.setattr(reachability.importlib.metadata, "version", lambda _name: "1.0")
    assert not reachability.distribution_absent("present-distribution")


def test_image_config_requires_one_image_and_a_config_object(tmp_path):
    path = tmp_path / "inspect.json"
    path.write_text(json.dumps([{"Config": {
        "User": "65532:65532",
        "Entrypoint": [],
        "Env": ["LANG=C.UTF-8", "LC_ALL=C.UTF-8"],
    }}]))
    assert reachability.image_config(path)["User"] == "65532:65532"
    path.write_text(json.dumps([{}, {}]))
    with pytest.raises(RuntimeError, match="one inspected runtime image"):
        reachability.image_config(path)
    path.write_text(json.dumps([{"Config": None}]))
    with pytest.raises(RuntimeError, match="Docker image config missing"):
        reachability.image_config(path)

def test_image_config_rejects_unpinned_process_locale(tmp_path):
    path = tmp_path / "inspect.json"
    path.write_text(json.dumps([{"Config": {
        "User": "65532:65532",
        "Entrypoint": [],
        "Env": ["LANG=../../tmp", "LC_ALL=../../tmp"],
    }}]))
    with pytest.raises(RuntimeError, match="locale must be pinned"):
        reachability.image_config(path)
