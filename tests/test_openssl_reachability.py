import json
from pathlib import Path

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
    (dependency_root / "dependency.py").write_text("import ssl\n")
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

@pytest.mark.parametrize(
    "source",
    [
        # An API reference assigned to an alias is still a reachable code path.
        "import ssl\ncertificate_getter = ssl.get_server_certificate\ncertificate_getter((\"example.com\", 443))",
        "import ssl as tls\nfetch_certificate = tls.get_server_certificate\nfetch_certificate((\"example.com\", 443))",
        "from ssl import get_server_certificate as fetch_certificate\nfetch_certificate((\"example.com\", 443))",
        "import ssl\nfetch_certificate = getattr(ssl, \"get_server_certificate\")\nfetch_certificate((\"example.com\", 443))",
        # Computed names are unprovable by a source-only inventory and must fail closed.
        "import ssl\nname = \"get_server_\" + \"certificate\"\nfetch_certificate = getattr(ssl, name)",
        "import ssl\nfetch_certificate = getattr(ssl, runtime_selected_attribute)",,
        "import ssl\nname = runtime_selected_attribute\nfetch_certificate = vars(ssl)[name]",
        "import ssl as tls\nssl_module = tls\nname = runtime_selected_attribute\nfetch_certificate = ssl_module.__dict__[name]"
        # String-based lookup and star import must not bypass the inventory.
        "import ssl\nfetch_certificate = vars(ssl)[\"get_server_certificate\"]",
        "from ssl import *\nfetch_certificate((\"example.com\", 443))",
    ],
)
def test_ssl_get_server_certificate_aliases_and_dynamic_lookup_fail_closed(source):
    assert not reachability.ssl_get_server_certificate_absent(source)


def test_ssl_api_documentation_does_not_count_as_an_executable_reference():
    source = '"""Do not call ssl.get_server_certificate; verify certificates instead."""\nimport ssl\nssl.create_default_context()'
    assert reachability.ssl_get_server_certificate_absent(source)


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

def test_glibc_regex_elf_inventory_accepts_only_the_reviewed_ncurses_callers():
    evidence = {
        "schema": 1,
        "regex_api_undefined_imports": [
            {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
            {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
            {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
            {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
        ],
        "regex_api_dynamic_string_references": [
            {"path": "usr/lib/libform.so.6.6", "symbol": "regcomp"},
            {"path": "usr/lib/libformw.so.6.6", "symbol": "regcomp"},
            {"path": "usr/lib/libform.so.6.6", "symbol": "regexec"},
            {"path": "usr/lib/libformw.so.6.6", "symbol": "regexec"},
        ],
        "glibc_regex_not_in_runtime_elf_imports": False,
        "elf_without_dynamic_section": [],
    }
    assert reachability.validate_glibc_regex_elf_evidence(evidence) == [
        "usr/lib/libform.so.6.6", "usr/lib/libformw.so.6.6"
    ]


def test_glibc_regex_elf_inventory_rejects_unexpected_callers():
    evidence = {
        "schema": 1,
        "regex_api_undefined_imports": [
            {"path": "usr/lib/libunexpected.so", "symbol": "regcomp"}
        ],
        "regex_api_dynamic_string_references": [
            {"path": "usr/lib/libunexpected.so", "symbol": "regcomp"}
        ],
        "glibc_regex_not_in_runtime_elf_imports": False,
        "elf_without_dynamic_section": [],
    }
    with pytest.raises(RuntimeError, match="unexpected glibc regex ELF callers"):
        reachability.validate_glibc_regex_elf_evidence(evidence)


def test_ncurses_loader_audit_rejects_curses_and_dynamic_library_calls(tmp_path):
    source = tmp_path / "service.py"
    source.write_text("import curses\n")
    assert not reachability.source_tree_avoids_ncurses_form_loading(tmp_path)
    source.write_text('import ctypes\nctypes.CDLL("libform.so.6")\n')
    assert not reachability.source_tree_avoids_ncurses_form_loading(tmp_path)
    source.write_text("def safe():\n    return 1\n")
    assert reachability.source_tree_avoids_ncurses_form_loading(tmp_path)


def test_ncurses_loader_audit_fails_closed_for_empty_source_tree(tmp_path):
    with pytest.raises(RuntimeError, match="Python source tree is empty"):
        reachability.source_tree_avoids_ncurses_form_loading(tmp_path)


def test_image_config_rejects_unpinned_process_locale(tmp_path):
    path = tmp_path / "inspect.json"
    path.write_text(json.dumps([{"Config": {
        "User": "65532:65532",
        "Entrypoint": [],
        "Env": ["LANG=../../tmp", "LC_ALL=../../tmp"],
    }}]))
    with pytest.raises(RuntimeError, match="locale must be pinned"):
        reachability.image_config(path)


def test_runtime_module_imports_use_explicit_application_root(tmp_path, monkeypatch):
    import sys

    package = tmp_path / "rag_runtime_fixture"
    package.mkdir()
    (package / "__init__.py").write_text("")
    module = package / "runtime.py"
    module.write_text("VALUE = 'loaded from explicit application root'\n")

    monkeypatch.setattr(reachability, "APP", tmp_path)
    monkeypatch.setattr(
        reachability, "APPLICATION_RUNTIME_MODULES", ("rag_runtime_fixture.runtime",)
    )
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delitem(sys.modules, "rag_runtime_fixture", raising=False)
    monkeypatch.delitem(sys.modules, "rag_runtime_fixture.runtime", raising=False)

    assert reachability.import_application_runtime_modules() == [
        "rag_runtime_fixture.runtime"
    ]
    loaded = sys.modules["rag_runtime_fixture.runtime"]
    assert loaded.VALUE == "loaded from explicit application root"
    assert Path(loaded.__file__).resolve() == module.resolve()
