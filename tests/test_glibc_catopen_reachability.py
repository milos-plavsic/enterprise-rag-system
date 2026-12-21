import io
import tarfile
from pathlib import Path

from scripts import glibc_catopen_reachability as reachability
from scripts.glibc_catopen_reachability import (
    _is_safe_member,
    has_libc_soname,
    has_defined_symbol,
    has_undefined_catopen,
    undefined_symbol_names,
)


def test_detects_undefined_catopen_dynamic_symbol():
    output = """
Symbol table '.dynsym' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND catopen@GLIBC_2.2.5 (2)
"""
    assert has_undefined_catopen(output)


def test_ignores_defined_or_unrelated_symbols():
    output = """
     1: 0000000000001000   120 FUNC    GLOBAL DEFAULT   12 catopen
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND catgets@GLIBC_2.2.5 (2)
"""
    assert not has_undefined_catopen(output)


def test_rootfs_member_paths_must_not_escape():
    assert _is_safe_member("usr/lib/libc.so.6")
    assert not _is_safe_member("../etc/passwd")
    assert not _is_safe_member("/etc/passwd")

def test_recognizes_libc_provider_by_soname_not_filename():
    assert has_libc_soname(
        " 0x000000000000000e (SONAME) Library soname: [libc.so.6]"
    )
    assert not has_libc_soname(
        " 0x000000000000000e (SONAME) Library soname: [libexample.so]"
    )

def test_detects_undefined_glibc_regex_api_imports():
    output = """
Symbol table '.dynsym' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND regcomp@GLIBC_2.2.5 (2)
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND regexec@GLIBC_2.2.5 (2)
"""
    assert undefined_symbol_names(output) == {"regcomp", "regexec"}


def test_ignores_defined_glibc_regex_api_symbols():
    output = """
     1: 0000000000001000   120 FUNC    GLOBAL DEFAULT   12 regcomp
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND regerror@GLIBC_2.2.5 (2)
"""
    assert undefined_symbol_names(output) == set()


def test_detects_dynamic_loader_api_imports():
    output = """
Symbol table '.dynsym' contains 3 entries:
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND dlsym@GLIBC_2.34 (2)
     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND dlopen@GLIBC_2.2.5 (2)
"""
    assert reachability.undefined_symbol_names(output) == {"dlsym", "dlopen"}


def test_distinguishes_defined_libc_symbol_from_undefined_import():
    defined = """
     1: 0000000000001000   120 FUNC    GLOBAL DEFAULT   12 catopen@@GLIBC_2.2.5
"""
    undefined = """
     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND catopen@GLIBC_2.2.5 (2)
"""
    assert has_defined_symbol(defined, "catopen")
    assert not has_defined_symbol(undefined, "catopen")


def test_scan_checks_consumer_elf_linked_to_libc_for_lookup_strings(tmp_path, monkeypatch):
    archive_path = tmp_path / "rootfs.tar"
    consumer = b"\x7fELFconsumer catopen dlsym"
    libc = b"\x7fELFlibc catopen regcomp regexec"

    with tarfile.open(archive_path, "w") as archive:
        for name, payload in (
            ("usr/bin/python", consumer),
            ("usr/lib/libc.so.6", libc),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))

    symbols = {
        "elf-1": """Symbol table '.dynsym' contains 1 entries:
 1: 0000000000000000 0 FUNC GLOBAL DEFAULT UND dlsym@GLIBC_2.34 (2)
""",
        "elf-2": """Symbol table '.dynsym' contains 3 entries:
 1: 0000000000001000 120 FUNC GLOBAL DEFAULT 12 catopen@@GLIBC_2.2.5
 2: 0000000000002000 120 FUNC GLOBAL DEFAULT 12 regcomp@@GLIBC_2.2.5
 3: 0000000000003000 120 FUNC GLOBAL DEFAULT 12 regexec@@GLIBC_2.2.5
""",
    }
    dynamics = {
        "elf-1": """Dynamic section at offset 0x0 contains 1 entry:
 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]
""",
        "elf-2": """Dynamic section at offset 0x0 contains 1 entry:
 0x000000000000000e (SONAME) Library soname: [libc.so.6]
""",
    }
    monkeypatch.setattr(reachability.shutil, "which", lambda _: "/usr/bin/readelf")

    def fake_run(command, **kwargs):
        target = Path(command[-1]).name
        class Result:
            returncode = 0
            stderr = ""
        result = Result()
        if command[2] == "--syms":
            result.stdout = symbols[target]
        else:
            result.stdout = dynamics[target]
        return result

    monkeypatch.setattr(reachability.subprocess, "run", fake_run)
    result = reachability.scan_rootfs_tar(archive_path)

    assert result["catopen_dynamic_string_references"] == ["usr/bin/python"]
    assert result["dynamic_loader_api_imports"] == [
        {"path": "usr/bin/python", "symbol": "dlsym"}
    ]
    assert result["dynamic_loader_api_dynamic_string_references"] == [
        {"path": "usr/bin/python", "symbol": "dlsym"}
    ]
    assert result["libc_provider_catopen_definitions"] == ["usr/lib/libc.so.6"]
    assert result["libc_provider_regex_api_definitions"] == [
        {"path": "usr/lib/libc.so.6", "symbol": "regcomp"},
        {"path": "usr/lib/libc.so.6", "symbol": "regexec"},
    ]
    assert not any(
        item["path"] == "usr/lib/libc.so.6"
        for item in result["regex_api_dynamic_string_references"]
    )
    assert result["catopen_not_in_runtime_elf_imports"] is False
