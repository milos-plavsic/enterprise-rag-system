from scripts.glibc_catopen_reachability import has_undefined_catopen, _is_safe_member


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
