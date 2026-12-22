"""Inspect every ELF in an exported runtime rootfs for glibc catopen reachability."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

ELF_MAGIC = b"\x7fELF"
CATOPEN_NAME = re.compile(r"^catopen(?:@|$)")
REGEX_API_NAMES = ("regcomp", "regexec")
DYNAMIC_LOADER_API_NAMES = ("dlopen", "dlsym", "dlmopen", "dlvsym")


def undefined_symbol_names(readelf_output: str) -> set[str]:
    names: set[str] = set()
    for line in readelf_output.splitlines():
        fields = line.split()
        if "UND" not in fields:
            continue
        index = fields.index("UND")
        for field in fields[index + 1:]:
            name = field.split("@", 1)[0]
            if name in {"catopen", *REGEX_API_NAMES, *DYNAMIC_LOADER_API_NAMES}:
                names.add(name)
    return names


def has_undefined_catopen(readelf_output: str) -> bool:
    return "catopen" in undefined_symbol_names(readelf_output)


def has_defined_symbol(readelf_output: str, wanted: str) -> bool:
    """Recognize a defined ELF symbol, not an UND import."""
    for line in readelf_output.splitlines():
        fields = line.split()
        if len(fields) < 8 or fields[6] == "UND":
            continue
        if fields[7].split("@", 1)[0] == wanted:
            return True
    return False


def _is_safe_member(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and all(part not in ("", ".", "..") for part in path.parts)


def has_libc_soname(readelf_dynamic_output: str) -> bool:
    """Identify the actual libc provider by ELF SONAME, not a mutable filename."""
    return re.search(
        r"\(SONAME\).*Library soname: \[libc\.so\.6\]",
        readelf_dynamic_output,
    ) is not None


def scan_rootfs_tar(path: Path) -> dict:
    readelf = shutil.which("readelf")
    if readelf is None:
        raise RuntimeError("readelf is required to inspect runtime ELF dynamic symbols")

    tar_hash = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            tar_hash.update(chunk)

    elf_count = 0
    imports: list[dict] = []
    dynamic_string_refs: list[str] = []
    libc_provider_catopen_definitions: list[str] = []
    dynamic_loader_api_imports: list[dict] = []
    dynamic_loader_api_dynamic_string_refs: list[dict] = []
    libc_provider_loader_definitions: list[dict] = []
    libc_provider_regex_api_definitions: list[dict] = []
    regex_api_imports: list[dict] = []
    regex_api_dynamic_string_refs: list[dict] = []
    elf_without_dynamic_section: list[str] = []
    with tarfile.open(path, mode="r:*") as archive, tempfile.TemporaryDirectory(
        prefix="rag-glibc-catopen-"
    ) as temporary:
        for member in archive:
            if not member.isfile():
                continue
            if not _is_safe_member(member.name):
                raise RuntimeError(f"unsafe runtime rootfs path: {member.name!r}")
            if member.size < 4:
                continue
            extracted = archive.extractfile(member)
            if extracted is None:
                raise RuntimeError(f"cannot read runtime rootfs member: {member.name}")
            header = extracted.read(4)
            if header != ELF_MAGIC:
                continue
            if member.size > 128 * 1024 * 1024:
                raise RuntimeError(f"runtime ELF exceeds scan size limit: {member.name}")
            raw = header + extracted.read()
            if len(raw) != member.size:
                raise RuntimeError(f"truncated runtime ELF member: {member.name}")
            elf_count += 1
            target = Path(temporary) / f"elf-{elf_count}"
            target.write_bytes(raw)
            symbols = subprocess.run(
                [readelf, "--wide", "--syms", str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if symbols.returncode != 0:
                raise RuntimeError(
                    f"readelf symbol scan failed for runtime ELF member {member.name}: "
                    f"{symbols.stderr.strip()}"
                )
            undefined_names = undefined_symbol_names(symbols.stdout)
            if "catopen" in undefined_names:
                imports.append({"path": member.name, "kind": "undefined-symbol"})
            for symbol in REGEX_API_NAMES:
                if symbol in undefined_names:
                    regex_api_imports.append({"path": member.name, "symbol": symbol})
            for symbol in DYNAMIC_LOADER_API_NAMES:
                if symbol in undefined_names:
                    dynamic_loader_api_imports.append({"path": member.name, "symbol": symbol})

            dynamic = subprocess.run(
                [readelf, "--wide", "--dynamic", str(target)],
                check=False,
                capture_output=True,
                text=True,
            )
            if dynamic.returncode != 0:
                raise RuntimeError(
                    f"readelf dynamic-section scan failed for runtime ELF member {member.name}: "
                    f"{dynamic.stderr.strip()}"
                )
            if "There is no dynamic section" in dynamic.stdout + dynamic.stderr:
                elf_without_dynamic_section.append(member.name)
            is_libc_provider = has_libc_soname(dynamic.stdout)

            # Inspect every ELF, including consumer executables and shared
            # objects that depend on libc. The libc provider's own defined
            # symbol is recorded separately, not mistaken for a caller lookup.
            if b"catopen" in raw:
                if is_libc_provider and has_defined_symbol(symbols.stdout, "catopen"):
                    libc_provider_catopen_definitions.append(member.name)
                else:
                    dynamic_string_refs.append(member.name)

            for symbol in DYNAMIC_LOADER_API_NAMES:
                if symbol.encode("ascii") in raw:
                    if is_libc_provider and has_defined_symbol(symbols.stdout, symbol):
                        libc_provider_loader_definitions.append(
                            {"path": member.name, "symbol": symbol}
                        )
                    else:
                        dynamic_loader_api_dynamic_string_refs.append(
                            {"path": member.name, "symbol": symbol}
                        )

            for symbol in REGEX_API_NAMES:
                if symbol.encode("ascii") in raw:
                    if is_libc_provider and has_defined_symbol(symbols.stdout, symbol):
                        libc_provider_regex_api_definitions.append(
                            {"path": member.name, "symbol": symbol}
                        )
                    else:
                        regex_api_dynamic_string_refs.append(
                            {"path": member.name, "symbol": symbol}
                        )

    return {
        "schema": 1,
        "rootfs_tar_sha256": "sha256:" + tar_hash.hexdigest(),
        "elf_files_scanned": elf_count,
        "catopen_undefined_imports": imports,
        "catopen_dynamic_string_references": sorted(set(dynamic_string_refs)),
        "libc_provider_catopen_definitions": sorted(set(libc_provider_catopen_definitions)),
        "dynamic_loader_api_imports": sorted(
            dynamic_loader_api_imports, key=lambda item: (item["symbol"], item["path"])
        ),
        "dynamic_loader_api_dynamic_string_references": sorted(
            dynamic_loader_api_dynamic_string_refs,
            key=lambda item: (item["symbol"], item["path"]),
        ),
        "libc_provider_loader_definitions": sorted(
            libc_provider_loader_definitions, key=lambda item: (item["symbol"], item["path"])
        ),
        "libc_provider_regex_api_definitions": sorted(
            libc_provider_regex_api_definitions,
            key=lambda item: (item["symbol"], item["path"]),
        ),
        "regex_api_undefined_imports": sorted(
            regex_api_imports, key=lambda item: (item["symbol"], item["path"])
        ),
        "regex_api_dynamic_string_references": sorted(
            regex_api_dynamic_string_refs,
            key=lambda item: (item["symbol"], item["path"]),
        ),
        "elf_without_dynamic_section": sorted(elf_without_dynamic_section),
        "catopen_not_in_runtime_elf_imports": (
            # Generic dlsym/dlopen use is common in runtimes. Every ELF is
            # inspected for a literal catopen lookup string, so a dlsym("catopen")
            # consumer is already present in dynamic_string_refs and fails.
            # Unrelated loader API use must not be mistaken for a catopen lookup.
            not imports and not dynamic_string_refs and not elf_without_dynamic_section
        ),
        "glibc_regex_not_in_runtime_elf_imports": (
            not regex_api_imports
            and not regex_api_dynamic_string_refs
            and not elf_without_dynamic_section
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs_tar", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    evidence = scan_rootfs_tar(args.rootfs_tar)
    args.output.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(evidence, sort_keys=True))
    return 0 if evidence["catopen_not_in_runtime_elf_imports"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
