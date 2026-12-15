"""Collect supplemental runtime observations; this is not a proof of OpenSSL non-reachability."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import re
import os
import shutil
import ssl
import subprocess
import sys
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

APP = Path("/app")
ALLOWED_SYSTEM_OPENSSL_CONSUMERS = ("_ssl.", "_hashlib.")
SOURCE_MARKERS = {
    "quic": ("aioquic", "ssl_quic", "ossl_quic", "http3", "http/3"),
    "dane": ("ssl_dane", "tlsa", "dane"),
    "cms_pkcs7": ("cms_", "pkcs7_", "cms.", "pkcs7."),
    "crl": ("verify_crl_check", "x509_v_flag_crl_check", "verify_flags"),
    "pem_stack": ("pem_x509_info",),
    "suite_b": (
        "ssl_ctx_set_cert_flags", "ssl_cert_flag_suiteb_128_los",
        "suiteb_128_los", "suiteb",
    ),
    "native": ("ctypes.", "ctypes import", "cffi.", "cffi import"),
}


def run(*args: str) -> str:
    result = subprocess.run(args, check=True, text=True, capture_output=True, timeout=10)
    return result.stdout + result.stderr


def app_sources() -> tuple[str, str]:
    files = sorted(
        p for p in APP.rglob("*")
        if p.is_file() and p.suffix.casefold() in {".py", ".js", ".html"} and "__pycache__" not in p.parts
    )
    digest = hashlib.sha256()
    text = []
    for path in files:
        data = path.read_bytes()
        digest.update(str(path.relative_to(APP)).encode() + b"\0" + data + b"\0")
        text.append(data.decode("utf-8", errors="replace").casefold())
    return "\n".join(text), "sha256:" + digest.hexdigest()


def elf_consumers() -> list[dict]:
    ldd = shutil.which("ldd")
    if not ldd:
        raise RuntimeError("ldd unavailable")
    roots = [Path(sys.prefix), APP]
    rows = []
    seen: set[Path] = set()
    for root in roots:
        for path in root.rglob("*"):
            if path in seen or not path.is_file():
                continue
            seen.add(path)
            try:
                with path.open("rb") as stream:
                    if stream.read(4) != b"\x7fELF":
                        continue
            except OSError:
                continue
            result = subprocess.run([ldd, str(path)], text=True, capture_output=True, timeout=3)
            output = (result.stdout + result.stderr).strip()
            if "libssl.so.3" in output or "libcrypto.so.3" in output:
                rows.append({"path": str(path), "ldd": output})
    return sorted(rows, key=lambda row: row["path"])


def exact_apk(package: str, version: str) -> bool:
    result = subprocess.run(["apk", "info", "-e", f"{package}={version}"], capture_output=True)
    return result.returncode == 0


REACHABILITY_SCOPE_LIMITATION = (
    "Supplemental observation only. CPython _ssl and _hashlib may consume system OpenSSL; "
    "source-marker and ELF mapping checks are not exhaustive proofs that vulnerable "
    "native-library paths are unreachable. The python_tls_ca_loader_only invariant "
    "describes only the observed inventory and is not an exclusivity or non-reachability proof. "
    "CVE disposition relies on the exact fixed package release."
)


def derive_reachability_invariants(
    consumers: list[dict],
    cryptography_maps: list[str],
    markers: dict[str, list[str]],
    quic_packages: list[str],
    ssl_api: list[str],
    command: list[str],
    protocol_index: int,
    sqlite_version: str,
    sqlite_cli_absent: bool,
) -> tuple[list[str], dict[str, bool]]:
    """Derive bounded observations; never interpret them as exhaustive reachability proof."""
    if not isinstance(consumers, list) or any(
        not isinstance(row, dict) or not isinstance(row.get("path"), str)
        for row in consumers
    ):
        raise ValueError("incomplete or malformed system OpenSSL consumer observations")
    if not isinstance(cryptography_maps, list) or any(not isinstance(row, str) for row in cryptography_maps):
        raise ValueError("incomplete or malformed cryptography mapping observations")
    if not isinstance(markers, dict) or set(markers) != set(SOURCE_MARKERS) or any(
        not isinstance(rows, list) or any(not isinstance(row, str) for row in rows)
        for rows in markers.values()
    ):
        raise ValueError("incomplete or malformed source-marker observations")
    if not isinstance(quic_packages, list) or any(not isinstance(row, str) for row in quic_packages):
        raise ValueError("incomplete or malformed QUIC package observations")
    if not isinstance(ssl_api, list) or any(not isinstance(row, str) for row in ssl_api):
        raise ValueError("incomplete or malformed Python SSL API observations")
    if (
        not isinstance(command, list) or not isinstance(protocol_index, int)
        or protocol_index < 0 or protocol_index + 1 >= len(command)
        or command[protocol_index] != "--http" or command[protocol_index + 1] != "h11"
    ):
        raise ValueError("incomplete or invalid HTTP protocol command evidence")
    if not isinstance(sqlite_version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", sqlite_version):
        raise ValueError("incomplete or invalid SQLite runtime version evidence")
    if not isinstance(sqlite_cli_absent, bool):
        raise ValueError("incomplete SQLite CLI observation")

    unexpected = [
        row["path"] for row in consumers
        if not os.path.basename(row["path"]).startswith(ALLOWED_SYSTEM_OPENSSL_CONSUMERS)
    ]
    invariants = {
        "no_quic_stack": (
            not quic_packages and not markers["quic"] and not markers["native"]
            and not any("quic" in name.casefold() for name in ssl_api)
        ),
        "no_dane_api": (
            not markers["dane"] and not markers["native"]
            and not any("dane" in name.casefold() for name in ssl_api)
        ),
        "no_cms_pkcs7_api": (
            not markers["cms_pkcs7"] and not markers["native"]
            and not any(term in name.casefold() for name in ssl_api for term in ("cms", "pkcs7"))
        ),
        "no_crl_check_configuration": not markers["crl"] and not markers["native"],
        "no_direct_pem_stack_api": not markers["pem_stack"] and not markers["native"],
        "no_suite_b_certificate_flag": not markers["suite_b"] and not markers["native"],
        "python_tls_ca_loader_only": not unexpected and not cryptography_maps and not markers["native"],
        "sqlite_cli_absent": sqlite_cli_absent,
        "sqlite_runtime_patched": tuple(map(int, sqlite_version.split("."))) >= (3, 54, 1),
    }
    return unexpected, invariants


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: openssl_reachability.py IMAGE_INSPECT_JSON OUTPUT_JSON")
    inspect_path, output_path = map(Path, sys.argv[1:])
    image = strict_json_loads(inspect_path.read_bytes())
    if not isinstance(image, list) or len(image) != 1:
        raise RuntimeError("unexpected Docker image inspect payload")
    config = image[0].get("Config", {})
    command = config.get("Cmd")
    if not isinstance(command, list):
        raise RuntimeError("image command missing")
    try:
        protocol_index = command.index("--http")
    except ValueError as exc:
        raise RuntimeError("Uvicorn HTTP protocol is not explicitly pinned") from exc
    if protocol_index + 1 >= len(command) or command[protocol_index + 1] != "h11":
        raise RuntimeError("production HTTP protocol is not h11")

    source, source_digest = app_sources()
    markers = {
        name: sorted(marker for marker in values if marker in source)
        for name, values in SOURCE_MARKERS.items()
    }
    installed = {dist.metadata.get("Name", "").casefold(): dist.version for dist in importlib.metadata.distributions()}
    quic_packages = sorted(name for name in installed if "quic" in name or name in {"aioquic", "http3"})
    ssl_api = sorted(name for name in dir(ssl) if any(term in name.casefold() for term in ("quic", "dane", "cms", "pkcs7")))

    consumers = elf_consumers()
    # Inspect cryptography in a fresh interpreter. Alpine/musl ldd can return
    # 127 for extension modules even when they load correctly; /proc/self/maps
    # gives direct evidence of which system OpenSSL DSOs the binding actually maps.
    probe = (
        "import json; import cryptography.hazmat.bindings._rust as binding; "
        "maps=open('/proc/self/maps', encoding='utf-8').read().splitlines(); "
        "rows=sorted({line.rsplit(None,1)[-1] for line in maps "
        "if 'libssl.so.3' in line or 'libcrypto.so.3' in line}); "
        "print(json.dumps({'binding': binding.__file__, 'system_openssl_maps': rows}))"
    )
    try:
        cryptography_probe = strict_json_loads(run(sys.executable, "-I", "-c", probe))
    except (subprocess.CalledProcessError, json.JSONDecodeError, ValueError) as exc:
        raise RuntimeError("cannot inspect cryptography native binding") from exc
    cryptography_maps = cryptography_probe.get("system_openssl_maps")
    if not isinstance(cryptography_maps, list) or any(not isinstance(row, str) for row in cryptography_maps):
        raise RuntimeError("invalid cryptography native binding evidence")

    sqlite_version = __import__("sqlite3").sqlite_version
    openssl_version = ssl.OPENSSL_VERSION
    package_ok = exact_apk("libcrypto3", "3.5.10-r0") and exact_apk("libssl3", "3.5.10-r0")
    if not package_ok or not openssl_version.startswith("OpenSSL 3.5.10 "):
        raise RuntimeError("runtime OpenSSL package/version drift")
    if sys.version_info[:3] != (3, 15, 3):
        raise RuntimeError("runtime Python version drift")
    pip_version = importlib.metadata.version("pip")
    if pip_version != "26.3.1":
        raise RuntimeError("runtime pip version drift")
    setuptools_version = importlib.metadata.version("setuptools")
    if setuptools_version != "84.2.1":
        raise RuntimeError("runtime setuptools version drift")
    if subprocess.run(["apk", "info", "-e", "krb5-libs"], capture_output=True).returncode == 0:
        raise RuntimeError("unneeded krb5-libs package remains in the runtime image")
    removed_busybox_packages = ("busybox", "busybox-binsh", "ssl_client")
    if any(
        subprocess.run(["apk", "info", "-e", name], capture_output=True).returncode == 0
        for name in removed_busybox_packages
    ):
        raise RuntimeError("BusyBox applet packages must be absent from the production runtime")
    if not exact_apk("sqlite-libs", "3.54.1-r0") or subprocess.run(
        ["apk", "info", "-e", "apk-tools"], capture_output=True
    ).returncode != 0:
        raise RuntimeError("runtime SQLite package mismatch or apk-tools unavailable")

    unexpected, invariants = derive_reachability_invariants(
        consumers=consumers,
        cryptography_maps=cryptography_maps,
        markers=markers,
        quic_packages=quic_packages,
        ssl_api=ssl_api,
        command=command,
        protocol_index=protocol_index,
        sqlite_version=sqlite_version,
        sqlite_cli_absent=shutil.which("sqlite3") is None,
    )
    failed = sorted(name for name, value in invariants.items() if not value)

    evidence = {
        "schema": 1,
        "source_tree_sha256": source_digest,
        "python": sys.version,
        "openssl": openssl_version,
        "sqlite": sqlite_version,
        "image_user": config.get("User"),
        "image_command": command,
        "packages": {"libcrypto3": "3.5.10-r0", "libssl3": "3.5.10-r0"},
        "additional_packages": {"sqlite-libs": "3.54.1-r0"},
        "removed_packages": list(removed_busybox_packages),
        "runtime_python": ".".join(map(str, sys.version_info[:3])),
        "runtime_pip": pip_version,
        "runtime_setuptools": setuptools_version,
        "python_ssl_api_markers": ssl_api,
        "quic_packages": quic_packages,
        "source_markers": markers,
        "system_openssl_consumers": consumers,
        "unexpected_system_openssl_consumers": unexpected,
        "cryptography_native_binding": cryptography_probe,
        "reachability_scope_limitation": REACHABILITY_SCOPE_LIMITATION,
        "invariants": invariants,
    }
    rendered = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if str(output_path) == "-":
        sys.stdout.write(rendered)
        sys.stdout.flush()
    else:
        output_path.write_text(rendered, encoding="utf-8")
    if failed:
        raise RuntimeError("reachability invariants failed: " + ", ".join(failed))


if __name__ == "__main__":
    main()
