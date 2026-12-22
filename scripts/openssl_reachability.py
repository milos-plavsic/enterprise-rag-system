"""Verify the minimal Chainguard runtime's actual TLS, SQLite and execution surface."""
from __future__ import annotations

import ast
import http.client
import io
import hashlib
import importlib
import importlib.metadata
import json
import os
import re
import shutil
import ssl
import sqlite3
import sys
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads

APP = Path("/app")
SITE_PACKAGES = Path("/opt/venv/lib/python3.15/site-packages")
HTTP_CLIENT_PATCH = Path("/opt/stdlib-patches/http/client.py")


def source_inventory(root: Path | None = None) -> tuple[str, str]:
    source_root = root or APP
    files = sorted(source_root.rglob("*.py"))
    if not files:
        raise RuntimeError(f"Python source tree is empty: {source_root}")
    digest = hashlib.sha256()
    chunks = []
    for path in files:
        relative = path.relative_to(source_root).as_posix()
        raw = path.read_bytes()
        digest.update(relative.encode("utf-8") + b"\0" + raw + b"\0")
        chunks.append(raw.decode("utf-8", errors="replace"))
    return "sha256:" + digest.hexdigest(), "\n".join(chunks)

def command_absent(name: str, paths: tuple[str, ...]) -> bool:
    return shutil.which(name) is None and not any(Path(path).exists() for path in paths)


def distribution_absent(name: str) -> bool:
    try:
        importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return True
    return False


def ssl_get_server_certificate_absent(source_text: str) -> bool:
    """Conservatively reject executable references to the unsafe SSL API.

    A function reference is security-relevant even when assigned to another
    name before invocation. Dynamic lookups against the ssl module are rejected
    when their target cannot be established statically.
    """
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        # Fail closed if an unparseable source file mentions the API.
        return "get_server_certificate" not in source_text

    nodes = list(ast.walk(tree))
    module_aliases = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            module_aliases.update(
                alias.asname or alias.name.split(".", 1)[0]
                for alias in node.names
                if alias.name == "ssl" or alias.name.startswith("ssl.")
            )
        elif isinstance(node, ast.ImportFrom) and node.module == "ssl":
            if any(alias.name in {"get_server_certificate", "*"} for alias in node.names):
                return False

    # Track simple module aliases such as "tls = ssl" and "provider = tls".
    for _ in range(len(nodes)):
        changed = False
        for node in nodes:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
                if node.value.id in module_aliases:
                    for target in node.targets:
                        if isinstance(target, ast.Name) and target.id not in module_aliases:
                            module_aliases.add(target.id)
                            changed = True
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and isinstance(node.value, ast.Name)
                and node.value.id in module_aliases
                and node.target.id not in module_aliases
            ):
                module_aliases.add(node.target.id)
                changed = True
        if not changed:
            break

    def is_ssl_namespace(expression: ast.AST) -> bool:
        if isinstance(expression, ast.Name):
            return expression.id in module_aliases
        if isinstance(expression, ast.Attribute) and expression.attr == "__dict__":
            return is_ssl_namespace(expression.value)
        if (
            isinstance(expression, ast.Call)
            and isinstance(expression.func, ast.Name)
            and expression.func.id == "vars"
            and expression.args
        ):
            return is_ssl_namespace(expression.args[0])
        return False

    for node in nodes:
        if isinstance(node, ast.Attribute) and node.attr == "get_server_certificate":
            # Catch references as values (getter = ssl.get_server_certificate),
            # not only direct calls (ssl.get_server_certificate(...)).
            return False
        if isinstance(node, ast.Subscript):
            key = node.slice
            if isinstance(key, ast.Constant) and key.value == "get_server_certificate":
                # Catch vars(ssl)["get_server_certificate"] and ssl.__dict__[...].
                return False
            if is_ssl_namespace(node.value) and not (
                isinstance(key, ast.Constant) and isinstance(key.value, str)
            ):
                return False
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name) and function.id == "getattr":
            if len(node.args) < 2:
                continue
            attribute = node.args[1]
            if isinstance(attribute, ast.Constant) and attribute.value == "get_server_certificate":
                return False
            # Only dynamic lookups on the ssl module are relevant to this
            # API-specific inventory; unrelated dependency getattr usage is safe.
            if is_ssl_namespace(node.args[0]) and not (
                isinstance(attribute, ast.Constant) and isinstance(attribute.value, str)
            ):
                return False
        if isinstance(function, ast.Attribute):
            if function.attr == "__getattribute__" and is_ssl_namespace(function.value):
                if not node.args or not (
                    isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    return False
                if node.args[0].value == "get_server_certificate":
                    return False
            if function.attr == "get" and is_ssl_namespace(function.value):
                if not node.args or not (
                    isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                ):
                    return False
                if node.args[0].value == "get_server_certificate":
                    return False
    return True

def source_tree_avoids_ssl_get_server_certificate(root: Path) -> bool:
    files = sorted(root.rglob("*.py"))
    if not files:
        raise RuntimeError(f"Python source tree is empty: {root}")
    return all(
        ssl_get_server_certificate_absent(path.read_text(encoding="utf-8", errors="replace"))
        for path in files
    )

EXPECTED_GLIBC_REGEX_CALLERS = {
    ("usr/lib/libform.so.6.6", "regcomp"),
    ("usr/lib/libform.so.6.6", "regexec"),
    ("usr/lib/libformw.so.6.6", "regcomp"),
    ("usr/lib/libformw.so.6.6", "regexec"),
}

APPLICATION_RUNTIME_MODULES = (
    "app.api",
    "rag_service",
    "auth_oidc",
    "document_source",
    "reference_answer",
    "reference_ranking",
    "production_admin",
    "production_runtime",
    "production_store",
    "disaster_recovery",
    "pdf_transport",
    "pdf_worker",
    "pdf_daemon",
)


def validate_glibc_regex_elf_evidence(evidence: dict) -> list[str]:
    if not isinstance(evidence, dict) or evidence.get("schema") != 1:
        raise RuntimeError("glibc regex ELF evidence schema is invalid")
    imports = evidence.get("regex_api_undefined_imports")
    references = evidence.get("regex_api_dynamic_string_references")
    if not isinstance(imports, list) or not isinstance(references, list):
        raise RuntimeError("glibc regex ELF inventory is missing")
    imported = {
        (item.get("path"), item.get("symbol"))
        for item in imports if isinstance(item, dict)
    }
    referenced = {
        (item.get("path"), item.get("symbol"))
        for item in references if isinstance(item, dict)
    }
    if (
        len(imports) != len(EXPECTED_GLIBC_REGEX_CALLERS)
        or len(references) != len(EXPECTED_GLIBC_REGEX_CALLERS)
        or imported != EXPECTED_GLIBC_REGEX_CALLERS
        or referenced != EXPECTED_GLIBC_REGEX_CALLERS
        or evidence.get("glibc_regex_not_in_runtime_elf_imports") is not False
        or evidence.get("elf_without_dynamic_section") != []
    ):
        raise RuntimeError("unexpected glibc regex ELF callers or incomplete inventory")
    return sorted({path for path, _symbol in EXPECTED_GLIBC_REGEX_CALLERS})


def source_tree_avoids_ncurses_form_loading(root: Path) -> bool:
    files = sorted(root.rglob("*.py"))
    if not files:
        raise RuntimeError(f"Python source tree is empty: {root}")
    forbidden_loader_calls = {"CDLL", "PyDLL", "LoadLibrary", "dlopen"}
    for path in files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            raise RuntimeError(f"cannot audit dynamic library loading in {path}") from exc
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name == "curses" or alias.name.startswith("curses.") for alias in node.names):
                    return False
            elif isinstance(node, ast.ImportFrom):
                if node.module == "curses" or (node.module or "").startswith("curses."):
                    return False
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                lowered = node.value.lower()
                if any(token in lowered for token in ("libform.so", "libformw.so", "libncurses")):
                    return False
            elif isinstance(node, ast.Call):
                function = node.func
                if isinstance(function, ast.Attribute) and function.attr in forbidden_loader_calls:
                    return False
                if isinstance(function, ast.Name) and function.id in forbidden_loader_calls:
                    return False
    return True


def import_application_runtime_modules(root: Path | None = None) -> list[str]:
    """Import runtime modules with /app explicitly present on sys.path.

    This probe is executed by absolute path from a read-only bind mount, which
    makes sys.path[0] the mount directory rather than the application root.
    """
    application_root = (root or APP).resolve()
    if not application_root.is_dir():
        raise RuntimeError(f"application root is missing: {application_root}")
    application_path = str(application_root)
    if application_path not in sys.path:
        sys.path.insert(0, application_path)

    imported = []
    for module_name in APPLICATION_RUNTIME_MODULES:
        importlib.import_module(module_name)
        imported.append(module_name)
    return imported


def image_config(path: Path) -> dict:
    document = strict_json_loads(path.read_bytes())
    if not isinstance(document, list) or len(document) != 1:
        raise RuntimeError("expected one inspected runtime image")
    config = document[0].get("Config")
    if not isinstance(config, dict):
        raise RuntimeError("Docker image config missing")
    environment = config.get("Env")
    if not isinstance(environment, list):
        raise RuntimeError("Docker image environment is missing")
    values = {}
    for item in environment:
        if isinstance(item, str) and "=" in item:
            key, value = item.split("=", 1)
            values[key] = value
    if values.get("LANG") != "C.UTF-8" or values.get("LC_ALL") != "C.UTF-8":
        raise RuntimeError("runtime image locale must be pinned to C.UTF-8")
    return config


class FakeHTTPResponseSocket:
    def __init__(self, payload: bytes) -> None:
        self.text = payload
        self.file = None

    def sendall(self, _data: bytes) -> None:
        pass

    def makefile(self, mode: str, bufsize=None):
        if mode not in ("r", "rb"):
            raise http.client.UnimplementedFileMode()
        self.file = io.BytesIO(self.text)
        self.file.close = self.file_close
        return self.file

    def file_close(self) -> None:
        pass

    def close(self) -> None:
        pass

    def setsockopt(self, _level, _optname, _value) -> None:
        pass


def http_client_conflicting_content_lengths_rejected() -> bool:
    conflicting_headers = (
        b"content-length: 66",
        b"Content-length:\t\t4",
        b"Content-Length:\t600 ",
    )
    for header in conflicting_headers:
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 6\r\n"
            + header
            + b"\r\n\r\nbody\r\n"
        )
        connection = http.client.HTTPConnection("example.com")
        connection.sock = FakeHTTPResponseSocket(payload)
        connection.request("GET", "/")
        try:
            response = connection.getresponse()
        except http.client.HTTPException as exc:
            if "got conflicting Content-Length values" in str(exc):
                continue
            raise RuntimeError(
                f"conflicting Content-Length header raised {type(exc).__name__}: {exc}; "
                f"header={header!r}"
            ) from exc
        else:
            parser_code = http.client.HTTPResponse.begin.__code__
            parsed_values = response.headers.get_all("content-length", ())
            raise RuntimeError(
                f"conflicting Content-Length header was accepted: {header!r}; "
                f"parsed_values={parsed_values!r}; "
                f"parser_module={http.client.__file__!r}; "
                f"parser_code_file={parser_code.co_filename!r}; "
                f"parser_names={parser_code.co_names!r}; "
                f"parser_locals={parser_code.co_varnames!r}; "
                f"response_class={type(response)!r}; "
                f"response_class_matches={type(response) is http.client.HTTPResponse}"
            )
        finally:
            connection.close()
    return True


def http_client_redundant_content_lengths_accepted() -> bool:
    redundant_headers = (
        b"content-length: 6",
        b"Content-length:\t\t6",
        b"Content-Length:\t6 ",
        b"Content-Length: 6,\t 6\t",
    )
    for header in redundant_headers:
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Length: 6\r\n"
            + header
            + b"\r\n\r\nbody\r\n"
        )
        connection = http.client.HTTPConnection("example.com")
        connection.sock = FakeHTTPResponseSocket(payload)
        connection.request("GET", "/")
        try:
            with connection.getresponse() as response:
                normalized = header[16:].decode("ascii").lstrip(" \t")
                expected = f"6, {normalized}"
                actual_header = response.getheader("content-length")
                actual_body = response.read()
                if actual_header != expected:
                    raise RuntimeError(
                        f"duplicate Content-Length normalization mismatch: "
                        f"actual={actual_header!r}, expected={expected!r}, header={header!r}"
                    )
                if actual_body != b"body\r\n":
                    raise RuntimeError(
                        f"duplicate Content-Length body mismatch: "
                        f"actual={actual_body!r}, header={header!r}"
                    )
        finally:
            connection.close()
    return True


def http_client_patch_evidence() -> dict:
    module_path = Path(http.client.__file__).resolve()
    expected_path = HTTP_CLIENT_PATCH.resolve()
    if module_path != expected_path:
        raise RuntimeError(
            f"patched http.client not loaded: {module_path} != {expected_path}"
        )
    if not HTTP_CLIENT_PATCH.is_file():
        raise RuntimeError("patched http.client file is missing")
    rejects_conflicts = http_client_conflicting_content_lengths_rejected()
    accepts_identical = http_client_redundant_content_lengths_accepted()
    if not rejects_conflicts or not accepts_identical:
        raise RuntimeError(
            "CVE-2026-147483 HTTP parser regression probe failed: "
            f"conflicting_content_lengths_rejected={rejects_conflicts}, "
            f"identical_content_lengths_accepted={accepts_identical}, "
            f"module={module_path}, "
            f"module_sha256=sha256:{hashlib.sha256(HTTP_CLIENT_PATCH.read_bytes()).hexdigest()}"
        )
    return {
        "upstream_commit": "04a2d78c194449a288525b58f071756d183ac625",
        "module_path": str(module_path),
        "module_sha256": "sha256:" + hashlib.sha256(HTTP_CLIENT_PATCH.read_bytes()).hexdigest(),
        "conflicting_content_lengths_rejected": rejects_conflicts,
        "identical_content_lengths_accepted": accepts_identical,
    }


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit(
            "usage: openssl_reachability.py IMAGE_INSPECT.json GLIBC_EVIDENCE.json OUTPUT.json|-"
        )

    config = image_config(Path(sys.argv[1]))
    glibc_evidence = strict_json_loads(Path(sys.argv[2]).read_bytes())
    validate_glibc_regex_elf_evidence(glibc_evidence)
    if (
        not isinstance(glibc_evidence.get("rootfs_tar_sha256"), str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", glibc_evidence["rootfs_tar_sha256"])
        or glibc_evidence.get("catopen_not_in_runtime_elf_imports") is not True
        or glibc_evidence.get("catopen_undefined_imports") != []
        or glibc_evidence.get("catopen_dynamic_string_references") != []
        or glibc_evidence.get("elf_files_scanned", 0) <= 0
    ):
        raise RuntimeError("glibc catopen reachability evidence is incomplete")
    if os.getenv("LANG") != "C.UTF-8" or os.getenv("LC_ALL") != "C.UTF-8":
        raise RuntimeError("runtime LANG and LC_ALL must be fixed to C.UTF-8")
    http_patch = http_client_patch_evidence()
    if config.get("User") not in {"65532:65532", "65532"}:
        raise RuntimeError("runtime image is not configured for the Chainguard nonroot UID")
    if config.get("Entrypoint") not in (None, []):
        raise RuntimeError("runtime image must not introduce a shell entrypoint")

    if sys.version_info[:3] != (3, 15, 3):
        raise RuntimeError(f"unexpected Python runtime: {sys.version}")
    if not ssl.OPENSSL_VERSION.startswith("OpenSSL 4.0.4 "):
        raise RuntimeError(f"unexpected OpenSSL runtime: {ssl.OPENSSL_VERSION}")
    if sqlite3.sqlite_version_info != (3, 55, 0):
        raise RuntimeError(f"unexpected SQLite runtime: {sqlite3.sqlite_version}")

    # Import every production entry point and worker before inspecting the live
    # process map. This tests the application load path, not just Python startup.
    application_modules = import_application_runtime_modules()
    if not source_tree_avoids_ncurses_form_loading(APP):
        raise RuntimeError("application source contains an ncurses or dynamic-library loading path")

    # Force the interpreter's TLS, digest and SQLite modules to load their actual
    # shared-library dependencies before inspecting the process mappings.
    ssl.create_default_context()
    hashlib.sha256(b"runtime-library-probe").digest()
    with sqlite3.connect(":memory:") as connection:
        if connection.execute("select 1").fetchone() != (1,):
            raise RuntimeError("SQLite runtime probe failed")

    maps_path = Path("/proc/self/maps")
    if not maps_path.is_file():
        raise RuntimeError("process mappings unavailable")
    mappings = maps_path.read_text(encoding="utf-8", errors="replace").splitlines()
    mapped = sorted({line.split()[-1] for line in mappings if "/" in line})
    crypto_paths = [path for path in mapped if "libcrypto.so.4" in path]
    ssl_paths = [path for path in mapped if "libssl.so.4" in path]
    sqlite_paths = [path for path in mapped if "libsqlite3.so" in path]
    regex_library_paths = sorted({
        path for path in mapped
        if Path(path).name.startswith(("libform.so", "libformw.so"))
    })
    if regex_library_paths:
        raise RuntimeError(
            "glibc regex caller library is mapped by the production application: "
            + ", ".join(regex_library_paths)
        )
    if not crypto_paths or not ssl_paths or not sqlite_paths:
        raise RuntimeError("expected OpenSSL 4 and SQLite shared libraries are not mapped")

    verify_paths = ssl.get_default_verify_paths()
    ca_file = verify_paths.cafile
    ca_dir = verify_paths.capath
    ca_trust_available = bool(
        (ca_file and Path(ca_file).is_file())
        or (ca_dir and Path(ca_dir).is_dir() and any(Path(ca_dir).iterdir()))
    )
    if not ca_trust_available:
        raise RuntimeError("runtime CA trust bundle is unavailable")

    no_shell = all(command_absent(name, paths) for name, paths in {
        "sh": ("/bin/sh", "/usr/bin/sh"),
        "ash": ("/bin/ash", "/usr/bin/ash"),
        "bash": ("/bin/bash", "/usr/bin/bash"),
    }.items())
    no_package_manager = command_absent("apk", ("/sbin/apk", "/usr/bin/apk", "/bin/apk"))
    no_busybox = command_absent("busybox", ("/bin/busybox", "/usr/bin/busybox"))
    no_sqlite_cli = command_absent("sqlite3", ("/usr/bin/sqlite3", "/bin/sqlite3"))
    no_pip = distribution_absent("pip") and command_absent("pip", ("/opt/venv/bin/pip", "/usr/bin/pip"))
    no_setuptools = distribution_absent("setuptools")
    if not all((no_shell, no_package_manager, no_busybox, no_sqlite_cli, no_pip, no_setuptools)):
        raise RuntimeError("minimal runtime contains a build or shell utility")

    source_digest, _ = source_inventory(APP)
    dependency_digest, _ = source_inventory(SITE_PACKAGES)
    ssl_server_cert_absent = (
        source_tree_avoids_ssl_get_server_certificate(APP)
        and source_tree_avoids_ssl_get_server_certificate(SITE_PACKAGES)
    )
    if not ssl_server_cert_absent:
        raise RuntimeError("application source uses the vulnerable ssl.get_server_certificate API")

    evidence = {
        "schema": 1,
        "source_tree_sha256": source_digest,
        "dependency_tree_sha256": dependency_digest,
        "runtime_python": ".".join(map(str, sys.version_info[:3])),
        "runtime_openssl": ssl.OPENSSL_VERSION,
        "runtime_sqlite": sqlite3.sqlite_version,
        "runtime_uid": os.getuid(),
        "runtime_gid": os.getgid(),
        "runtime_lang": os.environ.get("LANG"),
        "runtime_lc_all": os.environ.get("LC_ALL"),
        "http_client_security_patch": http_patch,
        "glibc_catopen_evidence": glibc_evidence,
        "glibc_regex_runtime_evidence": {
            "scanner_callers": [
                {"path": path, "symbol": symbol}
                for path, symbol in sorted(
                    EXPECTED_GLIBC_REGEX_CALLERS, key=lambda item: (item[1], item[0])
                )
            ],
            "mapped_libraries": regex_library_paths,
            "source_dynamic_loading_absent": True,
            "application_modules_imported": application_modules,
        },
        "runtime_ca_file": ca_file,
        "runtime_ca_dir": ca_dir,
        "runtime_libraries": {
            "libcrypto": crypto_paths,
            "libssl": ssl_paths,
            "sqlite": sqlite_paths,
        },
        "stdlib_security_paths": {
            "ssl_get_server_certificate_absent": ssl_server_cert_absent,
        },
        "invariants": {
            "sqlite_cli_absent": no_sqlite_cli,
            "sqlite_runtime_patched": sqlite3.sqlite_version_info == (3, 55, 0),
            "openssl_runtime_verified": ssl.OPENSSL_VERSION.startswith("OpenSSL 4.0.4 "),
            "system_openssl_mapped": bool(crypto_paths and ssl_paths),
            "ca_trust_available": ca_trust_available,
            "no_shell": no_shell,
            "no_package_manager": no_package_manager,
            "no_busybox": no_busybox,
            "no_pip": no_pip,
            "no_setuptools": no_setuptools,
            "runtime_user_nonroot": os.getuid() == 65532 and os.getgid() == 65532,
            "ssl_get_server_certificate_not_in_execute_path": ssl_server_cert_absent,
            "catopen_not_in_runtime_elf_imports": glibc_evidence["catopen_not_in_runtime_elf_imports"],
            "glibc_regex_api_not_loaded_by_application": (
                not regex_library_paths and source_tree_avoids_ncurses_form_loading(APP)
            ),
            "lang_environment_fixed": os.environ.get("LANG") == "C.UTF-8" and os.environ.get("LC_ALL") == "C.UTF-8",
            "http_client_conflicting_content_lengths_rejected": http_patch["conflicting_content_lengths_rejected"],
        },
    }
    output = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if sys.argv[3] == "-":
        print(output, end="")
    else:
        Path(sys.argv[3]).write_text(output, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
