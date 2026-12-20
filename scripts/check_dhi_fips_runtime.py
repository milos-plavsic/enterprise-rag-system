"""Fail-closed runtime checks for the DHI FIPS Python candidate."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import ssl
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import hashes

assert sys.version_info[:3] == (3, 15, 3), sys.version

hashlib_md5_disabled = False
try:
    hashlib.md5(b"FIPS-runtime-check")  # nosec B324: intentional FIPS negative test; must be rejected
except ValueError:
    hashlib_md5_disabled = True

cryptography_md5_disabled = False
try:
    digest = hashes.Hash(hashes.MD5())  # nosec B303: intentional FIPS negative test; must be rejected
    digest.update(b"FIPS-runtime-check")
    digest.finalize()
except UnsupportedAlgorithm:
    cryptography_md5_disabled = True

openssl_python = ssl.OPENSSL_VERSION
openssl_cryptography = backend.openssl_version_text()
assert openssl_cryptography == openssl_python, (
    openssl_python,
    openssl_cryptography,
)
assert hashlib_md5_disabled, "Python hashlib did not enforce FIPS restrictions"
assert cryptography_md5_disabled, "cryptography did not enforce FIPS restrictions"
assert sqlite3.sqlite_version_info >= (3, 54, 1), sqlite3.sqlite_version
assert os.getuid() == os.getgid() == 65532

for executable in ("sqlite3", "apk", "busybox", "sh", "pip"):
    assert shutil.which(executable) is None, executable

assert importlib.util.find_spec("pip") is None
assert importlib.util.find_spec("setuptools") is None

print(
    json.dumps(
        {
            "python": sys.version,
            "sqlite": sqlite3.sqlite_version,
            "openssl_python": openssl_python,
            "openssl_cryptography": openssl_cryptography,
            "hashlib_md5_disabled": hashlib_md5_disabled,
            "cryptography_md5_disabled": cryptography_md5_disabled,
            "uid": os.getuid(),
            "gid": os.getgid(),
            "sqlite_cli": shutil.which("sqlite3"),
            "apk": shutil.which("apk"),
            "busybox": shutil.which("busybox"),
            "shell": shutil.which("sh"),
            "pip": shutil.which("pip"),
        },
        sort_keys=True,
    )
)
