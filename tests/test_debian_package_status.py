"""Adversarial tests for Debian dpkg status database parsing."""
import pytest

from scripts.debian_package_status import parse_status


def _status(package="libsqlite3-0", version="3.54.1-2", state="install ok installed"):
    return f"Package: {package}\nStatus: {state}\nVersion: {version}\nArchitecture: amd64\n"


def test_parses_installed_debian_package_record():
    assert parse_status(_status(), "libsqlite3-0") == ("3.54.1-2", "install ok installed")


def test_ignores_other_package_records_without_confusing_target():
    text = _status("libc6", "2.36-9") + "\n" + _status()
    assert parse_status(text, "libsqlite3-0") == ("3.54.1-2", "install ok installed")


def test_rejects_missing_package_record():
    with pytest.raises(ValueError, match="found 0"):
        parse_status(_status("libc6"), "libsqlite3-0")


def test_rejects_duplicate_target_package_records():
    with pytest.raises(ValueError, match="found 2"):
        parse_status(_status() + "\n" + _status(), "libsqlite3-0")


def test_rejects_duplicate_fields_in_any_record():
    with pytest.raises(ValueError, match="duplicate dpkg status field 'Version'"):
        parse_status(_status() + "Version: 3.54.1-3\n", "libsqlite3-0")


@pytest.mark.parametrize("text", [
    "Package: libsqlite3-0\nnot a field\nVersion: 3.54.1-2\nStatus: install ok installed\n",
    " orphan continuation\nPackage: libsqlite3-0\nVersion: 3.54.1-2\nStatus: install ok installed\n",
    "Package: libsqlite3-0\nVersion: 3.54.1-2\nStatus: install ok installed\nPackage: libc6\n",
])
def test_rejects_malformed_records(text):
    with pytest.raises(ValueError):
        parse_status(text, "libsqlite3-0")


def test_rejects_missing_version_or_status():
    with pytest.raises(ValueError, match="Version"):
        parse_status("Package: libsqlite3-0\nStatus: install ok installed\n", "libsqlite3-0")
    with pytest.raises(ValueError, match="Status"):
        parse_status("Package: libsqlite3-0\nVersion: 3.54.1-2\n", "libsqlite3-0")


def test_returns_noninstalled_state_for_caller_to_reject():
    assert parse_status(_status(state="deinstall ok config-files"), "libsqlite3-0") == (
        "3.54.1-2", "deinstall ok config-files"
    )


def test_rejects_empty_database_and_invalid_package_name():
    with pytest.raises(ValueError, match="empty"):
        parse_status("", "libsqlite3-0")
    with pytest.raises(ValueError, match="package name"):
        parse_status(_status(), " ")
