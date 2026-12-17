"""Strict parser for Debian dpkg status database records."""
from __future__ import annotations

import re

_FIELD = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]*):(?: (.*))?$")


def parse_status(text: str, package_name: str) -> tuple[str, str]:
    """Return (Version, Status) for exactly one package record.

    Reject malformed records and duplicate fields rather than selecting an
    arbitrary occurrence. Continuation lines follow Debian control-file rules.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("dpkg status database is empty or not text")
    if not isinstance(package_name, str) or not package_name.strip():
        raise ValueError("package name must be a non-empty string")

    records: list[dict[str, str]] = []
    fields: dict[str, str] = {}

    def finish_record() -> None:
        nonlocal fields
        if not fields:
            return
        package = fields.get("Package")
        if not isinstance(package, str) or not package or "\n" in package:
            raise ValueError("malformed dpkg status record: Package field missing or invalid")
        records.append(fields)
        fields = {}

    for line_number, line in enumerate(text.splitlines(), start=1):
        if line == "":
            finish_record()
            continue
        if line.startswith((" ", "\t")):
            if not fields:
                raise ValueError(f"malformed dpkg status continuation at line {line_number}")
            field_name = next(reversed(fields))
            fields[field_name] += "\n" + line[1:]
            continue
        match = _FIELD.fullmatch(line)
        if match is None:
            raise ValueError(f"malformed dpkg status field at line {line_number}")
        field_name, value = match.group(1), match.group(2) or ""
        if field_name in fields:
            raise ValueError(f"duplicate dpkg status field {field_name!r} at line {line_number}")
        fields[field_name] = value

    finish_record()
    matches = [record for record in records if record.get("Package") == package_name]
    if len(matches) != 1:
        raise ValueError(
            f"expected exactly one dpkg status record for {package_name!r}; found {len(matches)}"
        )
    record = matches[0]
    version = record.get("Version")
    status = record.get("Status")
    if not isinstance(version, str) or not version or "\n" in version:
        raise ValueError(f"dpkg status record for {package_name!r} has no valid Version")
    if not isinstance(status, str) or not status or "\n" in status:
        raise ValueError(f"dpkg status record for {package_name!r} has no valid Status")
    return version, status
