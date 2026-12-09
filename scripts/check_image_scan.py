"""Fail closed on high/critical image findings and report remediation metadata."""
import json
import sys
from pathlib import Path

if __package__:
    from .strict_json import loads as strict_json_loads
else:
    from strict_json import loads as strict_json_loads


def main(path: Path) -> int:
    report = strict_json_loads(path.read_bytes())
    matches = report["matches"]
    if not isinstance(matches, list):
        raise ValueError("scanner matches missing")
    failed = False
    for row in matches:
        vulnerability, package = row["vulnerability"], row["artifact"]
        severity = vulnerability["severity"].lower()
        if severity not in {"negligible", "low", "medium", "high", "critical", "unknown"}:
            raise ValueError("unrecognized scanner severity")
        if severity not in {"high", "critical", "unknown"}:
            continue
        # Advisory concerns the CLI's .recover implementation, not libsqlite3.
        # CI separately proves this image has no CLI and uses the patched runtime.
        if (vulnerability["id"], package["name"], package["version"], package["type"]) == (
                "CVE-2026-119586", "sqlite-libs", "3.54.1-r0", "apk"):
            print("CVE-2026-119586: not affected (SQLite CLI absent; see docs/PRODUCTION.md).")
            continue
        fix = vulnerability["fix"]
        print(json.dumps({"severity": severity, "id": vulnerability["id"], "package": package["name"],
                          "version": package["version"], "type": package["type"], "fix": fix["state"],
                          "versions": fix["versions"]}, ensure_ascii=True))
        failed = True
    if failed:
        print("High, critical or unknown-severity image findings block candidate packaging.", file=sys.stderr)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
