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
        # These are exact package/version dispositions, not general CVE waivers.
        # SQLite upstream records 119373/119374/119379 fixed in 3.54.0 and
        # 119586 as a CLI-only issue, not a defect in the core library:
        # https://www.sqlite.org/cves.html
        package_key = (vulnerability["id"], package["name"], package["version"], package["type"])
        if package_key in {
            ("CVE-2026-119586", "sqlite-libs", "3.54.1-r0", "apk"),
            ("CVE-2026-119586", "sqlite-libs", "3.54.1-r2", "apk"),
        }:
            print("CVE-2026-119586: not affected (sqlite-libs is the core library; the vulnerable CLI is a separate package).")
            continue
        if package_key == ("CVE-2026-119586", "libsqlite3-0", "3.54.1-2", "deb"):
            print("CVE-2026-119586: not affected (libsqlite3-0 is the core library; CLI absent).")
            continue
        if package_key in {
            ("CVE-2026-119373", "libsqlite3-0", "3.54.1-2", "deb"),
            ("CVE-2026-119374", "libsqlite3-0", "3.54.1-2", "deb"),
            ("CVE-2026-119379", "libsqlite3-0", "3.54.1-2", "deb"),
        }:
            print(f"{vulnerability['id']}: fixed upstream in SQLite 3.54.0; exact libsqlite3-0 3.54.1-2 package.")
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
