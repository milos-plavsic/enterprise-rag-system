import json

import pytest

from scripts.check_image_scan import main


def report():
    return {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2099-1234",
                "severity": "High",
                "fix": {"state": "not-fixed", "versions": []},
            },
            "artifact": {
                "name": "example-package",
                "version": "1.0",
                "type": "apk",
            },
        }]
    }


def test_scanner_policy_reads_valid_json(tmp_path, capsys):
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(report()), encoding="utf-8")
    assert main(path) == 1
    assert "CVE-2099-1234" in capsys.readouterr().out


def test_scanner_policy_rejects_duplicate_top_level_key(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text('{"matches":[],"matches":[{}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        main(path)


def test_scanner_policy_rejects_duplicate_nested_severity_key(tmp_path):
    path = tmp_path / "scan.json"
    path.write_text(
        '{"matches":[{"vulnerability":{"severity":"Low","severity":"High",'
        '"id":"CVE-2099-1234","fix":{"state":"not-fixed","versions":[]}},'
        '"artifact":{"name":"pkg","version":"1","type":"apk"}}]}',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        main(path)

@pytest.mark.parametrize("cve", [
    "CVE-2026-119373",
    "CVE-2026-119374",
    "CVE-2026-119379",
])
def test_debian_sqlite_3541_fixed_cves_are_exactly_dispositioned(tmp_path, capsys, cve):
    row = report()["matches"][0]
    row["vulnerability"]["id"] = cve
    row["artifact"].update({
        "name": "libsqlite3-0",
        "version": "3.54.1-2",
        "type": "deb",
    })
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"matches": [row]}), encoding="utf-8")
    assert main(path) == 0
    assert cve in capsys.readouterr().out


def test_debian_sqlite_disposition_does_not_cover_old_package_version(tmp_path, capsys):
    row = report()["matches"][0]
    row["vulnerability"]["id"] = "CVE-2026-119373"
    row["artifact"].update({
        "name": "libsqlite3-0",
        "version": "3.46.1-7+deb13u2+dhi6",
        "type": "deb",
    })
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"matches": [row]}), encoding="utf-8")
    assert main(path) == 1
    assert "CVE-2026-119373" in capsys.readouterr().out


def test_debian_sqlite_cli_cve_does_not_cover_cli_package(tmp_path, capsys):
    row = report()["matches"][0]
    row["vulnerability"]["id"] = "CVE-2026-119586"
    row["artifact"].update({
        "name": "sqlite3",
        "version": "3.54.1-2",
        "type": "deb",
    })
    path = tmp_path / "scan.json"
    path.write_text(json.dumps({"matches": [row]}), encoding="utf-8")
    assert main(path) == 1
    assert "CVE-2026-119586" in capsys.readouterr().out
