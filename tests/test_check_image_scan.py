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
