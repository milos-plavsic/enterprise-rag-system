"""Security regression tests for Docker's short-lived OIDC login helper."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from scripts import docker_oidc_login as login


class Response:
    def __init__(self, payload: dict):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, limit: int):
        return self.payload[:limit]


def test_github_identity_request_uses_the_docker_audience(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return Response({"value": "github-identity-token"})

    monkeypatch.setattr(login, "urlopen", fake_urlopen)
    token = login.request_github_identity_token({
        "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.githubusercontent.com/?x=y",
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "github-request-token",
    })

    request = captured["request"]
    assert token == "github-identity-token"
    assert parse_qs(urlsplit(request.full_url).query) == {"x": ["y"], "audience": [login.AUDIENCE]}
    assert request.get_header("Authorization") == "Bearer github-request-token"
    assert captured["timeout"] == 15


def test_docker_exchange_uses_the_required_token_exchange_grant(monkeypatch):
    captured = {}

    def fake_urlopen(request, timeout):
        captured["request"] = request
        captured["timeout"] = timeout
        return Response({"access_token": "docker-short-lived-token", "expires_in": 300})

    monkeypatch.setattr(login, "urlopen", fake_urlopen)
    token = login.exchange_docker_token("github-identity-token", "connection-id")

    request = captured["request"]
    form = parse_qs(request.data.decode("ascii"))
    assert token == "docker-short-lived-token"
    assert form == {
        "grant_type": ["urn:ietf:params:oauth:grant-type:token-exchange"],
        "subject_token_type": ["urn:ietf:params:oauth:token-type:id_token"],
        "subject_token": ["github-identity-token"],
        "connection_id": ["connection-id"],
        "expires_in": ["300"],
    }
    assert request.full_url == login.EXCHANGE_URL
    assert captured["timeout"] == 15


def test_docker_login_passes_token_only_on_stdin_and_uses_ephemeral_config(tmp_path, monkeypatch):
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    config = runner_temp / "docker-config"
    captured = {}

    class Result:
        returncode = 0
        stdout = "Login Succeeded"
        stderr = ""

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["kwargs"] = kwargs
        return Result()

    monkeypatch.setattr(login.subprocess, "run", fake_run)
    login.docker_login("example-org", "docker-secret-token", str(config), str(runner_temp))

    assert captured["command"] == [
        "docker", "login", "dhi.io", "--username", "example-org", "--password-stdin"
    ]
    assert captured["kwargs"]["input"] == "docker-secret-token"
    assert captured["kwargs"]["capture_output"] is True
    assert captured["kwargs"]["timeout"] == 30
    assert "docker-secret-token" not in " ".join(captured["command"])
    assert config.is_dir()
    assert config.stat().st_mode & 0o777 == 0o700


def test_docker_login_rejects_config_outside_runner_temp(tmp_path):
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    outside = tmp_path / "outside" / "docker-config"

    with pytest.raises(login.OIDCLoginError, match="inside the ephemeral runner temp"):
        login.docker_login("example-org", "token", str(outside), str(runner_temp))


def test_docker_login_rejects_preexisting_or_symlink_config(tmp_path):
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    config = runner_temp / "docker-config"
    config.mkdir()

    with pytest.raises(login.OIDCLoginError, match="already exists"):
        login.docker_login("example-org", "token", str(config), str(runner_temp))


def test_exchange_failure_does_not_echo_response_body_or_token(monkeypatch):
    from urllib.error import HTTPError

    def fail(_request, timeout):
        raise HTTPError(login.EXCHANGE_URL, 401, "unauthorized", {}, None)

    monkeypatch.setattr(login, "urlopen", fail)
    with pytest.raises(login.OIDCLoginError, match="HTTP 401") as exc:
        login.exchange_docker_token("sensitive-github-token", "connection-id")
    assert "sensitive-github-token" not in str(exc.value)


def test_docker_cli_failure_does_not_echo_access_token(tmp_path, monkeypatch, capsys):
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    config = runner_temp / "docker-config"

    class Result:
        returncode = 1
        stdout = ""
        stderr = "denied"

    def fake_run(_command, **_kwargs):
        return Result()

    monkeypatch.setattr(login.subprocess, "run", fake_run)
    with pytest.raises(login.OIDCLoginError, match="exit code 1"):
        login.docker_login("example-org", "private-access-token", str(config), str(runner_temp))
    assert not config.exists()
    assert "private-access-token" not in capsys.readouterr().out
