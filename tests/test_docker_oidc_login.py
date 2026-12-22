"""Security regression tests for Docker's short-lived OIDC login helper."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs

import pytest

from scripts import docker_oidc_login as login


class Response:
    def __init__(self, payload: bytes | dict, status: int = 200):
        self.payload = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self, limit: int) -> bytes:
        return self.payload[:limit]


class FakeHTTPSConnection:
    instances = []
    response = Response({"value": "github-identity-token"})

    def __init__(self, host: str, *, port: int, timeout: int, context):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.request_args = None
        self.closed = False
        type(self).instances.append(self)

    def request(self, method: str, target: str, *, body=None, headers=None):
        self.request_args = (method, target, body, headers)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


def install_fake_https(monkeypatch, response: Response) -> None:
    FakeHTTPSConnection.instances = []
    FakeHTTPSConnection.response = response
    monkeypatch.setattr(login.http.client, "HTTPSConnection", FakeHTTPSConnection)


def test_github_identity_request_uses_docker_audience_and_validated_https_host(monkeypatch):
    install_fake_https(monkeypatch, Response({"value": "github-identity-token"}))

    token = login.request_github_identity_token({
        "ACTIONS_ID_TOKEN_REQUEST_URL": (
            "https://pipelines.actions.githubusercontent.com/_apis/oidc?x=y&audience=wrong"
        ),
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "github-request-token",
    })

    connection = FakeHTTPSConnection.instances[0]
    method, target, body, headers = connection.request_args
    assert token == "github-identity-token"
    assert connection.host == "pipelines.actions.githubusercontent.com"
    assert connection.port == 443
    assert connection.timeout == 15
    assert method == "GET"
    assert body is None
    assert parse_qs(target.partition("?")[2]) == {
        "x": ["y"],
        "audience": [login.AUDIENCE],
    }
    assert headers["Authorization"] == "Bearer github-request-token"
    assert headers["Accept"] == "application/json"
    assert connection.context.check_hostname is True
    assert connection.context.verify_mode == login.ssl.CERT_REQUIRED
    assert connection.context.minimum_version == login.ssl.TLSVersion.TLSv1_2
    assert connection.closed is True


@pytest.mark.parametrize(
    "url",
    [
        "http://pipelines.actions.githubusercontent.com/_apis/oidc",
        "https://attacker.example/_apis/oidc",
        "https://pipelines.actions.githubusercontent.com.evil.example/_apis/oidc",
        "https://evil.actions.githubusercontent.com/_apis/oidc",
        "https://pipelines.actions.githubusercontent.com:8443/_apis/oidc",
        "https://user@pipelines.actions.githubusercontent.com/_apis/oidc",
    ],
)
def test_github_identity_request_rejects_unapproved_endpoint_before_connecting(monkeypatch, url):
    install_fake_https(monkeypatch, Response({"value": "must-not-be-used"}))
    with pytest.raises(login.OIDCLoginError, match="approved HTTPS destination"):
        login.request_github_identity_token({
            "ACTIONS_ID_TOKEN_REQUEST_URL": url,
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "github-request-token",
        })
    assert FakeHTTPSConnection.instances == []


def test_docker_exchange_uses_required_token_exchange_grant_and_fixed_endpoint(monkeypatch):
    install_fake_https(monkeypatch, Response({
        "access_token": "docker-short-lived-token",
        "expires_in": 300,
    }))

    token = login.exchange_docker_token("github-identity-token", "connection-id")

    connection = FakeHTTPSConnection.instances[0]
    method, target, body, headers = connection.request_args
    assert token == "docker-short-lived-token"
    assert connection.host == "identity.docker.com"
    assert method == "POST"
    assert target == "/oauth/token"
    assert parse_qs(body.decode("ascii")) == {
        "grant_type": ["urn:ietf:params:oauth:grant-type:token-exchange"],
        "subject_token_type": ["urn:ietf:params:oauth:token-type:id_token"],
        "subject_token": ["github-identity-token"],
        "connection_id": ["connection-id"],
        "expires_in": ["300"],
    }
    assert headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert headers["Accept"] == "application/json"
    assert connection.closed is True


def test_github_identity_response_rejects_non_bearer_token_before_return(monkeypatch):
    install_fake_https(monkeypatch, Response({
        "value": "token\n::warning::injected-workflow-command"
    }))
    with pytest.raises(login.OIDCLoginError, match="missing or malformed"):
        login.request_github_identity_token({
            "ACTIONS_ID_TOKEN_REQUEST_URL": "https://pipelines.actions.githubusercontent.com/_apis/oidc",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "github-request-token",
        })


def test_docker_exchange_rejects_invalid_access_token(monkeypatch):
    install_fake_https(monkeypatch, Response({
        "access_token": "token\n::warning::injected-workflow-command"
    }))
    with pytest.raises(login.OIDCLoginError, match="missing or malformed"):
        login.exchange_docker_token("github-identity-token", "connection-id")

def test_docker_exchange_rejects_missing_identity_or_connection():
    with pytest.raises(login.OIDCLoginError, match="identity token and connection ID"):
        login.exchange_docker_token("", "connection-id")
    with pytest.raises(login.OIDCLoginError, match="identity token and connection ID"):
        login.exchange_docker_token("github-identity-token", "")


@pytest.mark.parametrize(
    "response",
    [
        Response(b"x" * (login.MAX_RESPONSE_BYTES + 1)),
        Response(b"not-json"),
        Response([]),
    ],
)
def test_oidc_response_is_bounded_and_must_be_a_json_object(monkeypatch, response):
    install_fake_https(monkeypatch, response)
    with pytest.raises(login.OIDCLoginError):
        login.exchange_docker_token("github-identity-token", "connection-id")
    assert FakeHTTPSConnection.instances[0].closed is True


def test_exchange_failure_does_not_echo_response_body_or_token(monkeypatch):
    install_fake_https(monkeypatch, Response(
        {"error": "private-token-must-not-leak"},
        status=401,
    ))
    with pytest.raises(login.OIDCLoginError, match="HTTP 401") as exc:
        login.exchange_docker_token("sensitive-github-token", "connection-id")
    assert "sensitive-github-token" not in str(exc.value)
    assert "private-token-must-not-leak" not in str(exc.value)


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


def test_docker_login_rejects_failed_cli_and_removes_ephemeral_config(tmp_path, monkeypatch, capsys):
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    config = runner_temp / "docker-config"

    class Result:
        returncode = 1
        stdout = ""
        stderr = "denied"

    monkeypatch.setattr(login.subprocess, "run", lambda *_args, **_kwargs: Result())
    with pytest.raises(login.OIDCLoginError, match="exit code 1"):
        login.docker_login("example-org", "private-access-token", str(config), str(runner_temp))
    assert not config.exists()
    assert "private-access-token" not in capsys.readouterr().out


def test_docker_login_removes_config_when_docker_command_times_out(tmp_path, monkeypatch):
    import subprocess

    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    config = runner_temp / "docker-config"

    def timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired("docker login", 30)

    monkeypatch.setattr(login.subprocess, "run", timeout)
    with pytest.raises(login.OIDCLoginError, match="could not be completed"):
        login.docker_login("example-org", "private-access-token", str(config), str(runner_temp))
    assert not config.exists()
