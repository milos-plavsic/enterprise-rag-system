"""Exchange a GitHub Actions OIDC token for a short-lived DHI registry token.

The Docker access token is never placed in argv, GitHub outputs, or artifacts.
It is sent to docker login through stdin and stored only in an ephemeral
DOCKER_CONFIG directory under RUNNER_TEMP.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

AUDIENCE = "https://identity.docker.com"
EXCHANGE_URL = "https://identity.docker.com/oauth/token"
MAX_RESPONSE_BYTES = 65_536
MAX_TOKEN_LENGTH = 16_384
BEARER_TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+={0,}\Z")


class OIDCLoginError(RuntimeError):
    """A safe-to-display error that never includes tokens or response bodies."""


def verified_https_context() -> ssl.SSLContext:
    """Return a certificate- and hostname-verified TLS 1.2+ context."""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def _read_json_response(response) -> dict:
    raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise OIDCLoginError("OIDC provider returned an oversized response")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise OIDCLoginError("OIDC provider returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise OIDCLoginError("OIDC provider returned an invalid response")
    return value


def _https_json_request(
    url: str,
    *,
    allowed_host: str | None,
    github_actions_host: bool = False,
    method: str,
    headers: dict[str, str],
    body: bytes | None = None,
) -> dict:
    """Make a bounded TLS-verified request to one explicitly trusted HTTPS host."""
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        raise OIDCLoginError("OIDC endpoint URL contains an invalid port") from None

    github_host_ok = github_actions_host and host == "pipelines.actions.githubusercontent.com"
    fixed_host_ok = allowed_host is not None and host == allowed_host
    if (
        parsed.scheme != "https"
        or not (fixed_host_ok or github_host_ok)
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise OIDCLoginError("OIDC endpoint URL is not an approved HTTPS destination")

    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query

    connection = http.client.HTTPSConnection(
        host,
        port=443,
        timeout=15,
        context=verified_https_context(),
    )
    try:
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            raise OIDCLoginError(f"OIDC provider request failed with HTTP {response.status}")
        return _read_json_response(response)
    except OIDCLoginError:
        raise
    except (http.client.HTTPException, OSError, TimeoutError):
        raise OIDCLoginError("OIDC provider request failed") from None
    finally:
        connection.close()

def _validated_bearer_token(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_TOKEN_LENGTH
        or BEARER_TOKEN.fullmatch(value) is None
    ):
        raise OIDCLoginError(f"{label} is missing or malformed")
    return value

def request_github_identity_token(environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    request_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    if not request_url:
        raise OIDCLoginError("GitHub Actions OIDC request context is unavailable")
    request_token = _validated_bearer_token(
        env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", ""),
        "GitHub Actions OIDC request token",
    )

    parsed = urlsplit(request_url)
    query = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)
             if key != "audience"]
    query.append(("audience", AUDIENCE))
    url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))
    value = _https_json_request(
        url,
        allowed_host=None,
        github_actions_host=True,
        method="GET",
        headers={
            "Authorization": f"Bearer {request_token}",
            "Accept": "application/json",
        },
    )

    return _validated_bearer_token(value.get("value"), "GitHub OIDC identity token")


def exchange_docker_token(identity_token: str, connection_id: str) -> str:
    if not identity_token or not connection_id:
        raise OIDCLoginError("Docker OIDC exchange requires an identity token and connection ID")
    identity_token = _validated_bearer_token(identity_token, "GitHub OIDC identity token")
    form = urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
        "subject_token": identity_token,
        "connection_id": connection_id,
        "expires_in": "300",
    }).encode("ascii")
    value = _https_json_request(
        EXCHANGE_URL,
        allowed_host="identity.docker.com",
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        body=form,
    )

    return _validated_bearer_token(value.get("access_token"), "Docker OIDC access token")


def _mask(token: str) -> None:
    escaped = token.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::add-mask::{escaped}", flush=True)


def docker_login(
    organization: str,
    access_token: str,
    docker_config: str,
    runner_temp: str,
) -> None:
    if not organization:
        raise OIDCLoginError("Docker login requires an organization namespace and access token")
    access_token = _validated_bearer_token(access_token, "Docker OIDC access token")
    temp_root = Path(runner_temp).resolve()
    config_path = Path(docker_config)
    if not config_path.is_absolute():
        raise OIDCLoginError("Docker config path must be absolute")
    config_parent = config_path.parent.resolve()
    if not config_parent.is_relative_to(temp_root):
        raise OIDCLoginError("Docker config must be inside the ephemeral runner temp directory")
    if config_path.exists() or config_path.is_symlink():
        raise OIDCLoginError("Ephemeral Docker config path already exists")
    config_path.mkdir(mode=0o700, parents=False)
    os.chmod(config_path, 0o700)

    try:
        result = subprocess.run(
            ["docker", "login", "dhi.io", "--username", organization, "--password-stdin"],
            input=access_token,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        shutil.rmtree(config_path, ignore_errors=True)
        raise OIDCLoginError("Docker registry login could not be completed") from None
    if result.returncode != 0:
        shutil.rmtree(config_path, ignore_errors=True)
        raise OIDCLoginError(f"Docker registry login failed with exit code {result.returncode}")


def main() -> int:
    organization = os.environ.get("DOCKER_ORG", "")
    connection_id = os.environ.get("DOCKER_OIDC_CONNECTION_ID", "")
    docker_config = os.environ.get("DOCKER_CONFIG", "")
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    if not all((organization, connection_id, docker_config, runner_temp)):
        raise OIDCLoginError("Set DOCKER_ORG, DOCKER_OIDC_CONNECTION_ID, DOCKER_CONFIG and RUNNER_TEMP")

    identity_token = request_github_identity_token()
    _mask(identity_token)
    access_token = exchange_docker_token(identity_token, connection_id)
    _mask(access_token)
    docker_login(organization, access_token, docker_config, runner_temp)
    print("Authenticated to dhi.io using a short-lived Docker OIDC token.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except OIDCLoginError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)
