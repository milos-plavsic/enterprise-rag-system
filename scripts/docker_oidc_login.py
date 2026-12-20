"""Exchange a GitHub Actions OIDC token for a short-lived DHI registry token.

The Docker access token is never placed in argv, GitHub outputs, or artifacts.
It is sent to docker login through stdin and stored only in an ephemeral
DOCKER_CONFIG directory under RUNNER_TEMP.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

AUDIENCE = "https://identity.docker.com"
EXCHANGE_URL = "https://identity.docker.com/oauth/token"
MAX_RESPONSE_BYTES = 65_536


class OIDCLoginError(RuntimeError):
    """A safe-to-display error that never includes tokens or response bodies."""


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


def request_github_identity_token(environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    request_url = env.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    request_token = env.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
    if not request_url or not request_token:
        raise OIDCLoginError("GitHub Actions OIDC request context is unavailable")

    parsed = urlsplit(request_url)
    query = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)
             if key != "audience"]
    query.append(("audience", AUDIENCE))
    url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), parsed.fragment))
    request = Request(
        url,
        headers={
            "Authorization": f"Bearer {request_token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urlopen(request, timeout=15) as response:
            value = _read_json_response(response)
    except HTTPError as exc:
        raise OIDCLoginError(f"GitHub OIDC token request failed with HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError):
        raise OIDCLoginError("GitHub OIDC token request failed") from None

    token = value.get("value")
    if not isinstance(token, str) or not token:
        raise OIDCLoginError("GitHub OIDC response did not contain an identity token")
    return token


def exchange_docker_token(identity_token: str, connection_id: str) -> str:
    if not identity_token or not connection_id:
        raise OIDCLoginError("Docker OIDC exchange requires an identity token and connection ID")
    form = urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token_type": "urn:ietf:params:oauth:token-type:id_token",
        "subject_token": identity_token,
        "connection_id": connection_id,
        "expires_in": "300",
    }).encode("ascii")
    request = Request(
        EXCHANGE_URL,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            value = _read_json_response(response)
    except HTTPError as exc:
        raise OIDCLoginError(f"Docker OIDC token exchange failed with HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError):
        raise OIDCLoginError("Docker OIDC token exchange failed") from None

    token = value.get("access_token")
    if not isinstance(token, str) or not token:
        raise OIDCLoginError("Docker OIDC exchange returned no access token")
    return token


def _mask(token: str) -> None:
    # OIDC JWTs are base64url strings; no workflow-command escaping is needed.
    print(f"::add-mask::{token}", flush=True)


def docker_login(
    organization: str,
    access_token: str,
    docker_config: str,
    runner_temp: str,
) -> None:
    if not organization or not access_token:
        raise OIDCLoginError("Docker login requires an organization namespace and access token")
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
