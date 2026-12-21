"""Regression coverage for the production security gates and HTTP boundaries."""

import json
import secrets
from urllib.parse import parse_qs, urlparse

import pytest

from oauth2_server.bootstrap import seed_admin_user
from oauth2_server.errors import oauth_error
from oauth2_server.middleware_ratelimit import _send_rate_limit_rejected
from oauth2_server.routes import social
from oauth2_server.routes.authorize import _error_page
from oauth2_server.services.limiter import RateLimitResult
from tests.conftest import build_client_app
from tests.helpers import login_session
from tests.test_hybrid_flow import _hybrid_params
from tests.test_token_endpoint import run_code_flow


async def test_rate_limit_rejection_sends_compact_json_bytes():
    messages = []

    async def send(message):
        messages.append(message)

    result = RateLimitResult(allowed=False, remaining=0, limit=2, reset_at=30, retry_after=10)
    body = {"error": "rate_limited", "error_description": "réessayer"}
    await _send_rate_limit_rejected({"type": "http"}, send, body, 10, result)
    start, response = messages
    assert start["status"] == 429
    payload = response["body"]
    assert isinstance(payload, bytes)
    assert payload == json.dumps(body, separators=(",", ":")).encode("utf-8")
    assert dict(start["headers"])[b"content-length"] == str(len(payload)).encode()
    assert dict(start["headers"])[b"Retry-After"] == b"10"


@pytest.mark.parametrize(
    "stage,error,description",
    [
        ("exchange_code", "token_exchange_failed", "Token exchange failed"),
        ("fetch_userinfo", "provider_error", "User info unavailable"),
    ],
)
async def test_provider_diagnostics_stay_in_one_log_line(
    stage, error, description, monkeypatch, caplog
):
    async def exchange(*args):
        return "access"

    async def fail(*args):
        raise social.ProviderError("upstream\r\n\x00\t\x1b\x1f\x7f\x85\u2028\u2029diagnostic")

    monkeypatch.setattr(social, "exchange_code", exchange)
    monkeypatch.setattr(social, stage, fail)
    async with build_client_app(
        {"google_client_id": "g-id", "google_client_secret": "g-secret"}
    ) as client:
        login = await client.get("/auth/login/google", follow_redirects=False)
        state = parse_qs(urlparse(login.headers["location"]).query)["state"][0]
        resp = await client.get("/auth/callback/google", params={"state": state, "code": "c"})

    messages = [r.getMessage() for r in caplog.records if r.name == social.__name__]
    assert len(messages) == 1
    assert messages[0].endswith("Google: upstreamdiagnostic")
    assert resp.status_code == 400
    assert resp.json() == {"error": error, "error_description": description}


@pytest.mark.parametrize(
    "description,expected",
    [
        ("Missing\r\n\x00\x7f response_type", "Missing response_type"),
        ("JAR HS256 verification failed: private", "JAR HS256 verification failed: invalid token"),
        ("assertion validation failed: private", "assertion validation failed: invalid token"),
        ("DPoP proof signature invalid: private", "DPoP proof signature invalid: invalid token"),
        ("Missing parameter: scope", "Missing parameter: scope"),
    ],
)
def test_public_descriptions(description, expected):
    for response in (
        _error_page(400, "invalid_request", description),
        oauth_error("invalid_request", description),
    ):
        assert json.loads(bytes(response.body)) == {
            "error": "invalid_request",
            "error_description": expected,
        }


async def test_seed_warning_does_not_name_or_log_credential(client_app, caplog):
    short = secrets.token_hex(3)
    config = client_app.app.state.config.model_copy(update={"seed_password": short})
    assert not await seed_admin_user(client_app.storage, config)
    assert "seed admin user skipped" in caplog.text
    assert "OAUTH2_SEED_PASSWORD" not in caplog.text
    assert short not in caplog.text


@pytest.mark.parametrize("endpoint", ["authorize", "token"])
async def test_mint_errors_are_private(client_app, monkeypatch, endpoint):
    def fail(*args, **kwargs):
        raise ValueError("private diagnostic")

    monkeypatch.setattr(f"oauth2_server.routes.{endpoint}.mint_id_token", fail)
    if endpoint == "authorize":
        await login_session(client_app)
        resp = await client_app.get("/oauth/authorize", params=_hybrid_params())
    else:
        resp, _ = await run_code_flow(client_app)
    assert resp.status_code == 500
    assert resp.json() == {"error": "server_error", "error_description": "ID token issuance failed"}
