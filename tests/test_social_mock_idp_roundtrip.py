"""Google code exchange against the runner-owned mock IdP (contract §7.10).

The mock listener returns OIDC-standard `sub`/`email_verified` claims instead
of Google's `id`/`verified_email`; the callback must accept both while keeping
the verification gate fail-closed. Uses httpx.MockTransport, never a live IdP.
"""

from __future__ import annotations

import httpx
import pytest

from oauth2_server.config import Config
from oauth2_server.services.social import exchange_code, fetch_userinfo, resolve_provider_config

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"
MOCK = "http://127.0.0.1:8098"


@pytest.fixture
def mock_env(monkeypatch):
    monkeypatch.setenv("OAUTH2_ENV", "test")


async def test_mock_idp_google_code_exchange_provisions_verified_user(mock_env):
    config = Config(
        **{
            "jwt_secret": SECRET,
            "google_client_id": "conformance-dummy-client",
            "google_client_secret": "conformance-dummy-secret",
            "google_auth_url": f"{MOCK}/authorize",
            "google_token_url": f"{MOCK}/token",
            "google_userinfo_url": f"{MOCK}/userinfo",
        }
    )
    rc = resolve_provider_config(config, "google")
    assert rc is not None

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            return httpx.Response(200, json={"access_token": "mock-at"})
        if request.url.path == "/userinfo":
            assert request.headers["authorization"] == "Bearer mock-at"
            return httpx.Response(
                200,
                json={
                    "sub": "conformance-user",
                    "email": "conformance@example.test",
                    "email_verified": True,
                    "name": "Conformance User",
                },
            )
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        token = await exchange_code(client, rc, "mock-code", None)
        user = await fetch_userinfo(client, rc, token)
    assert token == "mock-at"
    assert user.provider_user_id == "conformance-user"
    assert user.email == "conformance@example.test"
    assert user.email_verified is True


async def test_mock_idp_userinfo_without_verification_is_refused(mock_env):
    config = Config(
        **{
            "jwt_secret": SECRET,
            "google_client_id": "g-id",
            "google_client_secret": "g-secret",
            "google_userinfo_url": f"{MOCK}/userinfo",
        }
    )
    rc = resolve_provider_config(config, "google")
    assert rc is not None

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"sub": "u", "email": "u@example.test"})

    from oauth2_server.services.social import ProviderError

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ProviderError, match="not verified"):
            await fetch_userinfo(client, rc, "at")
