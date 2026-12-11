"""RED tests: social login's outbound HTTP must pass through the outbound guard.

Public https endpoints keep resolve-then-pin behaviour; loopback http endpoints
are admitted only when the provider config carries the explicit allow flag
(conformance/test only). No live network is contacted: httpx.MockTransport +
patched resolve_host.
"""

from __future__ import annotations

import httpx
import pytest

from oauth2_server.services import outbound
from oauth2_server.services import social

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"


def _rc(
    authorize_url="https://accounts.google.com/o/oauth2/v2/auth",
    token_url="https://oauth2.googleapis.com/token",
    userinfo_url="https://www.googleapis.com/oauth2/v2/userinfo",
    allow_insecure=False,
):
    return social.ProviderRuntimeConfig(
        provider="google",
        client_id="g-id",
        client_secret="g-secret",
        redirect_uri="http://localhost:8080/auth/callback/google",
        authorize_url=authorize_url,
        token_url=token_url,
        userinfo_url=userinfo_url,
        scope="openid email profile",
        pkce=True,
        allow_insecure_provider_endpoints=allow_insecure,
        endpoints_overridden=True,
    )


async def test_loopback_token_exchange_allowed_with_explicit_flag(monkeypatch):
    seen = []

    async def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={"access_token": "mock-at"})

    monkeypatch.setattr(outbound, "resolve_host", _public)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=10)
    rc = _rc(token_url="http://127.0.0.1:8098/token", allow_insecure=True)
    token = await social.exchange_code(client, rc, "mock-code", None)
    assert token == "mock-at"
    assert seen and "/token" in seen[0]


async def test_loopback_token_exchange_refused_without_flag(monkeypatch):
    async def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("request should never leave the guard")

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=10)
    rc = _rc(token_url="http://127.0.0.1:8098/token", allow_insecure=False)
    with pytest.raises(social.ProviderError):
        await social.exchange_code(client, rc, "mock-code", None)


async def test_secret_evaluation_public_https_uses_pinned_target(monkeypatch):
    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "93.184.216.34"
        assert request.headers["host"] == "oauth2.googleapis.com"
        return httpx.Response(200, json={"access_token": "at"})

    monkeypatch.setattr(outbound, "resolve_host", _public)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=10)
    token = await social.exchange_code(client, _rc(), "code", None)
    assert token == "at"


async def test_guard_refuses_non_loopback_http_even_with_flag():
    client = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    from oauth2_server.services.outbound import OutboundTargetError, get_from_social_endpoint

    with pytest.raises(OutboundTargetError):
        await get_from_social_endpoint(
            client, "http://evil.example/userinfo", headers={}, allow_insecure=True
        )
    await client.aclose()


async def _public(host, port):
    return ["93.184.216.34"]
