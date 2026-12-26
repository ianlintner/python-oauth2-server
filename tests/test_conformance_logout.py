"""Conformance-mode loopback logout targets (D4).

Companion to `tests/test_conformance_mode.py`: seed loading for a loopback
`http://` back-channel receiver, the live POST to it in conformance mode, and
the fact that the strict SSRF guard is what every non-conformance path uses.
"""

from __future__ import annotations

import httpx
import jwt
import pytest

from oauth2_server.app import build
from oauth2_server.conformance import Seed
from tests.helpers import PKCE_CHALLENGE

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"

SEED_LOOPBACK_LOGOUT = """
issuer: http://localhost:8080
clients:
  - client_id: client-logout
    client_secret: test-only-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code, refresh_token]
    backchannel_logout_uri: http://127.0.0.1:8099/backchannel-logout
    backchannel_logout_session_required: true
    frontchannel_logout_uri: http://127.0.0.1:8099/frontchannel-logout
    frontchannel_logout_session_required: true
    post_logout_redirect_uris: [https://client.example/logged-out]
users:
  - username: alice
    password: test-only-password
    auto_approve_clients: [client-logout]
"""


@pytest.mark.parametrize(
    "uri",
    [
        "http://127.0.0.1:8099/backchannel-logout",
        "http://localhost:8099/backchannel-logout",
        "http://[::1]:8099/backchannel-logout",
    ],
)
def test_seed_loads_a_loopback_http_backchannel_logout_uri(uri):
    seed = Seed.parse(
        SEED_LOOPBACK_LOGOUT.replace(
            "http://127.0.0.1:8099/backchannel-logout", uri
        )
    )
    assert seed.clients[0].backchannel_logout_uri == uri


async def test_conformance_mode_posts_logout_token_to_loopback_receiver(monkeypatch, tmp_path):
    """Conformance mode delivers the back-channel logout token to a plaintext
    loopback receiver (D4) during the same request the logout arrives on,
    rather than skipping it as an unacceptable target."""
    path = tmp_path / "seed-logout.yaml"
    path.write_text(SEED_LOOPBACK_LOGOUT, encoding="utf-8")
    monkeypatch.setenv("OAUTH2_JWT_SECRET", SECRET)
    monkeypatch.setenv("OAUTH2_CONFORMANCE_MODE", "1")
    monkeypatch.setenv("OAUTH2_CONFORMANCE_SEED", str(path))
    monkeypatch.setenv("OAUTH2_ENV", "test")
    monkeypatch.delenv("OAUTH2_DATABASE_URL", raising=False)
    delivered: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if body.startswith("logout_token="):
            delivered.append(body.removeprefix("logout_token="))
        return httpx.Response(200)

    app = build()
    app.state.http_client = httpx.AsyncClient(transport=httpx.MockTransport(handler), timeout=5)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8080"
        ) as client,
    ):
        login = await client.post(
            "/auth/login", data={"username": "alice", "password": "test-only-password"}
        )
        assert login.status_code in (302, 303), login.text
        authorize = await client.get(
            "/oauth/authorize",
            params={
                "client_id": "client-logout",
                "redirect_uri": "https://client.example/callback",
                "response_type": "code",
                "scope": "openid",
                "state": "st",
                "code_challenge": PKCE_CHALLENGE,
                "code_challenge_method": "S256",
            },
        )
        assert authorize.status_code in (302, 303), authorize.text
        assert "code=" in authorize.headers["location"]
        # Same cookie, same session: logout with the front-channel iframe
        # response (no post_logout_redirect_uri) delivers the back-channel
        # token during the request itself.
        logout_resp = await client.get("/oauth/logout")
        assert logout_resp.status_code == 200, logout_resp.text
        assert "text/html" in logout_resp.headers["content-type"]
        assert "http://127.0.0.1:8099/frontchannel-logout" in logout_resp.text
        assert "sid=" in logout_resp.text
        assert len(delivered) == 1
        claims = jwt.decode(delivered[0], options={"verify_signature": False})
        assert claims["aud"] == "client-logout"
        assert claims["sub"]
        assert claims["sid"]
        assert claims["events"] == {"http://schemas.openid.net/event/backchannel-logout": {}}
    await app.state.http_client.aclose()


async def test_non_conformance_mode_refuses_loopback_logout_target():
    """Outside conformance mode the loopback `http://` target stays blocked:
    the strict SSRF guard is the default, not the exception."""
    from oauth2_server.services.outbound import OutboundTargetError, post_to_public_https_target

    def handler(request):  # pragma: no cover - must never be reached
        raise AssertionError(f"unexpected outbound POST to {request.url}")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        with pytest.raises(OutboundTargetError):
            await post_to_public_https_target(
                http_client,
                "http://127.0.0.1:8099/backchannel-logout",
                content="logout_token=x",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
