"""Conformance-mode loopback logout targets (D4).

Companion to `tests/test_conformance_mode.py`: seed loading for a loopback
`http://` back-channel receiver, the live POST to it in conformance mode, and
the fact that the strict SSRF guard is what every non-conformance path uses.
"""

from __future__ import annotations

import http.server
import threading

import httpx
import jwt
import pytest

from oauth2_server.app import build
from oauth2_server.conformance import Seed
from tests.helpers import PKCE_CHALLENGE

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"

# The loopback POST runs on its own loopback-only transport (not the app's
# shared http_client), so the receiver here is a real socket on 127.0.0.1.
_LOOPBACK_PORT = 18099


class _LoopbackReceiver:
    """Captures POST bodies on 127.0.0.1:_LOOPBACK_PORT."""

    def __init__(self) -> None:
        self.bodies: list[str] = []
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - http.server naming
                length = int(self.headers.get("Content-Length", "0"))
                receiver.bodies.append(self.rfile.read(length).decode())
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):  # noqa: D401 - silence test server
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", _LOOPBACK_PORT), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


SEED_LOOPBACK_LOGOUT = """
issuer: http://localhost:8080
clients:
  - client_id: client-logout
    client_secret: test-only-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code, refresh_token]
    backchannel_logout_uri: http://127.0.0.1:18099/backchannel-logout
    backchannel_logout_session_required: true
    frontchannel_logout_uri: http://127.0.0.1:18099/frontchannel-logout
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
        "http://127.0.0.1:8099/backchannel-logout?tenant=1",
    ],
)
def test_seed_loads_a_loopback_http_backchannel_logout_uri(uri):
    seed = Seed.parse(
        SEED_LOOPBACK_LOGOUT.replace("http://127.0.0.1:18099/backchannel-logout", uri)
    )
    assert seed.clients[0].backchannel_logout_uri == uri


@pytest.mark.parametrize(
    "uri",
    [
        # The shared rule rejects userinfo and fragments at seed time too.
        "http://user:pw@127.0.0.1:8099/x",
        "http://127.0.0.1:8099/x#frag",
        "http://127.0.0.2:8099/x",
    ],
)
def test_seed_rejects_loopback_shapes_outside_the_shared_rule(uri):
    text = SEED_LOOPBACK_LOGOUT.replace("http://127.0.0.1:18099/backchannel-logout", uri)
    with pytest.raises(Exception):
        Seed.parse(text)


async def test_conformance_mode_posts_logout_token_to_loopback_receiver(monkeypatch, tmp_path):
    """Conformance mode delivers the back-channel logout token to a plaintext
    loopback receiver (D4) during the same request the logout arrives on,
    rather than skipping it as an unacceptable target."""
    receiver = _LoopbackReceiver()
    try:
        path = tmp_path / "seed-logout.yaml"
        path.write_text(SEED_LOOPBACK_LOGOUT, encoding="utf-8")
        monkeypatch.setenv("OAUTH2_JWT_SECRET", SECRET)
        monkeypatch.setenv("OAUTH2_CONFORMANCE_MODE", "1")
        monkeypatch.setenv("OAUTH2_CONFORMANCE_SEED", str(path))
        monkeypatch.setenv("OAUTH2_ENV", "test")
        monkeypatch.delenv("OAUTH2_DATABASE_URL", raising=False)
        app = build()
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
            assert "http://127.0.0.1:18099/frontchannel-logout" in logout_resp.text
            assert "sid=" in logout_resp.text
            assert len(receiver.bodies) == 1
            token = receiver.bodies[0].removeprefix("logout_token=")
            claims = jwt.decode(token, options={"verify_signature": False})
            assert claims["aud"] == "client-logout"
            assert claims["sub"]
            assert claims["sid"]
            assert claims["events"] == {"http://schemas.openid.net/event/backchannel-logout": {}}
    finally:
        receiver.close()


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


async def test_loopback_post_ignores_env_proxy(monkeypatch):
    """The conformant loopback POST uses a proxy-disabled transport pinned to
    loopback: an HTTP(S)_PROXY in the environment cannot divert it elsewhere."""
    from oauth2_server.services.outbound import post_to_public_https_target

    receiver = _LoopbackReceiver()
    try:
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:1")
        async with httpx.AsyncClient(trust_env=True) as http_client:
            resp = await post_to_public_https_target(
                http_client,
                "http://127.0.0.1:18099/backchannel-logout",
                content="logout_token=abc",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                allow_insecure_loopback=True,
            )
        assert resp.status_code == 200
        assert receiver.bodies == ["logout_token=abc"]
    finally:
        receiver.close()
