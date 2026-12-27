"""D2–D4: `sid` (session + ID token + logout token), participating-RP
tracking, scoped back/front-channel logout, and the conformance-only loopback
back-channel exception.

Companion to `tests/test_logout.py`, which keeps the pre-existing logout
coverage plus the session helpers (`_session_cookie`, `_sid_cookie`,
`_record_participant`, `_id_token_hint`, `_rs256_app`, `_capture_http`).
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from oauth2_server.sessions import (
    MAX_SESSION_CLIENTS,
    MAX_SESSION_CLIENTS_BYTES,
    record_session_client,
)
from tests.helpers import login_session, reseed_client, seed_client
from tests.test_introspection import post_introspect
from tests.test_logout import (
    ISSUER,
    JWT_SECRET,
    _capture_http,
    _id_token_hint,
    _record_participant,
    _rs256_app,
    _session_cookie,
    _sid_cookie,
    _write_session_cookie,
)
from tests.test_token_endpoint import run_code_flow


@pytest.fixture(scope="module")
def rsa_pem() -> str:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()


# ---------------------------------------------------------------------------
# D2 — sid stamping and the id_token/logout_token sid match
# ---------------------------------------------------------------------------


async def test_login_stamps_a_session_id_and_empty_participants(client_app):
    await login_session(client_app)

    _, data = _session_cookie(client_app)
    assert data["session_id"]
    assert data["session_clients"] == []


async def test_id_token_and_logout_token_share_the_session_sid(rsa_pem):
    """BCL-2.2-sid-when-session-required: the ID token the RP receives and
    the logout token it is sent must carry the same `sid` (the issued ID token
    itself is presented as the hint)."""
    async with _rs256_app(rsa_pem) as client_app:
        captured = _capture_http(client_app.app)
        await reseed_client(
            client_app,
            backchannel_logout_uri="https://rp.example/bc-logout",
            backchannel_logout_session_required=True,
        )
        resp, _code = await run_code_flow(client_app, scope="openid")
        assert resp.status_code == 200, resp.text
        sid = _sid_cookie(client_app)
        id_token = resp.json()["id_token"]
        id_claims = jwt.decode(id_token, options={"verify_signature": False, "verify_aud": False})
        assert id_claims["sid"] == sid

        logout_resp = await client_app.get("/oauth/logout", params={"id_token_hint": id_token})
        assert logout_resp.status_code == 200, logout_resp.text

        assert len(captured) == 1
        token = captured[0].content.decode().removeprefix("logout_token=")
        logout_claims = jwt.decode(token, options={"verify_signature": False})
        assert logout_claims["sid"] == sid == id_claims["sid"]


async def test_refreshed_id_token_keeps_the_session_sid(rsa_pem):
    """A refresh-minted ID token repeats the `sid` the RP first received."""
    async with _rs256_app(rsa_pem) as client_app:
        resp, _code = await run_code_flow(client_app, scope="openid")
        assert resp.status_code == 200, resp.text
        first = jwt.decode(resp.json()["id_token"], options={"verify_signature": False})
        refresh = await client_app.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "refresh_token": resp.json()["refresh_token"]},
            headers={"Authorization": "Basic " + _basic("client1", "s3cret")},
        )
        assert refresh.status_code == 200, refresh.text
        refreshed = jwt.decode(refresh.json()["id_token"], options={"verify_signature": False})
        assert first["sid"]
        assert refreshed["sid"] == first["sid"]


async def test_a_login_from_before_session_ids_gets_one_at_the_first_sign_in(rsa_pem, monkeypatch):
    async with _rs256_app(rsa_pem) as client_app:
        await login_session(client_app)
        signer, data = _session_cookie(client_app)
        del data["session_id"]
        _write_session_cookie(client_app, signer, data)
        # The flow below must reuse that login instead of making a new one.
        monkeypatch.setattr("tests.test_token_endpoint.login_session", AsyncMock())

        resp, _code = await run_code_flow(client_app, scope="openid")
        claims = jwt.decode(resp.json()["id_token"], options={"verify_signature": False})
        assert claims["sid"] == _sid_cookie(client_app)


def _basic(client_id: str, secret: str) -> str:
    import base64

    return base64.b64encode(f"{client_id}:{secret}".encode()).decode()


# ---------------------------------------------------------------------------
# D2.4/D2.5 — only participating clients are notified
# ---------------------------------------------------------------------------


async def _seed_two_backchannel_clients(client_app):
    await reseed_client(
        client_app,
        backchannel_logout_uri="https://rp1.example/bc-logout",
        backchannel_logout_session_required=False,
    )
    await seed_client(
        client_app.storage,
        client_id="client2",
        redirect_uris=json.dumps(["https://b.example/cb"]),
        backchannel_logout_uri="https://rp2.example/bc-logout",
    )


async def test_logout_notifies_only_participating_clients(rsa_pem):
    """A registered back-channel subscriber that never took part in this
    session gets nothing (backchannel-only-logged-in-clients)."""
    async with _rs256_app(rsa_pem) as client_app:
        captured = _capture_http(client_app.app)
        await _seed_two_backchannel_clients(client_app)
        await login_session(client_app)
        _record_participant(client_app, "client1")

        resp = await client_app.get("/oauth/logout")
        assert resp.status_code == 200, resp.text
        assert [req.headers["host"] for req in captured] == ["rp1.example"]


async def test_logout_outside_conformance_mode_never_posts_to_loopback(rsa_pem):
    """A stored loopback `http://` target gets nothing; the other app of the
    same session is told as usual."""
    from tests.test_conformance_logout import _LOOPBACK_PORT, _LoopbackReceiver

    receiver = _LoopbackReceiver()
    try:
        async with _rs256_app(rsa_pem) as client_app:
            captured = _capture_http(client_app.app)
            await _seed_two_backchannel_clients(client_app)
            loopback = f"http://127.0.0.1:{_LOOPBACK_PORT}/bc"
            await reseed_client(client_app, backchannel_logout_uri=loopback)
            await login_session(client_app)
            _record_participant(client_app, "client1")
            _record_participant(client_app, "client2")
            resp = await client_app.get("/oauth/logout")
            assert resp.status_code == 200, resp.text
        assert [req.headers["host"] for req in captured] == ["rp2.example"]
        assert receiver.bodies == []
    finally:
        receiver.close()


async def test_logout_with_hint_and_empty_participants_notifies_the_hinted_client(rsa_pem):
    """Conformance runner cookies: `/oauth/logout` arrives with an empty
    `session_clients` but a hint for the caller's own session — the hinted
    client is still notified and an unrelated subscriber still is not."""
    async with _rs256_app(rsa_pem) as client_app:
        captured = _capture_http(client_app.app)
        await _seed_two_backchannel_clients(client_app)
        await login_session(client_app)
        _, data = _session_cookie(client_app)
        assert data["session_clients"] == []

        resp = await client_app.get(
            "/oauth/logout", params={"id_token_hint": _id_token_hint(sub="u1", aud="client1")}
        )
        assert resp.status_code == 200, resp.text
        assert [req.headers["host"] for req in captured] == ["rp1.example"]


@pytest.mark.parametrize("current", [True, False])
async def test_only_a_hint_of_this_session_adds_a_client_and_revokes(rsa_pem, current):
    """client1 signed in here and is told either way. The hint names client2:
    with this session's `sid`, client2 is told too and the user's tokens are
    revoked; with the `sid` of an older login, neither happens."""
    async with _rs256_app(rsa_pem) as client_app:
        captured = _capture_http(client_app.app)
        await _seed_two_backchannel_clients(client_app)
        resp, _code = await run_code_flow(client_app, scope="openid")
        assert resp.status_code == 200, resp.text
        sid = _sid_cookie(client_app)
        claims = {"iss": ISSUER, "sub": "u1", "aud": "client2", "iat": 0, "exp": 9999999999}
        hint = jwt.encode(
            claims | {"sid": sid if current else "older-login"}, JWT_SECRET, algorithm="HS256"
        )

        logout_resp = await client_app.get("/oauth/logout", params={"id_token_hint": hint})
        assert logout_resp.status_code == 200, logout_resp.text

        told = sorted(req.headers["host"] for req in captured)
        assert told == (["rp1.example", "rp2.example"] if current else ["rp1.example"])
        token = await post_introspect(client_app, resp.json()["access_token"])
        assert token.json()["active"] is not current


# ---------------------------------------------------------------------------
# D3 — post_logout_redirect_uri scoping and the 302-vs-iframe rule
# ---------------------------------------------------------------------------


async def test_no_hint_post_logout_redirect_validates_against_session_clients(client_app):
    await reseed_client(
        client_app,
        post_logout_redirect_uris=json.dumps(["https://example.com/logged-out"]),
        frontchannel_logout_uri="https://example.com/frontchannel-logout",
    )
    await login_session(client_app)

    # No participating client yet: nothing to match the URI against.
    resp = await client_app.get(
        "/oauth/logout", params={"post_logout_redirect_uri": "https://example.com/logged-out"}
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_request"

    # Record the client as a participant, then the same URI is accepted —
    # and, as the initiating RP, it gets the 302 instead of an iframe.
    _record_participant(client_app, "client1")
    resp = await client_app.get(
        "/oauth/logout",
        params={"post_logout_redirect_uri": "https://example.com/logged-out", "state": "s1"},
    )
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == "https://example.com/logged-out?state=s1"


async def test_post_logout_redirect_excludes_the_initiating_rp_from_iframes(client_app):
    """With a post_logout_redirect_uri the initiating RP gets the 302; other
    participating front-channel RPs still get their iframe."""
    await reseed_client(
        client_app,
        post_logout_redirect_uris=json.dumps(["https://example.com/logged-out"]),
        frontchannel_logout_uri="https://example.com/frontchannel-logout",
    )
    await seed_client(
        client_app.storage,
        client_id="client2",
        redirect_uris=json.dumps(["https://b.example/cb"]),
        frontchannel_logout_uri="https://b.example/frontchannel-logout",
    )
    await login_session(client_app)
    _record_participant(client_app, "client1")
    _record_participant(client_app, "client2")

    resp = await client_app.get(
        "/oauth/logout",
        params={
            "id_token_hint": _id_token_hint(sub="u1", aud="client1"),
            "post_logout_redirect_uri": "https://example.com/logged-out",
        },
    )
    assert resp.status_code == 200, resp.text
    assert "https://b.example/frontchannel-logout" in resp.text
    assert "https://example.com/frontchannel-logout" not in resp.text
    assert "window.location.href" in resp.text


async def test_redirect_with_post_logout_redirect_uri_and_no_other_frontchannel_returns_302(
    client_app,
):
    await reseed_client(
        client_app,
        post_logout_redirect_uris=json.dumps(["https://example.com/logged-out"]),
        frontchannel_logout_uri="https://example.com/frontchannel-logout",
    )
    await login_session(client_app)
    _record_participant(client_app, "client1")

    resp = await client_app.get(
        "/oauth/logout",
        params={
            "id_token_hint": _id_token_hint(sub="u1", aud="client1"),
            "post_logout_redirect_uri": "https://example.com/logged-out",
        },
    )
    assert resp.status_code == 302, resp.text
    assert resp.headers["location"] == "https://example.com/logged-out"


# ---------------------------------------------------------------------------
# D2.2 — bounded session_clients (32 entries AND 1024 JSON bytes)
# ---------------------------------------------------------------------------


def _request_with_session(store: dict):
    from starlette.requests import Request

    return Request({"type": "http", "method": "GET", "path": "/", "headers": [], "session": store})


def test_record_session_client_caps_entries_at_32_fifo():
    session: dict = {"session_clients": []}
    request = _request_with_session(session)
    for i in range(40):
        record_session_client(request, f"client-{i}")
    assert len(session["session_clients"]) == MAX_SESSION_CLIENTS
    assert session["session_clients"][0] == "client-8"
    assert session["session_clients"][-1] == "client-39"

    # Re-authorizing an existing client moves it to the back, not the front.
    record_session_client(request, "client-8")
    assert session["session_clients"][-1] == "client-8"
    assert len(session["session_clients"]) == MAX_SESSION_CLIENTS


def test_record_session_client_caps_serialized_size_at_1024_bytes():
    session: dict = {"session_clients": []}
    request = _request_with_session(session)
    big = "a" * 200
    for i in range(10):
        record_session_client(request, f"{big}{i}")
    serialized = json.dumps(session["session_clients"]).encode("utf-8")
    assert len(serialized) <= MAX_SESSION_CLIENTS_BYTES
    assert session["session_clients"][-1].startswith(big)
    assert len(session["session_clients"]) < 10

    # A single client_id that alone exceeds the budget is skipped, not fatal.
    before = list(session["session_clients"])
    record_session_client(request, "z" * 2048)
    assert session["session_clients"] == before


# ---------------------------------------------------------------------------
# D2.2 — /oauth/authorize is what records the participant
# ---------------------------------------------------------------------------


async def test_record_session_client_is_recorded_by_authorize(rsa_pem):
    async with _rs256_app(rsa_pem) as client_app:
        captured = _capture_http(client_app.app)
        await reseed_client(
            client_app,
            backchannel_logout_uri="https://rp1.example/bc-logout",
            backchannel_logout_session_required=False,
        )
        await login_session(client_app)
        resp, _code = await run_code_flow(client_app, scope="openid")
        assert resp.status_code == 200, resp.text

        # The authorize response re-set the cookie; read the participant list
        # from the session cookie the client now carries.
        _, data = _session_cookie(client_app)
        assert data["session_clients"] == ["client1"]

        logout_resp = await client_app.get("/oauth/logout")
        assert logout_resp.status_code == 200, logout_resp.text
        assert len(captured) == 1


@pytest.mark.parametrize("uri", ["/bc", "/bc?tenant=1"])
async def test_outbound_loopback_override_is_opt_in_only(uri):
    """The loopback `http://` POST is admitted only with the explicit
    `allow_insecure_loopback=True` flag conformance mode passes; it goes to a
    real loopback socket, not the caller's shared client."""
    import httpx

    from oauth2_server.services.outbound import OutboundTargetError, post_to_public_https_target
    from tests.test_conformance_logout import _LOOPBACK_PORT, _LoopbackReceiver

    receiver = _LoopbackReceiver()
    try:
        target = f"http://127.0.0.1:{_LOOPBACK_PORT}{uri}"

        def handler(request):  # pragma: no cover - must never be reached
            raise AssertionError(f"unexpected outbound POST to {request.url}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
            with pytest.raises(OutboundTargetError):
                await post_to_public_https_target(
                    http_client, target, content="logout_token=x", headers={}
                )
            resp = await post_to_public_https_target(
                http_client,
                target,
                content="logout_token=x",
                headers={},
                allow_insecure_loopback=True,
            )
        assert resp.status_code == 200
        assert receiver.bodies == ["logout_token=x"]
    finally:
        receiver.close()
