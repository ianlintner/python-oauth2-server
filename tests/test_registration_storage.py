"""Storage-level regressions for RFC 7592 management operations.

Covers the atomic/conditional semantics the registration routes rely on:
conditional replace blocks stale writes after concurrent disable/rotation,
secret issuance happens at most once, and DELETE cascades related rows on
backends whose foreign keys would otherwise reject the delete.
"""

import asyncio
import base64
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from oauth2_server.models import (
    AuthorizationCode,
    Client,
    DeviceAuthorization,
    Grant,
    Token,
    User,
)
from oauth2_server.storage.sql import SqlStorage
from tests.conftest import build_client_app  # noqa: F401
from tests.helpers import TOKEN_ENDPOINT
from tests.test_registration import _BASE, _auth, _register  # noqa: F401


@pytest.fixture
async def storage():
    s = SqlStorage("sqlite+aiosqlite://")
    await s.init()
    return s


def _client(client_id: str = "client1") -> Client:
    now = datetime.now(UTC)
    return Client(
        id="cid-1",
        client_id=client_id,
        client_secret="",
        redirect_uris=json.dumps(["https://a.example/cb"]),
        grant_types=json.dumps(["authorization_code"]),
        scope="read",
        name="t",
        created_at=now,
        updated_at=now,
    )


def _user() -> User:
    return User(id="u1", username="alice", password_hash="x", email="a@example.test")


def _token(client_id: str = "client1", at: str = "at-1") -> Token:
    return Token(
        id=uuid.uuid4().hex,
        access_token=at,
        client_id=client_id,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        token_family="fam-1",
    )


async def _seed_related(storage, client_id: str) -> None:
    await storage.save_client(_client(client_id))
    await storage.save_user(_user())
    await storage.save_token(_token(client_id))
    await storage.save_authorization_code(
        AuthorizationCode(
            id=uuid.uuid4().hex,
            code="c1",
            client_id=client_id,
            user_id="u1",
            redirect_uri="https://a.example/cb",
            scope="read",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await storage.save_device_authorization(
        DeviceAuthorization(
            id=uuid.uuid4().hex,
            device_code="dc-1",
            user_code="uc-1",
            client_id=client_id,
            scope="read",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await storage.save_grant(
        Grant(id=uuid.uuid4().hex, user_id="u1", client_id=client_id, scope="read")
    )


async def test_delete_cascade_removes_all_related_rows(storage):
    cid = "cascade-client"
    await _seed_related(storage, cid)
    assert await storage.delete_client_cascade(cid) is True
    assert await storage.get_token_by_access_token("at-1") is None
    assert await storage.get_authorization_code("c1") is None
    assert await storage.get_device_authorization_by_device_code("dc-1") is None
    assert await storage.get_grant("u1", cid) is None
    assert await storage.get_client(cid) is None


async def test_delete_cascade_returns_false_when_client_absent(storage):
    assert await storage.delete_client_cascade("no-such-client") is False


async def test_replace_client_state_rejects_stale_snapshot(storage):
    cid = "cas-client"
    await storage.save_client(_client(cid))
    snapshot = await storage.get_client(cid)
    assert snapshot is not None
    await storage.set_client_enabled(cid, False)
    snapshot.name = "stale"
    assert (
        await storage.replace_client_state(snapshot, expected_updated_at=snapshot.updated_at)
        is False
    )
    current = await storage.get_client(cid)
    assert current.enabled is False
    assert current.name != "stale"


async def test_replace_client_state_rejects_after_concurrent_secret_rotation(storage):
    cid = "cas-rotation"
    await storage.save_client(_client(cid))
    snapshot = await storage.get_client(cid)
    await storage.set_client_secret(cid, "argon2id-v1$new", "sealed-new")
    snapshot.name = "stale"
    assert (
        await storage.replace_client_state(snapshot, expected_updated_at=snapshot.updated_at)
        is False
    )


async def test_replace_client_state_issues_secret_at_most_once(storage):
    cid = "cas-secret"
    await storage.save_client(_client(cid))
    snapshot = await storage.get_client(cid)
    snapshot.name = "first"
    won = await storage.replace_client_state(
        snapshot, expected_updated_at=snapshot.updated_at, new_secret=("v1", "k1")
    )
    assert won is True
    won2 = await storage.replace_client_state(
        snapshot, expected_updated_at=snapshot.updated_at, new_secret=("v2", "k2")
    )
    assert won2 is False
    got = await storage.get_client(cid)
    assert got.client_secret == "v1"


async def test_put_conflict_with_concurrent_disable_returns_error(client_app):
    body = await _register(client_app, {**_BASE})
    cid = body["client_id"]
    rat = body["registration_access_token"]
    await client_app.storage.set_client_enabled(cid, False)
    resp = await client_app.put(
        f"/connect/register/{cid}", json={**_BASE, "client_name": "late"}, headers=_auth(rat)
    )
    assert resp.status_code in (400, 401), resp.text


async def test_put_secret_transition_is_atomic_under_race(client_app):
    body = await _register(
        client_app,
        {**_BASE, "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"]},
    )
    cid = body["client_id"]
    rat = body["registration_access_token"]
    url = f"/connect/register/{cid}"
    metadata = {**_BASE, "grant_types": ["authorization_code"], "scope": "read"}
    r1, r2 = await asyncio.gather(
        client_app.put(url, json=metadata, headers=_auth(rat)),
        client_app.put(url, json=metadata, headers=_auth(rat)),
    )
    bodies = [r.json() for r in (r1, r2)]
    assert r1.status_code == 200 and r2.status_code == 200
    issued = [b.get("client_secret") for b in bodies if b.get("client_secret")]
    assert len(issued) <= 1, issued
    if issued:
        secret = issued[0]
        basic = base64.b64encode(f"{cid}:{secret}".encode()).decode()
        tok = await client_app.post(
            TOKEN_ENDPOINT,
            data={
                "grant_type": "authorization_code",
                "code": "bogus",
                "redirect_uri": "https://a.example/cb",
            },
            headers={"Authorization": f"Basic {basic}"},
        )
        assert tok.status_code == 400, tok.text
        assert tok.json()["error"] == "invalid_grant"


async def test_put_rejects_privileged_grants_even_with_iat_configured(client_app):
    """R-13 D5: PUT grant policy equals POST's; an IAT config must not turn a
    registration_access_token holder into a trusted registrant (review 2)."""
    body = await _register(
        client_app,
        {**_BASE, "token_endpoint_auth_method": "none", "grant_types": ["authorization_code"]},
    )
    url = f"/connect/register/{body['client_id']}"
    headers = _auth(body["registration_access_token"])
    for grant in (
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    ):
        resp = await client_app.put(url, json={**_BASE, "grant_types": [grant]}, headers=headers)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"] == "invalid_client_metadata"


async def test_delete_removes_tokens_independently_of_introspection_auth():
    """DELETE must genuinely revoke: the issued token row is gone/revoked
    (defined introspection as client1 cannot prove it for another client)."""
    async with build_client_app({"dynamic_registration_initial_access_token": "iat"}) as c:
        body = await _register(
            c,
            {**_BASE, "grant_types": ["client_credentials"], "scope": "read"},
            headers={"Authorization": "Bearer iat"},
        )
        cid = body["client_id"]
        tok = await c.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "scope": "read",
                "client_id": cid,
                "client_secret": body["client_secret"],
            },
        )
        assert tok.status_code == 200, tok.text
        access_token = tok.json()["access_token"]
        assert await c.storage.get_token_by_access_token(access_token) is not None

        resp = await c.delete(
            f"/connect/register/{cid}", headers=_auth(body["registration_access_token"])
        )
        assert resp.status_code == 204
        assert await c.storage.get_token_by_access_token(access_token) is None
        assert await c.storage.get_client(cid) is None
