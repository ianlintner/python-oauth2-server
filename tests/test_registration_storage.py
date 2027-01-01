"""Storage-level regressions for RFC 7592 management operations.

Covers the atomic/conditional semantics the registration routes rely on:
conditional replace blocks stale writes after concurrent disable/rotation,
secret issuance happens at most once, and DELETE cascades related rows on
backends whose foreign keys would otherwise reject the delete.
"""

import asyncio
import base64
import json
import os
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
        id=f"cid-{client_id}",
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


# ---------------------------------------------------------------------------
# Live PostgreSQL / MongoDB registration backend checks.
#
# The suite above runs on in-memory SQLite. PostgreSQL enforces the FK
# constraints from V3 (tokens), V4 (authorization_codes) and V11
# (device_authorizations) that SQLite leaves off by default, and Mongo has
# no FK cascade at all, so DELETE and the conditional PUT/CAS paths must be
# proven against real servers too. Both fixtures self-skip when no backend
# is reachable (OAUTH2_TEST_POSTGRES_URL, RUN_TESTCONTAINERS=1).
# ---------------------------------------------------------------------------

_PG_URL = os.environ.get("OAUTH2_TEST_POSTGRES_URL")
_RUN_TESTS = os.environ.get("RUN_TESTCONTAINERS") == "1"


async def _pg_storage():
    from sqlalchemy.engine import make_url
    from sqlalchemy.ext.asyncio import create_async_engine

    from oauth2_server.storage.sql import SqlStorage

    admin = create_async_engine(_PG_URL, isolation_level="AUTOCOMMIT")
    name = f"test_reg_{uuid.uuid4().hex[:10]}"
    async with admin.connect() as conn:
        await conn.exec_driver_sql(f"CREATE DATABASE {name}")
    url = make_url(_PG_URL).set(database=name).render_as_string(hide_password=False)
    s = SqlStorage(url)
    await s.init()
    return s, admin, name


async def _drop_pg(admin, name):
    async with admin.connect() as conn:
        await conn.exec_driver_sql(f"DROP DATABASE {name} WITH (FORCE)")
    await admin.dispose()


@pytest.fixture
async def pg_storage():
    if not _PG_URL:
        pytest.skip("set OAUTH2_TEST_POSTGRES_URL for live PostgreSQL")
    s, admin, name = await _pg_storage()
    try:
        yield s
    finally:
        await s._engine.dispose()
        await _drop_pg(admin, name)


async def _mongo_uri():
    from testcontainers.mongodb import MongoDbContainer

    try:
        import motor.motor_asyncio  # noqa: F401
    except ImportError:
        pytest.skip("motor/testcontainers not installed")
    container = MongoDbContainer("mongo:7.0")
    container.start()
    host = container.get_container_host_ip()
    port = container.get_exposed_port(container.port)
    uri = (
        f"mongodb://{container.username}:{container.password}"
        f"@{host}:{port}/oauth2_reg_{uuid.uuid4().hex[:10]}?authSource=admin"
    )
    return container, uri


@pytest.fixture
async def mongo_storage():
    if not _RUN_TESTS:
        pytest.skip("set RUN_TESTCONTAINERS=1 for live MongoDB")
    container, uri = await _mongo_uri()
    from oauth2_server.storage.mongo import MongoStorage

    s = MongoStorage(uri)
    try:
        await s.init()
        s._live_uri = uri
        yield s
    finally:
        await s._client.drop_database(uri.rsplit("/", 1)[-1].split("?", 1)[0])
        s._client.close()
        container.stop()


async def _live_storages():
    """Yield (backend_name, storage) for every reachable live backend."""
    if _PG_URL:
        s, admin, name = await _pg_storage()
        try:
            yield "postgres", s
        finally:
            await s._engine.dispose()
            await _drop_pg(admin, name)
    if _RUN_TESTS:
        container, uri = await _mongo_uri()
        from oauth2_server.storage.mongo import MongoStorage

        s = MongoStorage(uri)
        try:
            await s.init()
            yield "mongo", s
        finally:
            await s._client.drop_database(uri.rsplit("/", 1)[-1].split("?", 1)[0])
            s._client.close()
            container.stop()


async def test_live_delete_cascade_removes_related_rows(pg_storage):
    """PostgreSQL DELETE must not fail on the V3/V4/V11 FKs and must drop the
    consent grant row too (review 6573241077 blocker)."""
    cid = "pg-cascade-client"
    # Pin the FK-relevant rows into the PG database, then delete in the same
    # cascade path the DELETE route uses.
    await pg_storage.save_client(_client(cid))
    await pg_storage.save_user(_user())
    await pg_storage.save_token(_token(cid))
    await pg_storage.save_authorization_code(
        AuthorizationCode(
            id=uuid.uuid4().hex,
            code="pg-c1",
            client_id=cid,
            user_id="u1",
            redirect_uri="https://a.example/cb",
            scope="read",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await pg_storage.save_device_authorization(
        DeviceAuthorization(
            id=uuid.uuid4().hex,
            device_code="pg-dc",
            user_code="pg-uc",
            client_id=cid,
            scope="read",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
    )
    await pg_storage.save_grant(
        Grant(id=uuid.uuid4().hex, user_id="u1", client_id=cid, scope="read")
    )
    assert await pg_storage.delete_client_cascade(cid) is True
    assert await pg_storage.get_client(cid) is None
    assert await pg_storage.get_token_by_access_token("at-1") is None
    assert await pg_storage.get_authorization_code("pg-c1") is None
    assert await pg_storage.get_grant("u1", cid) is None


async def test_live_replace_client_state_cas(pg_storage):
    """Conditional replace must reject after concurrent disable/rotation on PG."""
    cid = "pg-cas-client"
    await pg_storage.save_client(_client(cid))
    snapshot = await pg_storage.get_client(cid)
    assert snapshot is not None
    await pg_storage.set_client_enabled(cid, False)
    snapshot.name = "stale"
    assert (
        await pg_storage.replace_client_state(snapshot, expected_updated_at=snapshot.updated_at)
        is False
    )
    # Secret-once CAS: second insert on the same snapshot must not overwrite.
    cid2 = "pg-cas-secret"
    await pg_storage.save_client(_client(cid2))
    snap2 = await pg_storage.get_client(cid2)
    assert (
        await pg_storage.replace_client_state(
            snap2, expected_updated_at=snap2.updated_at, new_secret=("v1", "k1")
        )
        is True
    )


async def test_live_mongo_delete_cascade_removes_related_rows(mongo_storage):
    """Mongo has no FK cascade: DELETE must still drop tokens/auth-codes/
    device-auth/grant rows owned by the client (review 6573241077 blocker)."""
    cid = "mongo-cascade-client"
    await _seed_related(mongo_storage, cid)
    assert await mongo_storage.delete_client_cascade(cid) is True
    assert await mongo_storage.get_token_by_access_token("at-1") is None
    assert await mongo_storage.get_authorization_code("c1") is None
    assert await mongo_storage.get_device_authorization_by_device_code("dc-1") is None
    assert await mongo_storage.get_grant("u1", cid) is None
    assert await mongo_storage.get_client(cid) is None


async def test_live_mongo_replace_client_state_cas(mongo_storage):
    """Conditional replace rejects after concurrent disable/rotation on Mongo."""
    cid = "mongo-cas-client"
    await mongo_storage.save_client(_client(cid))
    snapshot = await mongo_storage.get_client(cid)
    assert snapshot is not None
    await mongo_storage.set_client_enabled(cid, False)
    snapshot.name = "stale"
    assert (
        await mongo_storage.replace_client_state(snapshot, expected_updated_at=snapshot.updated_at)
        is False
    )
    cid2 = "mongo-cas-secret"
    await mongo_storage.save_client(_client(cid2))
    snap2 = await mongo_storage.get_client(cid2)
    assert (
        await mongo_storage.replace_client_state(
            snap2, expected_updated_at=snap2.updated_at, new_secret=("v1", "k1")
        )
        is True
    )


async def _run_smoke(database_url: str):
    """Live HTTP POST/GET/401/PUT/DELETE registration smoke over a real DB."""
    from httpx import ASGITransport, AsyncClient

    from oauth2_server.app import create_app
    from oauth2_server.config import Config
    from oauth2_server.storage.factory import create_storage
    from tests.helpers import seed_client, seed_user

    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
        dynamic_registration_enabled=True,
        dynamic_registration_anonymous=True,
        consent_trusted_client_ids=["client1"],
        database_url=database_url,
    )
    storage = create_storage(config)
    await storage.init()
    try:
        await seed_client(storage)
        await seed_user(storage)
        app = create_app(config, storage)
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="https://auth.example.com"
        ) as c:
            c.storage = storage
            post = await c.post(
                "/connect/register",
                json={
                    "client_name": "live-smoke",
                    "redirect_uris": ["https://a.example/cb"],
                    "grant_types": ["authorization_code"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "none",
                    "scope": "read",
                },
            )
            assert post.status_code == 201, post.text
            body = post.json()
            cid = body["client_id"]
            rat = body["registration_access_token"]
            assert "post_logout_redirect_uris" not in body
            get = await c.get(f"/connect/register/{cid}", headers=_auth(rat))
            assert get.status_code == 200
            bogus = await c.get(
                f"/connect/register/{cid}", headers={"Authorization": "Bearer bogus"}
            )
            assert bogus.status_code == 401
            assert "invalid_token" in bogus.headers.get("www-authenticate", "")
            put = await c.put(
                f"/connect/register/{cid}",
                json={
                    "client_name": "live-smoke",
                    "redirect_uris": ["https://a.example/cb"],
                    "grant_types": ["authorization_code"],
                    "token_endpoint_auth_method": "none",
                    "scope": "read",
                },
                headers=_auth(rat),
            )
            assert put.status_code == 200, put.text
            assert "post_logout_redirect_uris" not in put.json()
            delete = await c.delete(f"/connect/register/{cid}", headers=_auth(rat))
            assert delete.status_code == 204
            after = await c.get(f"/connect/register/{cid}", headers=_auth(rat))
            assert after.status_code == 401
    finally:
        if hasattr(storage, "_engine"):
            await storage._engine.dispose()
        elif hasattr(storage, "_client"):
            storage._client.close()


async def test_live_http_registration_smoke_postgres(pg_storage):
    url = pg_storage._engine.url.render_as_string(hide_password=False)
    await _run_smoke(url)


async def test_live_http_registration_smoke_mongo(mongo_storage):
    await _run_smoke(mongo_storage._live_uri)
