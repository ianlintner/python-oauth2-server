"""SUT `storage-fault` capability (contract sut-interface.md 7.9).

Conformance mode only: POST /conformance/storage-fault toggles the SUT's own
storage health check, which /ready must observe. /health stays 200.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from oauth2_server.app import build

SECRET = "unit-test-secret-not-for-production-0123456789abcdef"
ISSUER = "http://localhost:8080"

SEED = """
issuer: http://localhost:8080
clients:
  - client_id: client-a
    client_secret: test-only-secret
    token_endpoint_auth_method: client_secret_basic
    redirect_uris: [https://client.example/callback]
    grant_types: [authorization_code]
    scopes: [openid, read]
users:
  - username: alice
    password: test-only-password
    auto_approve_clients: [client-a]
"""


@pytest.fixture
def conformance_env(monkeypatch, tmp_path):
    seed = tmp_path / "seed.yaml"
    seed.write_text(SEED, encoding="utf-8")
    monkeypatch.setenv("OAUTH2_JWT_SECRET", SECRET)
    monkeypatch.setenv("OAUTH2_CONFORMANCE_MODE", "1")
    monkeypatch.setenv("OAUTH2_CONFORMANCE_SEED", str(seed))
    monkeypatch.setenv("OAUTH2_ENV", "test")
    monkeypatch.delenv("OAUTH2_DATABASE_URL", raising=False)


def _http(app):
    return AsyncClient(transport=ASGITransport(app=app), base_url=ISSUER)


async def test_storage_fault_makes_ready_503_and_clear_restores_200(conformance_env):
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        assert (await client.get("/ready")).json()["checks"]["database"] == "ok"
        on = await client.post("/conformance/storage-fault", json={"enabled": True})
        assert on.status_code == 200
        assert on.json() == {"enabled": True}
        failed = await client.get("/ready")
        assert failed.status_code == 503
        assert failed.json()["checks"]["database"] == "unhealthy"
        # /health stays usable for the runner's restart polling.
        assert (await client.get("/health")).status_code == 200
        off = await client.post("/conformance/storage-fault", json={"enabled": False})
        assert off.status_code == 200
        assert off.json() == {"enabled": False}
        restored = await client.get("/ready")
        assert restored.status_code == 200
        body = restored.json()
        assert body["status"] == "ready"
        assert body["checks"] == {"database": "ok"}


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"enabled": "true"},
        {"enabled": 1},
        {"enabled": None},
        {"enabled": True, "extra": 1},
        [],
        "true",
    ],
)
async def test_storage_fault_rejects_bad_bodies_without_changing_state(conformance_env, body):
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        resp = await client.post("/conformance/storage-fault", json=body)
        assert resp.status_code == 400
        assert (await client.get("/ready")).status_code == 200


async def test_storage_fault_rejects_non_json_body(conformance_env):
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        resp = await client.post("/conformance/storage-fault", content=b"enabled=true")
        assert resp.status_code == 400


async def test_storage_fault_path_is_404_without_conformance_mode(monkeypatch):
    monkeypatch.setenv("OAUTH2_JWT_SECRET", SECRET)
    for var in ("OAUTH2_CONFORMANCE_MODE", "OAUTH2_CONFORMANCE_SEED"):
        monkeypatch.delenv(var, raising=False)
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        resp = await client.post("/conformance/storage-fault", json={"enabled": True})
        assert resp.status_code == 404


async def test_storage_fault_resets_on_restart(conformance_env):
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        assert (
            await client.post("/conformance/storage-fault", json={"enabled": True})
        ).status_code == 200
    app2 = build()
    async with app2.router.lifespan_context(app2), _http(app2) as client:
        assert (await client.get("/ready")).status_code == 200


async def test_capabilities_advertise_storage_fault(conformance_env):
    app = build()
    async with app.router.lifespan_context(app), _http(app) as client:
        resp = await client.get("/conformance/capabilities")
        assert resp.status_code == 200
        assert "storage-fault" in resp.json()["capabilities"]
