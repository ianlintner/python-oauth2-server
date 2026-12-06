"""Tests for the optional `FrontDoorGuard` (`OAUTH2_REQUIRED_FRONT_DOOR_ID`)."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from oauth2_server.app import create_app
from oauth2_server.config import Config
from tests.helpers import make_storage

FDID = "11111111-2222-3333-4444-555555555555"


async def _get(path: str, fdid_setting: str | None, headers: dict | None = None):
    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
        required_front_door_id=fdid_setting,
    )
    app = create_app(config, await make_storage())
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://auth.example.com"
    ) as c:
        return await c.get(path, headers=headers or {})


async def test_unset_has_no_effect():
    r = await _get("/.well-known/openid-configuration", None)
    assert r.status_code == 200


async def test_correct_header_passes():
    r = await _get("/.well-known/openid-configuration", FDID, {"X-Azure-FDID": FDID})
    assert r.status_code == 200


@pytest.mark.parametrize("headers", [{}, {"X-Azure-FDID": "other"}, {"X-Azure-FDID": FDID + "x"}])
async def test_missing_or_wrong_header_is_403(headers):
    r = await _get("/.well-known/openid-configuration", FDID, headers)
    assert r.status_code == 403
    assert r.text == "Forbidden"


@pytest.mark.parametrize("path", ["/health", "/ready"])
async def test_probes_exempt(path):
    r = await _get(path, FDID)
    assert r.status_code != 403
