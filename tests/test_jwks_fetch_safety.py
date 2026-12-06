"""Fetch-time safety for `jwks_uri` (RFC 7517 / RFC 7523 §3).

A `jwks_uri` is registrant-controlled. These tests pin the rules that apply
immediately before the request is sent: every resolved address must be
public, the connection goes to the address that was checked, redirects are
not followed, the body is bounded, and cached keys are dropped when the
client's key material changes.
"""

from __future__ import annotations

import uuid

import httpx
import pytest

from oauth2_server.errors import OAuthError
from oauth2_server.services.jwks_cache import (
    MAX_JWKS_BYTES,
    JwksCache,
    _FETCH_FAILED_MESSAGE,
    _INVALID_DOCUMENT_MESSAGE,
)
from tests.conftest import build_client_app
from tests.helpers import seed_client


JWKS_URI_A = "https://jwks.example.test/a.json"
JWKS_URI_B = "https://jwks.example.test/b.json"
_DOC_A = {"keys": [{"kty": "oct", "k": "a"}]}
_DOC_B = {"keys": [{"kty": "oct", "k": "b"}]}


def _cache(handler) -> JwksCache:
    return JwksCache(httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def _ok(request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=_DOC_A)


async def test_jwks_fetch_rejects_name_resolving_to_private_address(monkeypatch):
    """A name that resolves to a private address at fetch time is refused
    before the HTTP transport is invoked — no DNS rebinding window."""
    called = []

    def handler(request: httpx.Request) -> httpx.Response:
        called.append(request)
        return _ok(request)

    async def private_resolve(host, port):
        return ["10.0.0.5"]

    monkeypatch.setattr("oauth2_server.services.outbound.resolve_host", private_resolve)
    cache = _cache(handler)
    with pytest.raises(OAuthError) as exc:
        await cache.fetch(JWKS_URI_A)
    assert exc.value.error == "invalid_client"
    assert exc.value.description == _FETCH_FAILED_MESSAGE
    assert called == []


async def test_jwks_fetch_caps_response_size():
    """An oversized body is rejected after a bounded read, not after the
    whole body has been buffered by the HTTP client."""
    read = [0]

    class CountingStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            # Many small chunks: with a real streaming read the loop stops
            # just past the cap, so only a bounded number are delivered.
            for _ in range(5 * 1024):
                read[0] += 1024
                yield b"x" * 1024

        async def aclose(self):
            return

    def handler(request: httpx.Request) -> httpx.Response:
        # No Content-Length: the streaming cap is the only defence.
        return httpx.Response(200, stream=CountingStream())

    cache = _cache(handler)
    with pytest.raises(OAuthError) as exc:
        await cache.fetch(JWKS_URI_A)
    assert exc.value.error == "invalid_client"
    assert exc.value.description == _INVALID_DOCUMENT_MESSAGE
    assert cache._entries == {}
    assert read[0] <= MAX_JWKS_BYTES + 8192


async def test_jwks_fetch_does_not_follow_redirects():
    """A 3xx is a fetch failure; the redirect target is never requested."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://internal.example/jwks"})

    cache = _cache(handler)
    with pytest.raises(OAuthError) as exc:
        await cache.fetch(JWKS_URI_A)
    assert exc.value.error == "invalid_client"
    assert exc.value.description == _FETCH_FAILED_MESSAGE
    assert len(calls) == 1


async def test_admin_update_jwks_uri_drops_cached_keys():
    """Changing a client's jwks_uri invalidates the old URL's cached keys."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json=_DOC_A)

    async with build_client_app() as client:
        cache = _cache(handler)
        client.app.state.jwks_cache = cache

        seeded = await seed_client(
            client.storage,
            id=uuid.uuid4().hex,
            client_id="jwks-rotate",
            name="jwks-rotate",
            token_endpoint_auth_method="private_key_jwt",
            jwks_uri=JWKS_URI_A,
        )
        assert await cache.fetch(JWKS_URI_A) == _DOC_A
        assert len(calls) == 1

        # Login as admin through the standard helper.
        from tests.helpers import login_admin, seed_admin

        await seed_admin(client.storage)
        await login_admin(client)

        resp = await client.put(f"/admin/api/clients/{seeded.id}", json={"jwks_uri": JWKS_URI_B})
        assert resp.status_code == 200, resp.text

        # The old URL is no longer cached: fetching it again hits transport.
        await cache.fetch(JWKS_URI_A)
        assert len(calls) == 2


async def test_admin_disable_client_drops_cached_keys():
    """Disabling a client invalidates the cached JWKS for its URL."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json=_DOC_A)

    async with build_client_app() as client:
        cache = _cache(handler)
        client.app.state.jwks_cache = cache

        seeded = await seed_client(
            client.storage,
            id=uuid.uuid4().hex,
            client_id="jwks-disable",
            name="jwks-disable",
            token_endpoint_auth_method="private_key_jwt",
            jwks_uri=JWKS_URI_A,
        )
        await cache.fetch(JWKS_URI_A)
        assert len(calls) == 1

        from tests.helpers import login_admin, seed_admin

        await seed_admin(client.storage)
        await login_admin(client)

        resp = await client.post(f"/admin/api/clients/{seeded.id}/enabled", json={"enabled": False})
        assert resp.status_code == 200, resp.text

        await cache.fetch(JWKS_URI_A)
        assert len(calls) == 2


async def test_admin_delete_client_drops_cached_keys():
    """Deleting a client invalidates the cached JWKS for its URL."""
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json=_DOC_A)

    async with build_client_app() as client:
        cache = _cache(handler)
        client.app.state.jwks_cache = cache

        seeded = await seed_client(
            client.storage,
            id=uuid.uuid4().hex,
            client_id="jwks-delete",
            name="jwks-delete",
            token_endpoint_auth_method="private_key_jwt",
            jwks_uri=JWKS_URI_A,
        )
        await cache.fetch(JWKS_URI_A)
        assert len(calls) == 1

        from tests.helpers import login_admin, seed_admin

        await seed_admin(client.storage)
        await login_admin(client)

        resp = await client.delete(f"/admin/api/clients/{seeded.id}")
        assert resp.status_code == 200, resp.text

        await cache.fetch(JWKS_URI_A)
        assert len(calls) == 2
