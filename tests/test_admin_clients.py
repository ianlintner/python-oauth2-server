"""HTTP-level tests for the admin clients CRUD API — ported from Rust
`tests/admin_paging.rs` (client sections) + `tests/admin_extra.rs` (client
mutation sections).

Every request authenticates as an admin session (`seed_admin` +
`login_admin`); RBAC itself is covered by `test_admin_rbac.py`.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from oauth2_server.models import Token
from oauth2_server.services.client_assertion import JWT_BEARER_ASSERTION_TYPE
from oauth2_server.services.credential_storage import verify_client_secret
from tests.conftest import build_client_app
from tests.helpers import (
    generate_rsa_keypair,
    login_admin,
    make_client_assertion,
    reseed_client,
    seed_admin,
    seed_client,
)


async def _login(client) -> None:
    await seed_admin(client.storage)
    await login_admin(client)


def _future(seconds: int = 3600) -> datetime:
    return datetime.now(UTC) + timedelta(seconds=seconds)


async def _seed_extra_client(storage, name: str, **overrides):
    fields = {"id": uuid.uuid4().hex, "client_id": f"client-{uuid.uuid4().hex[:8]}", "name": name}
    fields.update(overrides)
    return await seed_client(storage, **fields)


async def _clear_default_clients(storage) -> None:
    # build_client_app seeds "client1"; migrations/sql/V5__insert_default_data.sql
    # additionally seeds a dev "default_client" (id="default-client-id") on
    # every fresh storage. Tests asserting exact counts start from a clean
    # clients table.
    await storage.delete_client("client1")
    await storage.delete_client("default_client")


# --- Pagination ---


async def test_list_clients_returns_paged_envelope():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        await _clear_default_clients(storage)
        for i in range(15):
            await _seed_extra_client(storage, f"client-{i:02d}")

        resp = await client.get("/admin/api/clients", params={"limit": 5, "offset": 0})
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["items"]) == 5
        assert body["total"] == 15
        assert body["limit"] == 5
        assert body["offset"] == 0


async def test_list_clients_last_page_has_remainder():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        await _clear_default_clients(storage)
        for i in range(10):
            await _seed_extra_client(storage, f"client-{i:02d}")

        resp = await client.get("/admin/api/clients", params={"limit": 4, "offset": 8})
        body = resp.json()
        assert len(body["items"]) == 2
        assert body["total"] == 10
        assert body["offset"] == 8


async def test_list_clients_search_filters_by_name():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        await storage.delete_client("client1")
        await _seed_extra_client(storage, "alpha-client")
        await _seed_extra_client(storage, "beta-client")

        resp = await client.get("/admin/api/clients", params={"search": "alpha"})
        body = resp.json()
        names = [item["name"] for item in body["items"]]
        assert "alpha-client" in names
        assert "beta-client" not in names


async def test_list_clients_empty_when_none_exist():
    async with build_client_app() as client:
        await _login(client)
        await _clear_default_clients(client.storage)

        resp = await client.get("/admin/api/clients")
        body = resp.json()
        assert body["items"] == []
        assert body["total"] == 0


async def test_search_percent_matches_literally():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        await storage.delete_client("client1")
        await _seed_extra_client(storage, "100%")
        # Wildcard-vulnerable decoy: unescaped LIKE '%0%%' would match any name
        # containing a "0", so this row is exactly what an escaping regression
        # would wrongly include in the "0%" search below.
        await _seed_extra_client(storage, "abc0def")

        resp = await client.get("/admin/api/clients", params={"search": "0%"})
        names = [item["name"] for item in resp.json()["items"]]
        assert "100%" in names
        assert "abc0def" not in names

        resp = await client.get("/admin/api/clients", params={"search": "0x"})
        names = [item["name"] for item in resp.json()["items"]]
        assert "100%" not in names


async def test_search_underscore_matches_literally():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        await storage.delete_client("client1")
        await _seed_extra_client(storage, "a_b")
        # Unescaped LIKE '%a_b%' treats "_" as any-single-char and would match
        # this decoy; escaped it must match the literal underscore only.
        await _seed_extra_client(storage, "axb")

        resp = await client.get("/admin/api/clients", params={"search": "a_b"})
        names = [item["name"] for item in resp.json()["items"]]
        assert "a_b" in names
        assert "axb" not in names


async def test_list_clients_returns_raw_string_list_fields():
    # Client identity duality gotcha: list/detail expose grant_types/
    # redirect_uris as the raw JSON-encoded strings stored in the DB, not
    # parsed arrays.
    async with build_client_app() as client:
        await _login(client)
        resp = await client.get("/admin/api/clients")
        body = resp.json()
        item = next(i for i in body["items"] if i["client_id"] == "client1")
        assert isinstance(item["grant_types"], str)
        assert isinstance(item["redirect_uris"], str)
        assert json.loads(item["grant_types"]) == [
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:device_code",
        ]


# --- Detail ---


async def test_get_client_returns_detail():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        resp = await client.get(f"/admin/api/clients/{seeded.id}")
        assert resp.status_code == 200
        body = resp.json()
        assert body["client_id"] == "client1"
        assert body["name"] == "test-client"
        assert isinstance(body["grant_types"], str)
        assert isinstance(body["redirect_uris"], str)


async def test_get_client_404_for_missing():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.get("/admin/api/clients/does-not-exist")
        assert resp.status_code == 404
        assert resp.json() == {"error": "client not found"}


# --- Create ---


async def test_create_client_confidential_returns_secret_once():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post("/admin/api/clients", json={"name": "New Client"})
        assert resp.status_code == 201
        body = resp.json()
        assert body["client_id"].startswith("client-")
        assert len(body["client_secret"]) > 16
        assert body["grant_types"] == ["authorization_code", "refresh_token"]
        assert body["redirect_uris"] == []

        stored = await client.storage.get_client(body["client_id"])
        assert stored.client_secret != body["client_secret"]  # stored as a verifier
        assert verify_client_secret(stored.client_secret, body["client_secret"])


async def test_create_client_rejects_short_secret():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post("/admin/api/clients", json={"name": "c", "client_secret": "abc"})
        assert resp.status_code == 400
        assert not [c for c in await client.storage.list_all_clients() if c.name == "c"]

        # Long but single-class is rejected too.
        resp = await client.post(
            "/admin/api/clients", json={"name": "c", "client_secret": "a" * 32}
        )
        assert resp.status_code == 400

        ok = await client.post(
            "/admin/api/clients",
            json={"name": "c", "client_secret": "Kx9fQ2mZ7vLp4TnR8sWd1Bc6YhJ3aUe5"},
        )
        assert ok.status_code == 201


async def test_create_public_client_has_no_secret():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Public Client", "token_endpoint_auth_method": "none"},
        )
        assert resp.status_code == 201
        body = resp.json()
        assert body["client_secret"] is None
        assert body["token_endpoint_auth_method"] == "none"


async def test_create_client_rejects_empty_name():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post("/admin/api/clients", json={"name": ""})
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"


async def test_create_client_duplicate_client_id_409():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients", json={"name": "Dup Client", "client_id": "client1"}
        )
        assert resp.status_code == 409
        assert resp.json() == {
            "error": "already_exists",
            "error_description": "client_id already registered",
        }


# --- Update ---


async def test_update_client_mutates_metadata():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        resp = await client.put(
            f"/admin/api/clients/{seeded.id}",
            json={"name": "Renamed", "scope": "read write", "enabled": False},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["name"] == "Renamed"
        assert body["enabled"] is False

        reloaded = await client.storage.get_client("client1")
        assert reloaded.name == "Renamed"
        assert reloaded.scope == "read write"
        assert reloaded.enabled is False


async def test_update_client_404_for_missing():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.put("/admin/api/clients/does-not-exist", json={"name": "x"})
        assert resp.status_code == 404


async def test_put_client_rejects_explicit_null_redirect_uris():
    """Before the _parse_body null guard, an explicit null was 'provided' and
    json.dumps(None) persisted the literal string "null" into
    clients.redirect_uris — after which every /oauth/authorize for the client
    500'd. Pin the 400 and that the row (and authorize) stay intact."""
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        resp = await client.put(f"/admin/api/clients/{seeded.id}", json={"redirect_uris": None})
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"
        assert "must not be null" in resp.json()["error_description"]

        reloaded = await client.storage.get_client("client1")
        assert reloaded.redirect_uri_list() == ["https://a.example/cb"]

        # The production OAuth path is unharmed: authorize still redirects to
        # the login page rather than erroring on a poisoned redirect_uris row.
        authz = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "client1",
                "redirect_uri": "https://a.example/cb",
                "scope": "read",
            },
        )
        assert authz.status_code == 302


async def test_put_client_enabled_false_revokes_tokens():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        seeded = await storage.get_client("client1")
        token = Token(
            id=uuid.uuid4().hex,
            access_token=uuid.uuid4().hex,
            client_id="client1",
            expires_at=_future(),
        )
        await storage.save_token(token)

        resp = await client.put(f"/admin/api/clients/{seeded.id}", json={"enabled": False})
        assert resp.status_code == 200
        assert resp.json()["enabled"] is False

        reloaded_client = await storage.get_client("client1")
        assert reloaded_client.enabled is False
        reloaded_token = await storage.get_token_by_access_token(token.access_token)
        assert reloaded_token.revoked is True


# --- Delete ---


async def test_delete_client_removes_row():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        resp = await client.delete(f"/admin/api/clients/{seeded.id}")
        assert resp.status_code == 200
        assert resp.json() == {"message": "Client deleted"}
        assert await client.storage.get_client("client1") is None


async def test_delete_client_revokes_tokens():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        seeded = await storage.get_client("client1")
        token = Token(
            id=uuid.uuid4().hex,
            access_token=uuid.uuid4().hex,
            client_id="client1",
            expires_at=_future(),
        )
        await storage.save_token(token)

        resp = await client.delete(f"/admin/api/clients/{seeded.id}")
        assert resp.status_code == 200
        assert await storage.get_client("client1") is None
        reloaded = await storage.get_token_by_access_token(token.access_token)
        assert reloaded.revoked is True


async def test_delete_client_keeps_row_when_revocation_fails(monkeypatch):
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        seeded = await storage.get_client("client1")

        async def boom(client_id):
            raise RuntimeError("storage down")

        monkeypatch.setattr(storage, "revoke_tokens_by_client_id", boom)
        with pytest.raises(RuntimeError):
            await client.delete(f"/admin/api/clients/{seeded.id}")
        assert await storage.get_client("client1") is not None


async def test_delete_client_404_for_missing():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.delete("/admin/api/clients/does-not-exist")
        assert resp.status_code == 404


# --- Enable / disable ---


async def test_set_client_enabled_toggles_and_revokes_tokens_on_disable():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        seeded = await storage.get_client("client1")
        token = Token(
            id=uuid.uuid4().hex,
            access_token=uuid.uuid4().hex,
            client_id="client1",
            expires_at=_future(),
        )
        await storage.save_token(token)

        resp = await client.post(f"/admin/api/clients/{seeded.id}/enabled", json={"enabled": False})
        assert resp.status_code == 200
        assert resp.json() == {"enabled": False}

        reloaded_client = await storage.get_client("client1")
        assert reloaded_client.enabled is False
        reloaded_token = await storage.get_token_by_access_token(token.access_token)
        assert reloaded_token.revoked is True

        resp = await client.post(f"/admin/api/clients/{seeded.id}/enabled", json={"enabled": True})
        assert resp.status_code == 200
        reloaded_client = await storage.get_client("client1")
        assert reloaded_client.enabled is True


async def test_set_client_enabled_rejects_missing_enabled_field():
    async with build_client_app() as client:
        await _login(client)
        storage = client.storage
        seeded = await storage.get_client("client1")
        token = Token(
            id=uuid.uuid4().hex,
            access_token=uuid.uuid4().hex,
            client_id="client1",
            expires_at=_future(),
        )
        await storage.save_token(token)
        assert seeded.enabled is True

        resp = await client.post(f"/admin/api/clients/{seeded.id}/enabled", json={})
        assert resp.status_code == 400
        assert resp.json() == {
            "error": "invalid_request",
            "error_description": "enabled must be a boolean",
        }

        reloaded_client = await storage.get_client("client1")
        assert reloaded_client.enabled is True
        reloaded_token = await storage.get_token_by_access_token(token.access_token)
        assert reloaded_token.revoked is False


# --- Regenerate secret ---


async def test_regenerate_client_secret_rejects_public_clients():
    async with build_client_app() as client:
        await _login(client)
        create_resp = await client.post(
            "/admin/api/clients",
            json={"name": "Public Client", "token_endpoint_auth_method": "none"},
        )
        client_uuid = create_resp.json()["id"]

        resp = await client.post(f"/admin/api/clients/{client_uuid}/regenerate-secret")
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"


async def test_regenerate_client_secret_replaces_secret():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        resp = await client.post(f"/admin/api/clients/{seeded.id}/regenerate-secret")
        assert resp.status_code == 200
        body = resp.json()
        assert body["client_id"] == "client1"
        assert body["client_secret"] != "s3cret"

        reloaded = await client.storage.get_client("client1")
        assert verify_client_secret(reloaded.client_secret, body["client_secret"])
        assert reloaded.hmac_secret() == body["client_secret"]


# --- private_key_jwt / key material ---


async def test_admin_created_private_key_jwt_client_authenticates_at_token_endpoint():
    """End-to-end: a `private_key_jwt` client provisioned purely through the
    admin API must be usable at /oauth/token with an RS256 assertion. Before
    the admin body carried `jwks`/`jwks_uri` this was unreachable — the
    method persisted but the key material had nowhere to go."""
    async with build_client_app() as client:
        await _login(client)
        private_pem, jwks = generate_rsa_keypair()

        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "Assertion Client",
                "client_id": "admin-pkjwt",
                "token_endpoint_auth_method": "private_key_jwt",
                "grant_types": ["client_credentials"],
                "jwks": jwks,
            },
        )
        assert create.status_code == 201, create.text
        assert create.json()["jwks"] == jwks

        stored = await client.storage.get_client("admin-pkjwt")
        assert json.loads(stored.jwks) == jwks
        assert stored.jwks_uri == ""

        assertion = make_client_assertion(
            "admin-pkjwt", private_pem, "RS256", headers={"kid": "client-key-1"}
        )
        resp = await client.post(
            "/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": "admin-pkjwt",
                "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
                "client_assertion": assertion,
            },
        )
        assert resp.status_code == 200, resp.text
        assert resp.json()["token_type"] == "Bearer"


async def test_create_private_key_jwt_client_without_keys_rejected():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Keyless", "token_endpoint_auth_method": "private_key_jwt"},
        )
        assert resp.status_code == 400, resp.text
        assert resp.json() == {
            "error": "invalid_request",
            "error_description": "private_key_jwt requires jwks or jwks_uri",
        }
        assert await client.storage.get_client("Keyless") is None


async def test_create_client_rejects_unknown_auth_method():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Bogus", "token_endpoint_auth_method": "mtls_wishful_thinking"},
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"] == "invalid_request"
        assert "token_endpoint_auth_method" in resp.json()["error_description"]


async def test_create_client_rejects_jwks_and_jwks_uri_together():
    async with build_client_app() as client:
        await _login(client)
        _, jwks = generate_rsa_keypair()
        resp = await client.post(
            "/admin/api/clients",
            json={
                "name": "Both",
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": jwks,
                "jwks_uri": "https://app.example/jwks.json",
            },
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == "jwks and jwks_uri are mutually exclusive"


async def test_create_client_rejects_unsafe_jwks_uri():
    """The admin API shares the registration SSRF guard — an operator
    account is not a reason to let the server be aimed at 169.254.169.254."""
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={
                "name": "Metadata",
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": "http://169.254.169.254/latest/meta-data",
            },
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == "jwks_uri must be an absolute https URL"


async def test_client_detail_echoes_key_material():
    async with build_client_app() as client:
        await _login(client)
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "Uri Client",
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": "https://app.example/jwks.json",
            },
        )
        assert create.status_code == 201, create.text
        assert create.json()["jwks_uri"] == "https://app.example/jwks.json"

        detail = await client.get(f"/admin/api/clients/{create.json()['id']}")
        assert detail.status_code == 200
        assert detail.json()["jwks_uri"] == "https://app.example/jwks.json"
        assert detail.json()["jwks"] == ""


async def test_update_cannot_strip_keys_from_private_key_jwt_client():
    """The rules are enforced against the MERGED row, so a partial update
    cannot leave a `private_key_jwt` client with no way to be authenticated."""
    async with build_client_app() as client:
        await _login(client)
        _, jwks = generate_rsa_keypair()
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "Keyed",
                "client_id": "admin-keyed",
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": jwks,
            },
        )
        client_uuid = create.json()["id"]

        resp = await client.put(f"/admin/api/clients/{client_uuid}", json={"jwks": {}})
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == "private_key_jwt requires jwks or jwks_uri"

        stored = await client.storage.get_client("admin-keyed")
        assert json.loads(stored.jwks) == jwks


async def test_update_to_private_key_jwt_without_keys_rejected():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")
        resp = await client.put(
            f"/admin/api/clients/{seeded.id}",
            json={"token_endpoint_auth_method": "private_key_jwt"},
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == "private_key_jwt requires jwks or jwks_uri"

        reloaded = await client.storage.get_client("client1")
        assert reloaded.token_endpoint_auth_method == "client_secret_basic"


async def test_update_can_swap_key_material_for_a_private_key_jwt_client():
    async with build_client_app() as client:
        await _login(client)
        _, jwks = generate_rsa_keypair()
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "Rotating",
                "client_id": "admin-rotating",
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": jwks,
            },
        )
        client_uuid = create.json()["id"]

        _, rotated = generate_rsa_keypair(kid="client-key-2")
        resp = await client.put(f"/admin/api/clients/{client_uuid}", json={"jwks": rotated})
        assert resp.status_code == 200, resp.text

        stored = await client.storage.get_client("admin-rotating")
        assert json.loads(stored.jwks) == rotated


async def test_update_rejects_unknown_auth_method():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")
        resp = await client.put(
            f"/admin/api/clients/{seeded.id}",
            json={"token_endpoint_auth_method": "mtls_wishful_thinking"},
        )
        assert resp.status_code == 400, resp.text
        assert "token_endpoint_auth_method" in resp.json()["error_description"]


# --- RFC 8705 mTLS client metadata ---


async def test_admin_create_and_update_persist_subject_dn():
    async with build_client_app() as client:
        await _login(client)
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "mTLS Client",
                "client_id": "admin-mtls",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_certificate_subject_dn": "CN=svc,O=Example",
            },
        )
        assert create.status_code == 201, create.text
        assert create.json()["tls_client_certificate_subject_dn"] == "CN=svc,O=Example"

        stored = await client.storage.get_client("admin-mtls")
        assert stored.tls_client_certificate_subject_dn == "CN=svc,O=Example"

        detail = await client.get(f"/admin/api/clients/{stored.id}")
        assert detail.json()["tls_client_certificate_subject_dn"] == "CN=svc,O=Example"

        update = await client.put(
            f"/admin/api/clients/{stored.id}",
            json={"tls_client_certificate_subject_dn": "CN=rotated,O=Example"},
        )
        assert update.status_code == 200, update.text
        reloaded = await client.storage.get_client("admin-mtls")
        assert reloaded.tls_client_certificate_subject_dn == "CN=rotated,O=Example"
        assert reloaded.token_endpoint_auth_method == "tls_client_auth"


async def test_admin_create_rejects_blank_subject_dn():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={
                "name": "Blank DN",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_certificate_subject_dn": "   ",
            },
        )
        assert resp.status_code == 400, resp.text
        assert resp.json() == {
            "error": "invalid_request",
            "error_description": "tls_client_certificate_subject_dn must not be blank",
        }


async def test_admin_update_rejects_blank_subject_dn():
    async with build_client_app() as client:
        await _login(client)
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "mTLS Client",
                "client_id": "admin-mtls-blank",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_certificate_subject_dn": "CN=svc,O=Example",
            },
        )
        assert create.status_code == 201, create.text
        stored = await client.storage.get_client("admin-mtls-blank")

        resp = await client.put(
            f"/admin/api/clients/{stored.id}",
            json={"tls_client_certificate_subject_dn": " "},
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == (
            "tls_client_certificate_subject_dn must not be blank"
        )
        reloaded = await client.storage.get_client("admin-mtls-blank")
        assert reloaded.tls_client_certificate_subject_dn == "CN=svc,O=Example"


@pytest.mark.parametrize("dn_fields", [{"tls_client_certificate_subject_dn": ""}, {}])
async def test_admin_rejects_tls_client_auth_without_subject_dn(dn_fields):
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={
                "name": "No DN",
                "token_endpoint_auth_method": "tls_client_auth",
                **dn_fields,
            },
        )
        assert resp.status_code == 400, resp.text


async def test_admin_update_cannot_leave_tls_client_auth_without_subject_dn():
    async with build_client_app() as client:
        await _login(client)
        # Clearing the DN of a tls_client_auth client is refused.
        create = await client.post(
            "/admin/api/clients",
            json={
                "name": "mTLS Client",
                "client_id": "admin-mtls-clear",
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_certificate_subject_dn": "CN=svc,O=Example",
            },
        )
        assert create.status_code == 201, create.text
        stored = await client.storage.get_client("admin-mtls-clear")
        resp = await client.put(
            f"/admin/api/clients/{stored.id}",
            json={"tls_client_certificate_subject_dn": ""},
        )
        assert resp.status_code == 400, resp.text

        # Switching a DN-less client to tls_client_auth is refused too.
        other = await client.post(
            "/admin/api/clients", json={"name": "Plain", "client_id": "admin-plain"}
        )
        assert other.status_code == 201, other.text
        plain = await client.storage.get_client("admin-plain")
        resp = await client.put(
            f"/admin/api/clients/{plain.id}",
            json={"token_endpoint_auth_method": "tls_client_auth"},
        )
        assert resp.status_code == 400, resp.text
        # ...unless a DN is supplied in the same update.
        resp = await client.put(
            f"/admin/api/clients/{plain.id}",
            json={
                "token_endpoint_auth_method": "tls_client_auth",
                "tls_client_certificate_subject_dn": "CN=svc,O=Example",
            },
        )
        assert resp.status_code == 200, resp.text


async def test_admin_can_disable_legacy_tls_client_without_subject_dn():
    async with build_client_app() as client:
        await _login(client)
        await reseed_client(
            client,
            token_endpoint_auth_method="tls_client_auth",
            tls_client_certificate_subject_dn="",
            client_secret="",
        )
        stored = await client.storage.get_client("client1")
        resp = await client.put(f"/admin/api/clients/{stored.id}", json={"enabled": False})
        assert resp.status_code == 200, resp.text


async def test_admin_create_self_signed_without_keys_rejected():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={
                "name": "Keyless mTLS",
                "token_endpoint_auth_method": "self_signed_tls_client_auth",
            },
        )
        assert resp.status_code == 400, resp.text
        assert resp.json() == {
            "error": "invalid_request",
            "error_description": "self_signed_tls_client_auth requires jwks or jwks_uri",
        }


async def test_admin_update_to_self_signed_without_keys_rejected():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")
        resp = await client.put(
            f"/admin/api/clients/{seeded.id}",
            json={"token_endpoint_auth_method": "self_signed_tls_client_auth"},
        )
        assert resp.status_code == 400, resp.text
        assert resp.json()["error_description"] == (
            "self_signed_tls_client_auth requires jwks or jwks_uri"
        )


# --- Divergence 58: redirect / logout URI validation ---


async def test_admin_create_rejects_fragment_redirect_uri():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Bad Redirect", "redirect_uris": ["https://a.example/cb#frag"]},
        )
        assert resp.status_code == 400
        body = resp.json()
        assert body["error"] == "invalid_request"
        assert "redirect_uris" in body["error_description"]


async def test_is_valid_redirect_uri_rejects_plain_http_non_loopback():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Http Redirect", "redirect_uris": ["http://billing.example.com/cb"]},
        )
        assert resp.status_code == 400
        assert "redirect_uris" in resp.json()["error_description"]

        for field in ("backchannel_logout_uri", "frontchannel_logout_uri"):
            resp = await client.post(
                "/admin/api/clients",
                json={"name": "Http Logout", field: "http://billing.example.com/logout"},
            )
            assert resp.status_code == 400

        for uri in (
            "http://127.0.0.1:3000/cb",
            "http://localhost:3000/cb",
            "https://billing.example.com/cb",
        ):
            ok = await client.post(
                "/admin/api/clients", json={"name": "Ok Redirect", "redirect_uris": [uri]}
            )
            assert ok.status_code == 201, uri


def test_is_valid_redirect_uri_allows_http_loopback_only():
    from oauth2_server.services.clients import is_valid_redirect_uri

    assert is_valid_redirect_uri("http://127.0.0.1:3000/cb")
    assert is_valid_redirect_uri("http://[::1]:3000/cb")
    assert is_valid_redirect_uri("http://localhost/cb")
    assert is_valid_redirect_uri("https://app.example.com/cb")
    assert not is_valid_redirect_uri("http://app.example.com/cb")
    assert not is_valid_redirect_uri("http://10.0.0.5/cb")
    assert not is_valid_redirect_uri("http://localhost.evil.example/cb")
    assert not is_valid_redirect_uri("https://app.example.com/cb#frag")


@pytest.mark.parametrize(
    "uri",
    [
        "https://10.0.0.5/jwks",
        "https://172.16.1.1/jwks",
        "https://192.168.1.1/jwks",
        "https://100.64.0.1/jwks",
        "https://[fc00::1]/jwks",
        "https://[::ffff:10.0.0.5]/jwks",
        "https://2130706433/jwks",
        "https://0x7f000001/jwks",
    ],
)
def test_is_valid_jwks_uri_rejects_private_literals(uri):
    from oauth2_server.services.clients import is_valid_jwks_uri

    assert is_valid_jwks_uri(uri) is False


@pytest.mark.parametrize(
    "uri",
    [
        "https://8.8.8.8/jwks",
        "https://auth.example.com/jwks",
    ],
)
def test_is_valid_jwks_uri_still_accepts_public_literals_and_names(uri):
    from oauth2_server.services.clients import is_valid_jwks_uri

    assert is_valid_jwks_uri(uri) is True


async def test_admin_create_rejects_non_http_redirect_uri():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            json={"name": "Bad Scheme", "redirect_uris": ["javascript:alert(1)"]},
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"


async def test_admin_create_allows_empty_redirect_uris():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post("/admin/api/clients", json={"name": "No Redirects"})
        assert resp.status_code == 201, resp.text
        assert resp.json()["redirect_uris"] == []


async def test_admin_update_rejects_bad_redirect_uri():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")
        resp = await client.put(
            f"/admin/api/clients/{seeded.id}", json={"redirect_uris": ["/relative/cb"]}
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"
        reloaded = await client.storage.get_client("client1")
        assert reloaded.redirect_uri_list() == ["https://a.example/cb"]


async def test_admin_update_rejects_bad_logout_uri():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")

        for field, value in (
            ("backchannel_logout_uri", "not-a-url"),
            ("frontchannel_logout_uri", "https://a.example/fc#frag"),
            ("post_logout_redirect_uris", ["https://ok.example/out", "ftp://bad.example/out"]),
        ):
            resp = await client.put(f"/admin/api/clients/{seeded.id}", json={field: value})
            assert resp.status_code == 400, (field, resp.text)
            assert resp.json()["error"] == "invalid_request"
            assert field in resp.json()["error_description"]

        reloaded = await client.storage.get_client("client1")
        assert reloaded.backchannel_logout_uri == ""
        assert reloaded.frontchannel_logout_uri == ""


async def test_admin_update_accepts_valid_logout_uris():
    async with build_client_app() as client:
        await _login(client)
        seeded = await client.storage.get_client("client1")
        resp = await client.put(
            f"/admin/api/clients/{seeded.id}",
            json={
                "backchannel_logout_uri": "https://a.example/bc",
                "frontchannel_logout_uri": "https://a.example/fc",
                "post_logout_redirect_uris": ["https://a.example/out"],
            },
        )
        assert resp.status_code == 200, resp.text
        reloaded = await client.storage.get_client("client1")
        assert reloaded.backchannel_logout_uri == "https://a.example/bc"
        assert reloaded.frontchannel_logout_uri == "https://a.example/fc"
        assert reloaded.get_post_logout_redirect_uris() == ["https://a.example/out"]


# --- Per-client resource allow-list ---


async def test_create_and_update_client_resources():
    async with build_client_app() as client:
        await _login(client)
        created = await client.post(
            "/admin/api/clients",
            json={"name": "R", "resources": ["https://api.example"]},
        )
        assert created.status_code == 201, created.text
        stored = await client.storage.get_client(created.json()["client_id"])
        assert stored.resource_list() == ["https://api.example"]

        updated = await client.put(
            f"/admin/api/clients/{stored.id}", json={"resources": ["https://b.example"]}
        )
        assert updated.status_code == 200, updated.text
        reloaded = await client.storage.get_client(stored.client_id)
        assert reloaded.resource_list() == ["https://b.example"]

        cleared = await client.put(f"/admin/api/clients/{stored.id}", json={"resources": []})
        assert cleared.status_code == 200, cleared.text
        assert (await client.storage.get_client(stored.client_id)).resource_list() == []


async def test_client_resources_rejects_invalid_values():
    async with build_client_app() as client:
        await _login(client)
        for bad in (["/relative"], ["https://a.example/#frag"], "https://a.example", [1]):
            resp = await client.post("/admin/api/clients", json={"name": "R", "resources": bad})
            assert resp.status_code == 400, (bad, resp.text)
            assert resp.json()["error"] == "invalid_request"


# --- Same-origin proof and JSON Content-Type ---


async def test_admin_post_with_cross_origin_rejected():
    async with build_client_app() as client:
        await _login(client)
        cross = await client.post(
            "/admin/api/clients",
            json={"name": "Cross"},
            headers={"Origin": "https://evil.example"},
        )
        assert cross.status_code == 403, cross.text
        ok = await client.post(
            "/admin/api/clients",
            json={"name": "Same"},
            headers={"Origin": "https://auth.example.com"},
        )
        assert ok.status_code == 201, ok.text


async def test_admin_json_body_requires_json_content_type():
    async with build_client_app() as client:
        await _login(client)
        resp = await client.post(
            "/admin/api/clients",
            content='{"name":"x"}',
            headers={"Content-Type": "text/plain", "Origin": "https://auth.example.com"},
        )
        assert resp.status_code == 415, resp.text
        assert resp.json()["error"] == "invalid_request"
