import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from oauth2_server.config import Config
from oauth2_server.models import AuthorizationCode, Client, DeviceAuthorization, Token, User
from oauth2_server.storage.sql import SqlStorage
from tests.helpers import make_storage

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations" / "sql"


@pytest.fixture
async def storage():
    s = SqlStorage("sqlite+aiosqlite://", MIGRATIONS)
    await s.init()
    return s


async def test_migrations_create_all_tables(storage):
    for table in (
        "clients",
        "users",
        "tokens",
        "authorization_codes",
        "device_authorizations",
        "signing_keys",
        "denylist",
        "audit_log",
    ):
        assert await storage.table_exists(table), table


async def test_client_round_trip(storage):
    c = _client()
    await storage.save_client(c)
    got = await storage.get_client(c.client_id)
    assert got is not None
    assert got.token_endpoint_auth_method == "client_secret_basic"
    assert got.redirect_uri_list() == ["https://a.example/cb"]


async def test_token_family_revocation_cascades(storage):
    await storage.save_client(_client())
    fam = "fam-1"
    for i in range(3):
        await storage.save_token(_token(f"at-{i}", family=fam))
    count = await storage.revoke_token_family(fam)
    assert count == 3
    got = await storage.get_token_by_access_token("at-0")
    assert got.revoked is True


async def test_authorization_code_single_use(storage):
    await storage.save_client(_client())
    await storage.save_user(_user())
    code = AuthorizationCode(
        id=uuid.uuid4().hex,
        code="c1",
        client_id="client1",
        user_id="u1",
        redirect_uri="https://a.example/cb",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    await storage.save_authorization_code(code)
    await storage.mark_authorization_code_used("c1")
    got = await storage.get_authorization_code("c1")
    assert got.used is True


async def test_claims_survives_sql_round_trip(storage):
    await storage.save_client(_client())
    await storage.save_user(_user())
    claims_request = json.dumps({"userinfo": {"email": {"essential": True}}})
    code = AuthorizationCode(
        id=uuid.uuid4().hex,
        code="c-claims",
        client_id="client1",
        user_id="u1",
        redirect_uri="https://a.example/cb",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        claims_request=claims_request,
    )
    await storage.save_authorization_code(code)
    got = await storage.get_authorization_code("c-claims")
    assert got.claims_request == claims_request


async def test_mark_authorization_code_used_is_single_claim(storage):
    await storage.save_client(_client())
    await storage.save_user(_user())
    code = AuthorizationCode(
        id=uuid.uuid4().hex,
        code="c-race",
        client_id="client1",
        user_id="u1",
        redirect_uri="https://a.example/cb",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    await storage.save_authorization_code(code)
    assert await storage.mark_authorization_code_used("c-race") == 1
    assert await storage.mark_authorization_code_used("c-race") == 0


async def test_claim_refresh_token_is_single_claim(storage):
    await storage.save_client(_client())
    tok = _token("at-race")
    tok.refresh_token = "r-race"
    await storage.save_token(tok)
    assert await storage.claim_refresh_token("r-race") == 1
    assert await storage.claim_refresh_token("r-race") == 0
    assert await storage.claim_refresh_token("r-missing") == 0
    row = await storage.get_token_by_refresh_token("r-race")
    assert row.revoked is True
    # The paired access token is the same row, so it is revoked too.
    assert (await storage.get_token_by_access_token("at-race")).revoked is True


async def test_mark_device_authorization_used_is_single_claim(storage):
    await storage.save_client(_client())
    d = DeviceAuthorization(
        id=uuid.uuid4().hex,
        device_code="dc-race",
        user_code="UC-RACE",
        client_id="client1",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    await storage.save_device_authorization(d)
    assert await storage.mark_device_authorization_used("dc-race") == 1
    assert await storage.mark_device_authorization_used("dc-race") == 0


async def test_expire_device_authorization_expires_row(storage):
    await storage.save_client(_client())
    d = DeviceAuthorization(
        id=uuid.uuid4().hex,
        device_code="dc-expire",
        user_code="UC-EXPIRE",
        client_id="client1",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    await storage.save_device_authorization(d)

    await storage.expire_device_authorization("dc-expire")

    got = await storage.get_device_authorization_by_device_code("dc-expire")
    assert got.expires_at < datetime.now(UTC)


async def test_seed_admin_user_creates_admin_once():
    from oauth2_server.bootstrap import seed_admin_user

    storage = await make_storage()
    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
        seed_password="seed-password-123",
    )
    assert await seed_admin_user(storage, config) is True
    user = await storage.get_user_by_username("admin")
    assert user is not None and user.role == "admin"
    assert user.password_hash.startswith("$argon2")
    assert await seed_admin_user(storage, config) is False  # idempotent


async def test_seed_admin_user_skipped_without_password():
    from oauth2_server.bootstrap import seed_admin_user

    storage = await make_storage()
    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
    )
    assert await seed_admin_user(storage, config) is False
    assert await storage.get_user_by_username("admin") is None


async def test_seed_admin_user_skipped_for_password_below_floor():
    from oauth2_server.bootstrap import seed_admin_user

    storage = await make_storage()
    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
        seed_password="1234567",  # 7 chars — one below the 8-char floor
    )
    assert await seed_admin_user(storage, config) is False
    assert await storage.get_user_by_username("admin") is None


async def test_seed_admin_user_allows_password_at_floor():
    from oauth2_server.bootstrap import seed_admin_user

    storage = await make_storage()
    config = Config(
        jwt_secret="unit-test-secret-not-for-production-0123456789abcdef",
        issuer="https://auth.example.com",
        seed_password="12345678",  # exactly 8 chars — at the floor, allowed
    )
    assert await seed_admin_user(storage, config) is True
    assert await storage.get_user_by_username("admin") is not None


def _client() -> Client:
    now = datetime.now(UTC)
    return Client(
        id="cid-1",
        client_id="client1",
        client_secret="s",
        redirect_uris=json.dumps(["https://a.example/cb"]),
        grant_types=json.dumps(["authorization_code"]),
        scope="read",
        name="t",
        created_at=now,
        updated_at=now,
    )


def _user() -> User:
    return User(id="u1", username="alice", password_hash="x", email="a@example.test")


def _token(at: str, family: str | None = None) -> Token:
    return Token(
        id=uuid.uuid4().hex,
        access_token=at,
        client_id="client1",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        token_family=family,
    )


async def test_get_users_by_email_case_insensitive(storage):
    """`get_users_by_email` is the lookup social account linking
    (divergence 56) hangs off, so its contract is security-relevant: an
    exact, case-insensitive EQUALITY match, never a pattern match, and it
    returns every matching row so an ambiguous match can be refused."""
    await storage.save_user(
        User(id="e1", username="e_one", password_hash="x", email="Mixed@Example.Test")
    )
    await storage.save_user(
        User(id="e2", username="e_two", password_hash="x", email="other@example.test")
    )
    assert [u.id for u in await storage.get_users_by_email("mixed@example.test")] == ["e1"]
    assert await storage.get_users_by_email("nobody@example.test") == []

    # Regex/LIKE metacharacters in the (provider-supplied) address are
    # matched literally — `.` must not match an arbitrary character.
    await storage.save_user(
        User(id="e3", username="e_three", password_hash="x", email="a.b+c@example.test")
    )
    assert [u.id for u in await storage.get_users_by_email("a.b+c@example.test")] == ["e3"]
    assert await storage.get_users_by_email("axb+c@example.test") == []

    # Rows differing only by case are BOTH returned (the caller refuses an
    # ambiguous match rather than picking one).
    await storage.save_user(
        User(id="e4", username="e_four", password_hash="x", email="MIXED@example.test")
    )
    assert {u.id for u in await storage.get_users_by_email("mixed@example.test")} == {"e1", "e4"}


async def test_device_authorization_transition_is_single_winner(storage):
    import asyncio

    await storage.save_client(_client())
    d = DeviceAuthorization(
        id=uuid.uuid4().hex,
        device_code="dc-win",
        user_code="UC-WIN",
        client_id="client1",
        scope="read",
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    await storage.save_device_authorization(d)
    results = await asyncio.gather(
        storage.approve_device_authorization("UC-WIN", "u1"),
        storage.approve_device_authorization("UC-WIN", "u2"),
    )
    assert sorted(results) == [0, 1]


async def test_device_authorization_transition_refuses_expired_row(storage):
    await storage.save_client(_client())
    d = DeviceAuthorization(
        id=uuid.uuid4().hex,
        device_code="dc-old",
        user_code="UC-OLD",
        client_id="client1",
        scope="read",
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    await storage.save_device_authorization(d)
    assert await storage.approve_device_authorization("UC-OLD", "u1") == 0
    assert await storage.deny_device_authorization("UC-OLD", "u1") == 0
