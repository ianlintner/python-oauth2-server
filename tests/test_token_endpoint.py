import asyncio
import base64
import hashlib
import json
import secrets
import uuid
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from httpx import ASGITransport, AsyncClient

from oauth2_server.app import create_app
from oauth2_server.config import Config
from oauth2_server.services.client_assertion import JWT_BEARER_ASSERTION_TYPE
from oauth2_server.storage.sql import SqlStorage
from tests.helpers import (
    MIGRATIONS,
    generate_rsa_keypair,
    login_session,
    make_client_assertion,
    post_token,
    reseed_client,
    seed_client,
    seed_user,
    trust_client,
)

JWT_SECRET = "unit-test-secret-not-for-production-0123456789abcdef"


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge.rstrip(b"=").decode()


async def issue_code(
    client_app,
    *,
    client_id: str = "client1",
    redirect_uri: str = "https://a.example/cb",
    scope: str = "openid email",
    pkce: bool = True,
    nonce: str | None = None,
) -> tuple[str, str | None]:
    """Log in, hit GET /oauth/authorize, and return (code, code_verifier)."""
    await login_session(client_app)
    verifier: str | None = None
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
    }
    if pkce:
        verifier, challenge = _pkce_pair()
        params["code_challenge"] = challenge
        params["code_challenge_method"] = "S256"
    if nonce is not None:
        params["nonce"] = nonce
    resp = await client_app.get("/oauth/authorize", params=params)
    assert resp.status_code == 302, resp.text
    q = parse_qs(urlparse(resp.headers["location"]).query)
    return q["code"][0], verifier


async def run_code_flow(
    client_app,
    *,
    client_id: str = "client1",
    client_secret: str | None = "s3cret",
    redirect_uri: str = "https://a.example/cb",
    scope: str = "openid email",
    pkce: bool = True,
    nonce: str | None = None,
    code_verifier: str | None = "__use_issued__",
    extra_form: dict | None = None,
    headers: dict | None = None,
):
    """Run the full authorization_code flow and POST /oauth/token; returns (resp, code)."""
    code, issued_verifier = await issue_code(
        client_app,
        client_id=client_id,
        redirect_uri=redirect_uri,
        scope=scope,
        pkce=pkce,
        nonce=nonce,
    )
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri,
        "client_id": client_id,
    }
    verifier = issued_verifier if code_verifier == "__use_issued__" else code_verifier
    if verifier is not None:
        data["code_verifier"] = verifier
    if extra_form:
        data.update(extra_form)
    basic_auth = (client_id, client_secret) if client_secret is not None else None
    resp = await post_token(client_app, data, basic_auth=basic_auth, headers=headers)
    return resp, code


async def test_client_credentials_issues_at_jwt(client_app):
    resp = await post_token(
        client_app, {"grant_type": "client_credentials"}, basic_auth=("client1", "s3cret")
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_type"] == "Bearer"
    assert jwt.get_unverified_header(body["access_token"])["typ"] == "at+JWT"
    assert "refresh_token" not in body or body["refresh_token"] is None
    assert resp.headers["cache-control"] == "no-store"


async def test_token_endpoint_rejects_duplicate_parameter(client_app):
    auth = {"Authorization": "Basic " + base64.b64encode(b"client1:s3cret").decode()}
    form_header = {"Content-Type": "application/x-www-form-urlencoded", **auth}

    for body, url in (
        ("grant_type=client_credentials&grant_type=client_credentials", "/oauth/token"),
        ("grant_type=client_credentials&scope=a&scope=b", "/oauth/token"),
        (
            "grant_type=client_credentials&resource=https://api.example/a",
            "/oauth/token?resource=https://api.example/b",
        ),
        (
            "grant_type=client_credentials",
            "/oauth/token?resource=https://api.example/a&resource=https://api.example/b",
        ),
        ("grant_type=client_credentials", "/oauth/token?scope=a&scope=b"),
        ("grant_type=client_credentials&scope=a", "/oauth/token?scope=a"),
    ):
        resp = await client_app.post(url, content=body, headers=form_header)
        assert resp.status_code == 400, (url, body)
        assert resp.json()["error"] == "invalid_request"
        assert "duplicate" in resp.json()["error_description"]

    ok = await client_app.post(
        "/oauth/token", content="grant_type=client_credentials", headers=form_header
    )
    assert ok.status_code == 200


async def test_wrong_secret_rejected_with_401(client_app):
    resp = await post_token(
        client_app, {"grant_type": "client_credentials"}, basic_auth=("client1", "nope")
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"
    assert resp.headers["www-authenticate"] == "Basic"


async def test_urlencoded_basic_secret_decoded(client_app):
    # A client whose real secret contains "&" must still authenticate when the
    # secret is sent URL-encoded ("%26") inside the Basic auth header, per
    # RFC 6749 §2.3.1.
    await seed_client(client_app.storage, client_id="client2", client_secret="s&cret")
    resp = await post_token(
        client_app, {"grant_type": "client_credentials"}, basic_auth=("client2", "s%26cret")
    )
    assert resp.status_code == 200


async def test_unsupported_grant_type(client_app):
    resp = await post_token(
        client_app, {"grant_type": "password"}, basic_auth=("client1", "s3cret")
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "unsupported_grant_type"


async def test_public_client_cannot_use_client_credentials(client_app):
    await seed_client(
        client_app.storage,
        client_id="public-client",
        client_secret="",
        token_endpoint_auth_method="none",
        grant_types='["client_credentials"]',
    )
    resp = await post_token(
        client_app, {"grant_type": "client_credentials", "client_id": "public-client"}
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"


async def test_basic_auth_client_id_mismatched_with_form_rejected(client_app):
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", "client_id": "other"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


async def test_basic_auth_secret_mismatched_with_form_rejected(client_app):
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", "client_secret": "wrong"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


@pytest.mark.parametrize(
    "credentials",
    [
        {"client_id": "client1", "client_secret": "s3cret"},
        {"client_secret": ""},
        {"client_assertion": "assertion"},
        {"client_assertion": ""},
        {"client_assertion_type": JWT_BEARER_ASSERTION_TYPE},
        {"client_id": "other", "client_secret": "wrong"},
    ],
)
async def test_basic_auth_rejects_second_auth_method_before_id_check(client_app, credentials):
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", **credentials},
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    assert "Multiple client authentication methods" in resp.json()["error_description"]


@pytest.mark.parametrize(
    ("endpoint", "params"),
    [
        ("token", {"grant_type": "client_credentials"}),
        ("introspect", {"token": "unknown"}),
        ("revoke", {"token": "unknown"}),
        ("par", {"response_type": "code"}),
        ("device_authorization", {}),
    ],
)
async def test_form_secret_and_client_assertion_rejected(client_app, endpoint, params):
    resp = await client_app.post(
        f"/oauth/{endpoint}",
        data={
            **params,
            "client_id": "client1",
            "client_secret": "s3cret",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": "assertion",
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    assert "Multiple client authentication methods" in resp.json()["error_description"]


@pytest.mark.parametrize("field", ["client_assertion", "client_assertion_type"])
async def test_form_secret_rejects_even_empty_assertion_fields(client_app, field):
    resp = await post_token(
        client_app,
        {
            "grant_type": "client_credentials",
            "client_id": "client1",
            "client_secret": "s3cret",
            field: "",
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


async def test_jwt_client_rejects_form_secret_without_consuming_assertion(client_app):
    key = secrets.token_urlsafe(32)
    await reseed_client(
        client_app, token_endpoint_auth_method="client_secret_jwt", client_secret=key
    )
    form = {
        "grant_type": "client_credentials",
        "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
        "client_assertion": make_client_assertion("client1", key, "HS256"),
    }
    resp = await post_token(client_app, {**form, "client_secret": ""})
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"
    assert (await post_token(client_app, form)).status_code == 200


async def test_basic_auth_allows_matching_form_client_id_alone(client_app):
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", "client_id": "client1"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 200
    assert resp.json()["access_token"]


async def test_non_ascii_basic_auth_secret_rejected_with_401_not_500(client_app):
    # `secrets.compare_digest` raises TypeError when either `str` operand
    # contains a non-ASCII character instead of returning False. A
    # Basic-auth password decodes via UTF-8 with no ASCII restriction
    # (`_parse_basic_auth`), so a non-ASCII secret used to crash this
    # comparison with an unhandled 500 instead of the documented 401
    # invalid_client.
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials"},
        basic_auth=("client1", "wröng-sëcret"),
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"


async def test_non_ascii_form_client_secret_mismatched_with_basic_auth_rejected(client_app):
    # Reject multiple methods before comparing the non-ASCII form secret.
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", "client_secret": "wröng-sëcret"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


async def _seed_public_client(client_app, client_id: str = "pubclient"):
    await seed_client(
        client_app.storage,
        client_id=client_id,
        client_secret="",
        redirect_uris='["https://a.example/cb"]',
        token_endpoint_auth_method="none",
    )
    trust_client(client_app, client_id)


async def test_public_client_exchanges_code_without_secret(client_app):
    await _seed_public_client(client_app)
    resp, _code = await run_code_flow(
        client_app, client_id="pubclient", client_secret=None, scope="openid email"
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["access_token"]
    assert body["refresh_token"]


@pytest.mark.parametrize(
    ("basic_secret", "form"),
    [
        (None, {"client_secret": "unexpected"}),
        (None, {"client_secret": ""}),
        ("unexpected", {}),
        (None, {"client_assertion": "assertion"}),
        (None, {"client_assertion_type": JWT_BEARER_ASSERTION_TYPE}),
    ],
)
async def test_public_client_must_not_present_credentials(client_app, basic_secret, form):
    await _seed_public_client(client_app)
    resp, _code = await run_code_flow(
        client_app,
        client_id="pubclient",
        client_secret=basic_secret,
        scope="openid email",
        extra_form=form,
    )
    assert resp.status_code == 401
    assert resp.json()["error"] == "invalid_client"


@pytest.mark.parametrize("method", ["tls_client_auth", "self_signed_tls_client_auth"])
async def test_mtls_client_rejects_extra_auth_methods(client_app, method):
    client_app.app.state.config.trust_proxy_headers = True
    headers = {"X-Client-Cert-Thumbprint": "abc123", "X-SSL-Client-S-DN": "CN=client1"}
    if method == "tls_client_auth":
        registration = {"tls_client_certificate_subject_dn": "CN=client1"}
    else:
        _, jwks = generate_rsa_keypair()
        jwks["keys"][0]["x5t#S256"] = "abc123"
        registration = {"jwks": json.dumps(jwks)}
    await reseed_client(
        client_app, token_endpoint_auth_method=method, client_secret="", **registration
    )
    form = {"grant_type": "client_credentials", "client_id": "client1"}
    assert (await post_token(client_app, form, headers=headers)).status_code == 200
    for basic, extra in (
        (("client1", ""), {}),
        (None, {"client_secret": ""}),
        (None, {"client_assertion": "assertion"}),
        (None, {"client_assertion_type": JWT_BEARER_ASSERTION_TYPE}),
    ):
        resp = await post_token(client_app, {**form, **extra}, basic_auth=basic, headers=headers)
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_request"


async def test_used_code_replay_revokes_family(client_app):
    resp1, code = await run_code_flow(client_app)
    assert resp1.status_code == 200, resp1.text
    first_refresh_token = resp1.json()["refresh_token"]

    resp2 = await post_token(
        client_app,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://a.example/cb",
            "client_id": "client1",
        },
        basic_auth=("client1", "s3cret"),
    )
    assert resp2.status_code == 400
    assert resp2.json()["error"] == "invalid_grant"

    # The whole family issued from the replayed code must now be revoked.
    resp3 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": first_refresh_token},
        basic_auth=("client1", "s3cret"),
    )
    assert resp3.status_code == 400
    assert resp3.json()["error"] == "invalid_grant"


async def test_pkce_verifier_mismatch_rejected(client_app):
    wrong_verifier = secrets.token_urlsafe(32)
    resp, _code = await run_code_flow(client_app, code_verifier=wrong_verifier)
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


async def test_pkce_missing_verifier_rejected_invalid_grant(client_app):
    # RFC 7636 §4.3: omitting code_verifier entirely (while the code carried
    # a challenge) must fail the grant exchange with invalid_grant — not
    # invalid_request; the auth code/pkce pairing is invalid, not the request
    # shape. `run_code_flow` sends code_verifier=None, so the field is absent.
    resp, _code = await run_code_flow(client_app, code_verifier=None)
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


async def test_pkce_non_ascii_code_challenge_returns_400_not_500(client_app):
    # /oauth/authorize (and PAR) only length-check `code_challenge`
    # (43-128 chars) — RFC 7636's base64url alphabet is never enforced —
    # so a client can store a non-ASCII code_challenge on the
    # authorization code. `secrets.compare_digest` raises TypeError when
    # either `str` operand contains a non-ASCII character instead of
    # returning False, which used to crash the verifier check with an
    # unhandled 500 instead of the documented 400 invalid_grant.
    await login_session(client_app)
    non_ascii_challenge = "ö" + "a" * 42  # 43 chars: within the valid length range
    authorize_resp = await client_app.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": "client1",
            "redirect_uri": "https://a.example/cb",
            "scope": "openid email",
            "code_challenge": non_ascii_challenge,
            "code_challenge_method": "S256",
        },
    )
    assert authorize_resp.status_code == 302, authorize_resp.text
    code = parse_qs(urlparse(authorize_resp.headers["location"]).query)["code"][0]

    resp = await post_token(
        client_app,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://a.example/cb",
            "client_id": "client1",
            "code_verifier": secrets.token_urlsafe(32),
        },
        basic_auth=("client1", "s3cret"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


async def test_refresh_rotation_and_reuse_revokes_family(client_app):
    resp1, _code = await run_code_flow(client_app)
    assert resp1.status_code == 200, resp1.text
    refresh_token1 = resp1.json()["refresh_token"]

    resp2 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": refresh_token1},
        basic_auth=("client1", "s3cret"),
    )
    assert resp2.status_code == 200, resp2.text
    refresh_token2 = resp2.json()["refresh_token"]
    assert refresh_token2 != refresh_token1

    # Reusing the rotated-out refresh token is a replay: reject and revoke the family.
    resp3 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": refresh_token1},
        basic_auth=("client1", "s3cret"),
    )
    assert resp3.status_code == 400
    assert resp3.json()["error"] == "invalid_grant"

    # The newly-rotated token was in the same family, so it's now revoked too.
    resp4 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": refresh_token2},
        basic_auth=("client1", "s3cret"),
    )
    assert resp4.status_code == 400
    assert resp4.json()["error"] == "invalid_grant"


async def test_concurrent_refresh_only_one_wins(tmp_path):
    # File-backed SQLite: the in-memory test backend shares ONE connection
    # across tasks, so concurrent transactions there can roll each other
    # back and say nothing about real (per-connection) isolation.
    storage = SqlStorage(f"sqlite+aiosqlite:///{tmp_path / 'race.db'}", MIGRATIONS)
    await storage.init()
    await seed_client(storage)
    await seed_user(storage)
    config = Config(
        jwt_secret=JWT_SECRET,
        issuer="https://auth.example.com",
        dynamic_registration_enabled=True,
        # Same as the shared fixture: the code flow here is only plumbing for
        # a refresh token, so skip the consent prompt for the seeded client.
        consent_trusted_client_ids=["client1"],
    )
    app = create_app(config, storage)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://auth.example.com"
    ) as client_app:
        client_app.storage = storage
        client_app.app = app
        await _concurrent_refresh_only_one_wins(client_app)


async def _concurrent_refresh_only_one_wins(client_app):
    resp1, _code = await run_code_flow(client_app)
    assert resp1.status_code == 200, resp1.text
    refresh_token = resp1.json()["refresh_token"]

    results = await asyncio.gather(
        *(
            post_token(
                client_app,
                {"grant_type": "refresh_token", "refresh_token": refresh_token},
                basic_auth=("client1", "s3cret"),
            )
            for _ in range(5)
        )
    )
    winners = [r for r in results if r.status_code == 200]
    losers = [r for r in results if r.status_code != 200]
    assert len(winners) == 1, [r.status_code for r in results]
    for r in losers:
        assert r.status_code == 400
        assert r.json()["error"] == "invalid_grant"

    # Losers revoke the family, so the winner's successor is no longer usable.
    follow = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": winners[0].json()["refresh_token"]},
        basic_auth=("client1", "s3cret"),
    )
    assert follow.status_code == 400
    assert follow.json()["error"] == "invalid_grant"


async def test_refresh_reuse_revocation_covers_late_successor_insert(tmp_path):
    """Deterministic ordering: a loser's family revocation must not be able to
    finish BEFORE the winner's successor row is persisted (a revoke only
    touches existing rows, so a successor saved after it would stay valid
    despite detected reuse).

    Every successor insert is held until the first family revocation has
    completed (bounded wait). With claim-then-issue ordering the winner's
    insert is released only after the revoke ran, leaving a live successor;
    with issue-then-claim ordering the revoke can only run after the
    winner's insert, so the wait simply times out and the revoke covers it.
    """
    storage = SqlStorage(f"sqlite+aiosqlite:///{tmp_path / 'order.db'}", MIGRATIONS)
    await storage.init()
    await seed_client(storage)
    await seed_user(storage)
    config = Config(
        jwt_secret=JWT_SECRET,
        issuer="https://auth.example.com",
        dynamic_registration_enabled=True,
        consent_trusted_client_ids=["client1"],
    )
    app = create_app(config, storage)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="https://auth.example.com"
    ) as client_app:
        client_app.storage = storage
        client_app.app = app
        resp1, _code = await run_code_flow(client_app)
        assert resp1.status_code == 200, resp1.text
        refresh_token = resp1.json()["refresh_token"]
        family = (await storage.get_token_by_refresh_token(refresh_token)).token_family
        assert family

        revoked_once = asyncio.Event()
        real_revoke = storage.revoke_token_family
        real_save = storage.save_token

        async def revoke_family(fam: str) -> int:
            try:
                return await real_revoke(fam)
            finally:
                revoked_once.set()

        async def save_token(token):
            if token.token_family == family:
                try:
                    await asyncio.wait_for(revoked_once.wait(), timeout=1.0)
                except TimeoutError:
                    pass
            await real_save(token)

        storage.revoke_token_family = revoke_family
        storage.save_token = save_token

        results = await asyncio.gather(
            *(
                post_token(
                    client_app,
                    {"grant_type": "refresh_token", "refresh_token": refresh_token},
                    basic_auth=("client1", "s3cret"),
                )
                for _ in range(2)
            )
        )
        assert sorted(r.status_code for r in results) == [200, 400], [
            r.status_code for r in results
        ]

        # Reuse was detected, so no token in the family may remain live —
        # including the winner's successor, however the operations interleaved.
        storage.revoke_token_family = real_revoke
        storage.save_token = real_save
        live = [
            t for t in await storage.list_all_tokens() if t.token_family == family and not t.revoked
        ]
        assert live == []


async def test_id_token_includes_email_and_preferred_username(client_app):
    resp, _code = await run_code_flow(client_app, scope="openid email profile")
    assert resp.status_code == 200, resp.text
    id_token = resp.json()["id_token"]
    claims = jwt.decode(id_token, JWT_SECRET, algorithms=["HS256"], audience="client1")
    assert claims["email"] == "user_rfc@example.test"
    assert claims["preferred_username"] == "user_rfc"
    assert claims["c_hash"]
    assert claims["at_hash"]


async def test_id_token_echoes_nonce(client_app):
    resp, _code = await run_code_flow(client_app, scope="openid", nonce="nonce-value-123")
    assert resp.status_code == 200, resp.text
    id_token = resp.json()["id_token"]
    claims = jwt.decode(id_token, JWT_SECRET, algorithms=["HS256"], audience="client1")
    assert claims["nonce"] == "nonce-value-123"


async def test_expired_refresh_token_rejected(client_app):
    resp, _ = await run_code_flow(client_app, scope="read")
    refresh = resp.json()["refresh_token"]
    # Age the token row past the refresh TTL directly in storage.
    row = await client_app.storage.get_token_by_refresh_token(refresh)
    aged = row.model_copy(update={"created_at": row.created_at - timedelta(seconds=86400 + 60)})
    await client_app.storage.revoke_token(row.access_token)
    await client_app.storage.save_token(
        aged.model_copy(
            update={"id": uuid.uuid4().hex, "access_token": "at-aged", "refresh_token": "rt-aged"}
        )
    )
    resp2 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": "rt-aged"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp2.status_code == 400
    body = resp2.json()
    assert body["error"] == "invalid_grant"
    assert "expired" in body["error_description"]


async def test_refresh_reissues_id_token_for_openid_scope(client_app):
    resp, _ = await run_code_flow(client_app, scope="openid email")
    refresh = resp.json()["refresh_token"]
    resp2 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": refresh},
        basic_auth=("client1", "s3cret"),
    )
    assert resp2.status_code == 200
    body = resp2.json()
    assert body.get("id_token")
    claims = jwt.decode(body["id_token"], options={"verify_signature": False})
    assert claims["sub"] == "u1"
    assert "nonce" not in claims  # OIDC Core §12.2: no nonce on refresh
    assert claims["aud"] == "client1"
    assert claims["email"] == "user_rfc@example.test"
    # OIDC Core §3.3.2.11: at_hash = base64url-no-pad(left-half(SHA-256(access_token))),
    # computed here the same way the implementation does, against the NEW access token.
    expected_at_hash = (
        base64.urlsafe_b64encode(hashlib.sha256(body["access_token"].encode()).digest()[:16])
        .rstrip(b"=")
        .decode()
    )
    assert claims["at_hash"] == expected_at_hash


async def test_refresh_without_openid_scope_has_no_id_token(client_app):
    resp, _ = await run_code_flow(client_app, scope="read")
    resp2 = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": resp.json()["refresh_token"]},
        basic_auth=("client1", "s3cret"),
    )
    assert resp2.json().get("id_token") is None


# --- grant-type allow-list enforcement (Task 4) -------------------------------


async def test_auth_code_grant_requires_allowlist(client_app):
    await reseed_client(client_app, grant_types=["client_credentials"])
    resp = await post_token(
        client_app,
        {
            "grant_type": "authorization_code",
            "code": "x",
            "redirect_uri": "https://a.example/cb",
        },
        basic_auth=("client1", "s3cret"),
    )
    assert (resp.status_code, resp.json()["error"]) == (400, "unauthorized_client")


async def test_refresh_grant_requires_allowlist(client_app):
    await reseed_client(client_app, grant_types=["client_credentials"])
    resp = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": "x"},
        basic_auth=("client1", "s3cret"),
    )
    assert (resp.status_code, resp.json()["error"]) == (400, "unauthorized_client")


async def test_device_grant_requires_allowlist(client_app):
    await reseed_client(client_app, grant_types=["client_credentials"])
    resp = await post_token(
        client_app,
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": "x",
        },
        basic_auth=("client1", "s3cret"),
    )
    assert (resp.status_code, resp.json()["error"]) == (400, "unauthorized_client")


async def test_client_credentials_excess_scope_rejected(client_app):
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials", "scope": "read admin:everything"},
        basic_auth=("client1", "s3cret"),
    )
    assert (resp.status_code, resp.json()["error"]) == (400, "invalid_scope")


# --- RFC 6749 §5.2 error format gaps (Part 2 parity) ------------------------


async def test_missing_grant_type_returns_400_invalid_request(client_app):
    """RFC 6749 §5.2: grant_type is REQUIRED; a missing value is an
    invalid_request (400), not an auth failure — identical response for
    unauthenticated and authenticated calls."""
    # No credentials at all: the missing grant_type must be detected
    # before the auth layer and returned as 400 invalid_request.
    resp_no_auth = await client_app.post("/oauth/token", data={})
    assert resp_no_auth.status_code == 400, resp_no_auth.text
    assert resp_no_auth.json()["error"] == "invalid_request"

    # Authenticated call: same 400, never reaches auth decision.
    resp_with_auth = await post_token(
        client_app,
        {"client_id": "client1"},
        basic_auth=("client1", "s3cret"),
    )
    assert resp_with_auth.status_code == 400, resp_with_auth.text
    assert resp_with_auth.json()["error"] == "invalid_request"


async def test_unsupported_grant_type_without_client_auth_returns_400(client_app):
    """RFC 6749 §5.2: an unsupported grant_type is 400 unsupported_grant_type,
    not an auth error — even when the caller sends no client credentials."""
    # An unsupported grant_type without any credentials must be detected
    # before auth and returned as 400 unsupported_grant_type, not 401.
    resp = await client_app.post(
        "/oauth/token",
        data={"grant_type": "bogus_grant"},
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "unsupported_grant_type"

    # RFC 6749 §4.1.3: the "password" grant is also unsupported by this AS.
    resp_password = await client_app.post(
        "/oauth/token",
        data={"grant_type": "password"},
    )
    assert resp_password.status_code == 400, resp_password.text
    assert resp_password.json()["error"] == "unsupported_grant_type"
