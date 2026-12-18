"""RFC 8707 Resource Indicators — the `resource` parameter bound to the access-token `aud`.

Parity notes (Rust `crates/oauth2-actix/src/actors/token_actor.rs`):
- no resource -> `aud` stays `[client_id]`;
- the authorization_code grant uses the resource STORED on the code, ignoring
  any form value at redemption;
- refresh used to pass its own `resource` straight through; divergence 60
  now enforces RFC 8707 §2.2's "subset of the originally granted audience"
  rule and carries the old `aud` forward when no `resource` is sent.

Divergence 32 (beyond Rust): the value is validated as an absolute URI with no
fragment and rejected with `invalid_target` (RFC 8707 §2); Rust accepts any string.
"""

import base64
import json
from urllib.parse import parse_qs, urlparse

import jwt

from tests.conftest import build_client_app
from tests.helpers import device_verify_post, login_session, post_token
from tests.test_device_flow import start_device_flow
from tests.test_token_endpoint import _pkce_pair, run_code_flow

ISSUER = "https://auth.example.com"
REDIRECT_URI = "https://a.example/cb"
RESOURCE = "https://api.resource.test"
URN_RESOURCE = "urn:example:api"
OTHER_RESOURCE = "https://other.resource.test"
BASIC = ("client1", "s3cret")


def _claims(access_token: str) -> dict:
    return jwt.decode(access_token, options={"verify_signature": False})


async def _client_credentials(client_app, resource: str | None = None):
    data = {"grant_type": "client_credentials"}
    if resource is not None:
        data["resource"] = resource
    return await post_token(client_app, data, basic_auth=BASIC)


async def _authorize(client_app, resource: str | None = None) -> tuple[object, str]:
    """Log in and GET /oauth/authorize with PKCE + an optional `resource`."""
    await login_session(client_app)
    verifier, challenge = _pkce_pair()
    params = {
        "response_type": "code",
        "client_id": "client1",
        "redirect_uri": REDIRECT_URI,
        "scope": "read",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if resource is not None:
        params["resource"] = resource
    return await client_app.get("/oauth/authorize", params=params), verifier


async def test_vector_m_resource_to_aud_claim(client_app):
    resp = await _client_credentials(client_app, RESOURCE)
    assert resp.status_code == 200, resp.text
    access_token = resp.json()["access_token"]
    assert jwt.get_unverified_header(access_token)["typ"] == "at+JWT"
    claims = _claims(access_token)
    # Single audience serializes as a bare string (Rust serde parity).
    assert claims["aud"] == RESOURCE
    assert claims["client_id"] == "client1"
    assert claims["iss"] == ISSUER


async def test_rfc8707_resource_indicator_accepted_in_client_credentials(client_app):
    resp = await _client_credentials(client_app, RESOURCE)
    assert resp.status_code == 200, resp.text
    assert resp.json()["token_type"] == "Bearer"


async def test_resource_absent_keeps_client_id_aud(client_app):
    resp = await _client_credentials(client_app)
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == "client1"


async def test_resource_on_authorize_is_stored_on_code_and_bound_to_token_aud(client_app):
    resp, verifier = await _authorize(client_app, RESOURCE)
    assert resp.status_code == 302, resp.text
    code = parse_qs(urlparse(resp.headers["location"]).query)["code"][0]

    stored = await client_app.storage.get_authorization_code(code)
    assert stored.resource == RESOURCE

    token_resp = await post_token(
        client_app,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": "client1",
            "code_verifier": verifier,
            # Rust parity: the stored value wins; this form value is ignored.
            "resource": OTHER_RESOURCE,
        },
        basic_auth=BASIC,
    )
    assert token_resp.status_code == 200, token_resp.text
    assert _claims(token_resp.json()["access_token"])["aud"] == RESOURCE


async def _code_flow(client_app, resource: str | None = None) -> dict:
    """Full authorization_code flow with an optional `resource`; token body."""
    resp, verifier = await _authorize(client_app, resource)
    assert resp.status_code == 302, resp.text
    code = parse_qs(urlparse(resp.headers["location"]).query)["code"][0]
    token_resp = await post_token(
        client_app,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": "client1",
            "code_verifier": verifier,
        },
        basic_auth=BASIC,
    )
    assert token_resp.status_code == 200, token_resp.text
    return token_resp.json()


async def _refresh(client_app, refresh_token: str, resource: str | None = None):
    data = {"grant_type": "refresh_token", "refresh_token": refresh_token}
    if resource is not None:
        data["resource"] = resource
    return await post_token(client_app, data, basic_auth=BASIC)


async def test_refresh_with_in_set_resource_narrows(client_app):
    """Divergence 60: a `resource` already in the old token's `aud` is honored."""
    issued = await _code_flow(client_app, RESOURCE)
    assert _claims(issued["access_token"])["aud"] == RESOURCE

    refreshed = await _refresh(client_app, issued["refresh_token"], RESOURCE)
    assert refreshed.status_code == 200, refreshed.text
    assert _claims(refreshed.json()["access_token"])["aud"] == RESOURCE


async def test_refresh_with_out_of_set_resource_invalid_target_and_token_survives(client_app):
    """RFC 8707 §2.2: refresh may narrow the granted audience set, never widen it.

    The rejection lands BEFORE any revocation, so the refresh token (and its
    family) survives for the client's corrected retry.
    """
    issued = await _code_flow(client_app, RESOURCE)
    refresh_token = issued["refresh_token"]

    rejected = await _refresh(client_app, refresh_token, OTHER_RESOURCE)
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["error"] == "invalid_target"
    assert "originally granted" in rejected.json()["error_description"]

    retried = await _refresh(client_app, refresh_token)
    assert retried.status_code == 200, retried.text
    assert _claims(retried.json()["access_token"])["aud"] == RESOURCE


async def test_refresh_without_resource_keeps_old_aud(client_app):
    """No `resource` on refresh carries the old `aud` forward (it does NOT
    widen back to `[client_id]`, which is what this port did through 4b)."""
    issued = await _code_flow(client_app, RESOURCE)
    refreshed = await _refresh(client_app, issued["refresh_token"])
    assert refreshed.status_code == 200, refreshed.text
    assert _claims(refreshed.json()["access_token"])["aud"] == RESOURCE


async def test_refresh_without_granted_resource_still_rejects_new_one(client_app):
    """A grant with no `resource` has `aud == [client_id]`; refresh cannot
    invent a resource audience that was never granted."""
    issued = await _code_flow(client_app)
    assert _claims(issued["access_token"])["aud"] == "client1"

    rejected = await _refresh(client_app, issued["refresh_token"], RESOURCE)
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["error"] == "invalid_target"


async def test_refresh_opaque_mode_unchanged(client_app):
    """An opaque old access token carries no readable `aud`, so the subset
    check cannot apply and today's pass-through behavior is kept."""
    async with build_client_app({"access_tokens_opaque": True}) as opaque_app:
        issued = await _code_flow(opaque_app)
        refreshed = await _refresh(opaque_app, issued["refresh_token"], RESOURCE)
        assert refreshed.status_code == 200, refreshed.text
        assert "." not in refreshed.json()["access_token"]


async def test_resource_on_device_grant_binds_aud(client_app):
    start = await start_device_flow(client_app)
    assert start.status_code == 200, start.text
    device_code = start.json()["device_code"]
    user_code = start.json()["user_code"]

    await login_session(client_app)
    approve = await device_verify_post(client_app, user_code, "approve")
    assert approve.status_code == 200, approve.text

    resp = await post_token(
        client_app,
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "resource": RESOURCE,
        },
        basic_auth=BASIC,
    )
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == RESOURCE


async def test_invalid_resource_on_refresh_does_not_revoke_token_family(client_app):
    """A rejected `resource` must leave the refresh token (and its family) intact.

    The value is validated before the old token is revoked, so the client's
    corrected retry is an ordinary refresh — not refresh-token reuse, which
    would revoke the whole family.
    """
    resp, _ = await run_code_flow(client_app)
    assert resp.status_code == 200, resp.text
    refresh_token = resp.json()["refresh_token"]

    rejected = await post_token(
        client_app,
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "resource": "not-an-absolute-uri",
        },
        basic_auth=BASIC,
    )
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["error"] == "invalid_target"

    retried = await post_token(
        client_app,
        {"grant_type": "refresh_token", "refresh_token": refresh_token},
        basic_auth=BASIC,
    )
    assert retried.status_code == 200, retried.text
    assert _claims(retried.json()["access_token"])["aud"] == "client1"


async def test_urn_resource_accepted_as_aud(client_app):
    # RFC 3986 §4.3: an absolute URI's hier-part need not carry an authority.
    resp = await _client_credentials(client_app, URN_RESOURCE)
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == URN_RESOURCE


async def test_scheme_only_resource_rejected_invalid_target(client_app):
    resp = await _client_credentials(client_app, "https:")
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_target"


async def test_relative_resource_rejected_invalid_target(client_app):
    resp = await _client_credentials(client_app, "/api/resource")
    assert resp.status_code == 400, resp.text
    body = resp.json()
    assert body["error"] == "invalid_target"
    assert body["error_description"] == "resource must be an absolute URI without a fragment"


async def test_resource_with_fragment_rejected_invalid_target(client_app):
    resp = await _client_credentials(client_app, "https://api.resource.test/data#section")
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_target"


async def test_authorize_invalid_resource_redirects_with_invalid_target(client_app):
    resp, _ = await _authorize(client_app, "not-an-absolute-uri")
    assert resp.status_code == 302, resp.text
    location = resp.headers["location"]
    assert location.startswith(REDIRECT_URI)
    query = parse_qs(urlparse(location).query)
    assert query["error"] == ["invalid_target"]
    assert query["iss"] == [ISSUER]
    assert "code" not in query


async def test_introspection_aud_reflects_resource(client_app):
    resp = await _client_credentials(client_app, RESOURCE)
    assert resp.status_code == 200, resp.text
    access_token = resp.json()["access_token"]

    raw = f"{BASIC[0]}:{BASIC[1]}".encode()
    introspect = await client_app.post(
        "/oauth/introspect",
        data={"token": access_token},
        headers={"Authorization": "Basic " + base64.b64encode(raw).decode()},
    )
    assert introspect.status_code == 200, introspect.text
    body = introspect.json()
    assert body["active"] is True
    assert body["aud"] == RESOURCE


# --- per-client / server-wide resource allow-list -----------------------------

ALLOWED_RESOURCE = "https://api.example"
UNLISTED_RESOURCE = "https://other.example"
_DEVICE_URN = "urn:ietf:params:oauth:grant-type:device_code"


async def test_client_credentials_rejects_unlisted_resource():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        resp = await _client_credentials(app, UNLISTED_RESOURCE)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"] == "invalid_target"


async def test_client_credentials_accepts_listed_resource():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        resp = await _client_credentials(app, ALLOWED_RESOURCE)
        assert resp.status_code == 200, resp.text
        assert _claims(resp.json()["access_token"])["aud"] == ALLOWED_RESOURCE


async def test_allow_list_match_is_exact():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        for variant in (
            ALLOWED_RESOURCE + "/",
            ALLOWED_RESOURCE + ".evil",
            ALLOWED_RESOURCE + "/x",
        ):
            resp = await _client_credentials(app, variant)
            assert resp.status_code == 400, (variant, resp.text)
            assert resp.json()["error"] == "invalid_target"


async def test_absent_resource_unaffected_by_allow_list():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        resp = await _client_credentials(app)
        assert resp.status_code == 200, resp.text
        assert _claims(resp.json()["access_token"])["aud"] == "client1"


async def test_device_grant_rejects_unlisted_resource():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        start = (await start_device_flow(app)).json()
        await login_session(app)
        approve = await device_verify_post(app, start["user_code"], "approve")
        assert approve.status_code == 200, approve.text
        data = {
            "grant_type": _DEVICE_URN,
            "device_code": start["device_code"],
            "resource": UNLISTED_RESOURCE,
        }
        resp = await post_token(app, data, basic_auth=BASIC)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"] == "invalid_target"


async def test_jwt_bearer_rejects_unlisted_resource():
    from tests.helpers import generate_rsa_keypair
    from tests.test_jwt_bearer_grant import _assertion, _redeem, _setup

    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        key, jwks = generate_rsa_keypair()
        await _setup(app, jwks=jwks)
        resp = await _redeem(app, _assertion(key), resource=UNLISTED_RESOURCE)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"] == "invalid_target"


async def test_authorize_rejects_unlisted_resource():
    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        resp, _ = await _authorize(app, UNLISTED_RESOURCE)
        assert resp.status_code == 302, resp.text
        query = parse_qs(urlparse(resp.headers["location"]).query)
        assert query["error"] == ["invalid_target"]
        assert "code" not in query


async def test_per_client_resource_list_overrides_server_list():
    from tests.helpers import reseed_client

    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        await reseed_client(app, resources=json.dumps([UNLISTED_RESOURCE]))
        own = await _client_credentials(app, UNLISTED_RESOURCE)
        assert own.status_code == 200, own.text
        server_only = await _client_credentials(app, ALLOWED_RESOURCE)
        assert server_only.status_code == 400, server_only.text
        assert server_only.json()["error"] == "invalid_target"


async def test_per_client_list_without_server_list():
    from tests.helpers import reseed_client

    async with build_client_app() as app:
        await reseed_client(app, resources=json.dumps([ALLOWED_RESOURCE]))
        assert (await _client_credentials(app, ALLOWED_RESOURCE)).status_code == 200
        assert (await _client_credentials(app, UNLISTED_RESOURCE)).status_code == 400


async def test_malformed_or_empty_per_client_list_is_not_configured():
    from tests.helpers import reseed_client

    async with build_client_app({"resource_allow_list": [ALLOWED_RESOURCE]}) as app:
        for raw in ("[]", "not json", '{"a": 1}'):
            await reseed_client(app, resources=raw)
            ok = await _client_credentials(app, ALLOWED_RESOURCE)
            assert ok.status_code == 200, (raw, ok.text)
            bad = await _client_credentials(app, UNLISTED_RESOURCE)
            assert bad.status_code == 400, (raw, bad.text)


async def test_no_allow_list_configured_keeps_free_form_resource(client_app):
    resp = await _client_credentials(client_app, "https://anything.example/path")
    assert resp.status_code == 200, resp.text


async def test_refresh_still_narrows_and_allow_list_only_restricts(client_app):
    issued = await _code_flow(client_app, RESOURCE)
    # Narrowing rule still applies with no allow-list configured.
    assert (await _refresh(client_app, issued["refresh_token"], OTHER_RESOURCE)).status_code == 400

    # An allow-list that excludes the granted resource restricts the refresh.
    client_app.app.state.config.resource_allow_list = [OTHER_RESOURCE]
    rejected = await _refresh(client_app, issued["refresh_token"], RESOURCE)
    assert rejected.status_code == 400, rejected.text
    assert rejected.json()["error"] == "invalid_target"

    # It never widens: OTHER_RESOURCE is allowed but was not granted.
    still_rejected = await _refresh(client_app, issued["refresh_token"], OTHER_RESOURCE)
    assert still_rejected.status_code == 400, still_rejected.text

    # The refresh token survived the rejections.
    client_app.app.state.config.resource_allow_list = []
    ok = await _refresh(client_app, issued["refresh_token"], RESOURCE)
    assert ok.status_code == 200, ok.text


def test_resource_allow_list_env_is_comma_separated(monkeypatch):
    from oauth2_server.config import Config

    monkeypatch.setenv("OAUTH2_RESOURCE_ALLOW_LIST", "https://a.example, https://b.example")
    cfg = Config(jwt_secret="x" * 40)
    assert cfg.resource_allow_list == ["https://a.example", "https://b.example"]


# --- multi-`resource` (RFC 8707 §2/§3) ----------------------------------------

RESOURCE_A = "https://api-a.example/"
RESOURCE_B = "https://api-b.example/"


def _basic_headers() -> dict:
    raw = f"{BASIC[0]}:{BASIC[1]}".encode()
    return {"Authorization": "Basic " + base64.b64encode(raw).decode()}


async def _multi_resource_client_credentials(
    client_app, resources: list[str], *, query: bool = False
):
    """POST /oauth/token with repeated `resource` FORM fields (or query)."""
    headers = _basic_headers()
    data = {"grant_type": "client_credentials", "resource": resources}
    if query:
        url = "/oauth/token?" + "&".join(f"resource={r}" for r in resources)
        return await client_app.post(
            url, data={"grant_type": "client_credentials"}, headers=headers
        )
    return await client_app.post("/oauth/token", data=data, headers=headers)


async def test_client_credentials_multiple_resources_emits_aud_array(client_app):
    resp = await _multi_resource_client_credentials(client_app, [RESOURCE_A, RESOURCE_B])
    assert resp.status_code == 200, resp.text
    claims = _claims(resp.json()["access_token"])
    assert claims["aud"] == [RESOURCE_A, RESOURCE_B]


async def test_client_credentials_single_resource_emits_bare_string_aud(client_app):
    resp = await _multi_resource_client_credentials(client_app, [RESOURCE_A])
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == RESOURCE_A


async def test_client_credentials_duplicate_resource_deduplicates_preserving_order(client_app):
    resp = await _multi_resource_client_credentials(
        client_app, [RESOURCE_A, RESOURCE_B, RESOURCE_A]
    )
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == [RESOURCE_A, RESOURCE_B]


async def test_client_credentials_multi_resource_in_query_rejected(client_app):
    # Repeated `resource` in the QUERY string is a duplicate parameter (400).
    resp = await _multi_resource_client_credentials(
        client_app, [RESOURCE_A, RESOURCE_B], query=True
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_request"


async def test_client_credentials_blank_resource_rejected_invalid_target(client_app):
    resp = await _multi_resource_client_credentials(client_app, [""])
    assert resp.status_code == 400, resp.text
    body = resp.json()
    assert body["error"] == "invalid_target"
    assert body["error_description"] == "resource must be an absolute URI without a fragment"


async def test_client_credentials_one_bad_resource_rejected_invalid_target(client_app):
    resp = await _multi_resource_client_credentials(client_app, [RESOURCE_A, "/relative"])
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_target"


async def test_refresh_multi_resource_narrows_subset(client_app):
    # A code flow grants a single resource; refresh may present multiple
    # `resource` form params, provided every one is in the original audience.
    code = await _code_flow(client_app, RESOURCE)
    refresh_token = code["refresh_token"]

    resp = await client_app.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "resource": [RESOURCE, RESOURCE],
        },
        headers=_basic_headers(),
    )
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == RESOURCE


async def test_refresh_multi_resource_widening_rejected(client_app):
    code = await _code_flow(client_app, RESOURCE)
    refresh_token = code["refresh_token"]

    resp = await client_app.post(
        "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "resource": [RESOURCE, OTHER_RESOURCE],
        },
        headers=_basic_headers(),
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_target"


async def test_token_exchange_multi_resource_narrows_subject_aud(client_app):
    from tests.test_token_exchange import (
        _claims_jwt,
        _seed_exchange_client,
        _seed_subject_token,
    )

    await _seed_exchange_client(client_app)
    subject = _claims_jwt(aud=[RESOURCE_A, RESOURCE_B])
    await _seed_subject_token(client_app, access_token=subject, client_id="tx_client")

    raw = b"tx_client:tx_secret"
    headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    resp = await client_app.post(
        "/oauth/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "resource": [RESOURCE_A, RESOURCE_B],
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    aud = _claims(resp.json()["access_token"])["aud"]
    assert aud == [RESOURCE_A, RESOURCE_B]


async def test_device_grant_multi_resource_accepted(client_app):
    start = await start_device_flow(client_app)
    assert start.status_code == 200, start.text
    device_code = start.json()["device_code"]
    user_code = start.json()["user_code"]

    await login_session(client_app)
    approve = await device_verify_post(client_app, user_code, "approve")
    assert approve.status_code == 200, approve.text

    resp = await client_app.post(
        "/oauth/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "device_code": device_code,
            "resource": [RESOURCE_A, RESOURCE_B],
        },
        headers=_basic_headers(),
    )
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == [RESOURCE_A, RESOURCE_B]


async def test_jwt_bearer_multi_resource_accepted(client_app):
    from tests.helpers import generate_rsa_keypair
    from tests.test_jwt_bearer_grant import _assertion, _setup

    key, jwks = generate_rsa_keypair()
    await _setup(client_app, jwks=jwks)

    raw = b"jb_client:jb_secret"
    headers = {"Authorization": "Basic " + base64.b64encode(raw).decode()}
    resp = await client_app.post(
        "/oauth/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": _assertion(key),
            "resource": [RESOURCE_A, RESOURCE_B],
        },
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert _claims(resp.json()["access_token"])["aud"] == [RESOURCE_A, RESOURCE_B]
