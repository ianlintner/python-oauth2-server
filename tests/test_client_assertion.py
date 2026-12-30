"""RFC 7523 §3 JWT client authentication — `client_secret_jwt` /
`private_key_jwt`, the `(client_id, jti)` replay guard, and the `jwks_uri`
TTL cache.

Ported alongside `services/client_assertion.py` + `services/jwks_cache.py`
from the Rust `validate_jwt_client_assertion` / `enforce_jti_replay` /
`resolve_client_jwks` / `JwksCache` implementations.
"""

import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from oauth2_server.errors import OAuthError
from oauth2_server.models import Client
from oauth2_server.services.client_assertion import (
    JWT_BEARER_ASSERTION_TYPE,
    JtiGuardFull,
    JtiReplayGuard,
    rsa_key_from_jwks,
    validate_client_assertion,
    verification_key_from_jwks,
)
from oauth2_server.services.jwks_cache import (
    DEFAULT_TTL_SECS,
    JWKS_FETCH_TIMEOUT_SECS,
    MAX_TTL_SECS,
    MIN_TTL_SECS,
    JwksCache,
    parse_cache_control_max_age,
)
from tests.helpers import (
    TOKEN_ENDPOINT,
    generate_rsa_keypair,
    make_client_assertion,
    post_token,
    reseed_client,
)

# PyJWT warns (`InsecureKeyLengthWarning`, RFC 7518 §3.2) when an HMAC key is
# shorter than 32 bytes, and the shared `seed_client` fixture's `s3cret` is 6.
# Every `client_secret_jwt` test below reseeds `client1` with these instead, so
# the suite stays warning-free without a blanket filter.
CLIENT_SECRET_JWT_SECRET = "client1-secret-jwt-key-0123456789abcdef"
WRONG_CLIENT_SECRET = "wrong-secret-0123456789abcdefghijklmnop"


def _pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


async def reseed_secret_jwt_client(client_app, **overrides):
    """Reseed client1 as client_secret_jwt with the long HS256 secret."""
    return await reseed_client(
        client_app,
        token_endpoint_auth_method="client_secret_jwt",
        client_secret=CLIENT_SECRET_JWT_SECRET,
        **overrides,
    )


def generate_private_rsa_jwks(kid: str = "client-key-1") -> tuple[bytes, dict]:
    """Return `(private_key_pem, jwks_document)` where the JWKS carries the
    PRIVATE key material (`d`/`p`/`q`).

    A plausible client misconfiguration — registration only checks that
    `jwks` is a JSON object — which must be rejected as `invalid_client`
    rather than crashing the token endpoint.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = _pem(private_key)
    private_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key, as_dict=True)
    private_jwk["kid"] = kid
    return pem, {"keys": [private_jwk]}


def assertion_form(assertion: str, **extra) -> dict:
    form = {
        "grant_type": "client_credentials",
        "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
        "client_assertion": assertion,
        "client_id": "client1",
    }
    form.update(extra)
    return {k: v for k, v in form.items() if v is not None}


# --------------------------------------------------------------------------
# client_secret_jwt (HS256)
# --------------------------------------------------------------------------


async def test_rfc7523_client_secret_jwt_authentication(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text
    assert resp.json()["token_type"] == "Bearer"


async def test_rfc7523_client_secret_jwt_wrong_secret_fails(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", WRONG_CLIENT_SECRET, "HS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"
    assert "client_secret_jwt validation failed" in resp.json()["error_description"]


async def test_client_secret_jwt_rejects_rs256_alg(client_app):
    await reseed_secret_jwt_client(client_app)
    private_pem, _ = generate_rsa_keypair()
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "client_secret_jwt requires HS256 algorithm"


# --------------------------------------------------------------------------
# private_key_jwt (RS256, inline jwks)
# --------------------------------------------------------------------------


async def test_rfc7523_private_key_jwt_authentication(client_app):
    private_pem, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )
    assertion = make_client_assertion(
        "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text
    assert resp.json()["token_type"] == "Bearer"


async def test_private_key_jwt_kid_mismatch_rejected(client_app):
    private_pem, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )
    assertion = make_client_assertion(
        "client1", private_pem, "RS256", headers={"kid": "some-other-kid"}
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "No matching kid in client JWKS"


async def test_private_key_jwt_rejects_hs256_alg(client_app):
    _, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert (
        resp.json()["error_description"]
        == "private_key_jwt requires RS256, PS256 or ES256 algorithm"
    )


@pytest.mark.parametrize("alg", [None, 1, [], {}])
def test_private_key_jwt_requires_string_alg(monkeypatch, alg):
    # Exercise the type contract at the header-reader boundary, before key selection.
    client = Client.model_construct(token_endpoint_auth_method="private_key_jwt")
    monkeypatch.setattr(jwt, "get_unverified_header", lambda _: {"alg": alg})
    with pytest.raises(OAuthError) as exc:
        validate_client_assertion(
            client, "unused", TOKEN_ENDPOINT, jwks=None, guard=JtiReplayGuard()
        )
    assert exc.value.error == "invalid_client"


@pytest.mark.parametrize("alg", [None, 1, [], {}])
def test_shared_selector_requires_string_alg(alg):
    with pytest.raises(OAuthError) as exc:
        verification_key_from_jwks(None, None, alg, error="invalid_request_object")
    assert exc.value.error == "invalid_request_object"


async def test_private_key_jwt_private_jwk_rejected(client_app):
    """A registered JWKS carrying private key material must not reach
    `jwt.decode` — `RSAAlgorithm.from_jwk` hands back an `RSAPrivateKey`,
    whose missing `.verify` would escape as an `AttributeError` (500)
    rather than the contracted `invalid_client` body."""
    private_pem, private_jwks = generate_private_rsa_jwks()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(private_jwks),
    )
    assertion = make_client_assertion(
        "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"
    assert resp.json()["error_description"] == "Client JWKS key is not an RSA public key"


async def test_private_key_jwt_without_jwks_rejected(client_app):
    private_pem, _ = generate_rsa_keypair()
    await reseed_client(client_app, token_endpoint_auth_method="private_key_jwt")
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert (
        resp.json()["error_description"]
        == "Client must register jwks or jwks_uri for private_key_jwt"
    )


# --------------------------------------------------------------------------
# Claim validation
# --------------------------------------------------------------------------


async def test_assertion_wrong_audience_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", aud="https://evil.example/oauth/token"
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert "client_secret_jwt validation failed" in resp.json()["error_description"]


async def test_assertion_iss_sub_mismatch_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iss="someone-else"
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "JWT iss/sub must equal client_id"


async def test_assertion_missing_jti_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256", jti=None)
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert (
        resp.json()["error_description"]
        == "client_assertion missing required jti claim (RFC 7523 §3)"
    )


async def test_assertion_expired_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion(
        "client1",
        CLIENT_SECRET_JWT_SECRET,
        "HS256",
        exp=int(time.time()) - 60,
        iat=int(time.time()) - 120,
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert "client_secret_jwt validation failed" in resp.json()["error_description"]


async def test_vector_l_client_assertion_jti_replay(client_app):
    """RFC 7523 §3 / RFC 9700 §2.5: same `(client_id, jti)` presented twice is rejected."""
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")

    first = await post_token(client_app, assertion_form(assertion))
    assert first.status_code == 200, first.text

    replay = await post_token(client_app, assertion_form(assertion))
    assert replay.status_code == 401, replay.text
    assert replay.json()["error"] == "invalid_client"
    assert replay.json()["error_description"] == "client_assertion jti has already been used"


async def test_long_lived_assertion_rejected_at_validation(client_app):
    await reseed_secret_jwt_client(client_app)
    client = await client_app.storage.get_client("client1")
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", exp=int(time.time()) + 900
    )
    with pytest.raises(OAuthError) as exc_info:
        validate_client_assertion(
            client, assertion, TOKEN_ENDPOINT, jwks=None, guard=JtiReplayGuard()
        )
    assert exc_info.value.error == "invalid_client"
    assert exc_info.value.description == (
        "client_assertion lifetime exceeds the maximum of 300 seconds"
    )


async def test_long_lived_client_assertion_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", exp=int(time.time()) + 900
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def test_assertion_within_window_accepted_and_replay_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    now = int(time.time())
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=now, exp=now + 250
    )
    first = await post_token(client_app, assertion_form(assertion))
    assert first.status_code == 200, first.text
    second = await post_token(client_app, assertion_form(assertion))
    assert second.status_code == 401, second.text
    assert second.json()["error"] == "invalid_client"


async def test_assertion_with_backdated_iat_still_bounded(client_app):
    await reseed_secret_jwt_client(client_app)
    now = int(time.time())
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=now - 5000, exp=now + 900
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def test_assertion_lifetime_measured_from_iat(client_app):
    """`exp` is near, but `exp - iat` exceeds the cap."""
    await reseed_secret_jwt_client(client_app)
    now = int(time.time())
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=now - 1000, exp=now + 30
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def test_assertion_without_iat_accepted(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=None, exp=int(time.time()) + 120
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text


async def test_assertion_future_iat_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    now = int(time.time())
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=now + 600, exp=now + 660
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def test_assertion_small_future_iat_within_skew_accepted(client_app):
    await reseed_secret_jwt_client(client_app)
    now = int(time.time())
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat=now + 20, exp=now + 120
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text


async def test_assertion_non_numeric_iat_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256", iat="soon")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def test_private_key_jwt_long_lived_assertion_rejected(client_app):
    private_pem, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )
    assertion = make_client_assertion(
        "client1",
        private_pem,
        "RS256",
        headers={"kid": "client-key-1"},
        exp=int(time.time()) + 900,
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


# --------------------------------------------------------------------------
# Dispatch / form shape
# --------------------------------------------------------------------------


async def test_assertion_without_form_client_id_resolves_from_sub(client_app):
    """Divergence 36: only `client_assertion` in the form; client from `sub`."""
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")
    resp = await post_token(client_app, assertion_form(assertion, client_id=None))
    assert resp.status_code == 200, resp.text


async def test_missing_client_assertion_type_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")
    resp = await post_token(client_app, assertion_form(assertion, client_assertion_type=None))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Missing client_assertion_type"


async def test_unsupported_client_assertion_type_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")
    resp = await post_token(
        client_app, assertion_form(assertion, client_assertion_type="urn:example:saml2-bearer")
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Unsupported client_assertion_type"


async def test_missing_client_assertion_rejected(client_app):
    await reseed_secret_jwt_client(client_app)
    resp = await post_token(
        client_app,
        {
            "grant_type": "client_credentials",
            "client_id": "client1",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
        },
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Missing client_assertion"


async def test_jwt_client_presenting_basic_auth_is_rejected(client_app):
    """Dispatch is strictly on the REGISTERED method: a `client_secret_jwt`
    client cannot fall back to `client_secret_basic`, even with the correct
    secret."""
    await reseed_secret_jwt_client(client_app)
    resp = await post_token(
        client_app,
        {"grant_type": "client_credentials"},
        basic_auth=("client1", CLIENT_SECRET_JWT_SECRET),
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Missing client_assertion_type"


# --------------------------------------------------------------------------
# jwks_uri fetch + cache
# --------------------------------------------------------------------------


def _install_mock_jwks_transport(client_app, handler) -> None:
    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    client_app.app.state.http_client = mock_client
    client_app.app.state.jwks_cache = JwksCache(mock_client)


async def test_private_key_jwt_jwks_uri_fetched_once_and_cached(client_app):
    private_pem, jwks = generate_rsa_keypair()
    fetches: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        fetches.append(str(request.url))
        return httpx.Response(200, json=jwks, headers={"Cache-Control": "max-age=300"})

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )

    for _ in range(2):
        assertion = make_client_assertion(
            "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
        )
        resp = await post_token(client_app, assertion_form(assertion))
        assert resp.status_code == 200, resp.text

    # The fetch pins the validated DNS answer, so the transport sees the
    # resolved address; the original host is carried in the Host header.
    assert len(fetches) == 1
    assert fetches[0].endswith("/jwks.json")
    assert fetches[0].startswith("https://")


async def test_jwks_fetch_uses_explicit_timeout(client_app):
    """The 10 s JWKS fetch budget must be `JwksCache`'s own, not whatever
    timeout the shared outbound client happens to have been built with."""
    private_pem, jwks = generate_rsa_keypair()
    timeouts: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        timeouts.append(request.extensions.get("timeout"))
        return httpx.Response(200, json=jwks)

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )
    assertion = make_client_assertion(
        "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text
    assert timeouts == [
        dict.fromkeys(("connect", "pool", "read", "write"), JWKS_FETCH_TIMEOUT_SECS)
    ]


async def test_private_key_jwt_jwks_uri_http_error_rejected(client_app):
    """A fetch failure is reported as a fixed string: echoing the URL, the
    upstream status or the transport exception back to the caller would turn
    the token endpoint into a port-scan / SSRF oracle."""
    private_pem, _ = generate_rsa_keypair()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    description = resp.json()["error_description"]
    assert description == "Failed to fetch jwks_uri"
    assert "client.example" not in description
    assert "500" not in description
    assert "boom" not in description


async def test_jwks_uri_transport_error_description_leaks_nothing(client_app):
    private_pem, _ = generate_rsa_keypair()

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("[Errno 61] Connection refused", request=request)

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    description = resp.json()["error_description"]
    assert description == "Failed to fetch jwks_uri"
    assert "client.example" not in description
    assert "Connection refused" not in description


async def test_jwks_uri_invalid_json_description_leaks_nothing(client_app):
    private_pem, _ = generate_rsa_keypair()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="{not json")

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    description = resp.json()["error_description"]
    assert description == "jwks_uri returned an invalid JWKS document"
    assert "client.example" not in description


@pytest.mark.parametrize(
    ("cache_control", "expected"),
    [
        ("max-age=5", MIN_TTL_SECS),
        ("max-age=999999", MAX_TTL_SECS),
        (None, DEFAULT_TTL_SECS),
        ("public, max-age=600", 600),
        ("no-cache", DEFAULT_TTL_SECS),
    ],
)
def test_jwks_cache_ttl_from_cache_control_clamped(cache_control, expected):
    headers = httpx.Headers({} if cache_control is None else {"Cache-Control": cache_control})
    assert parse_cache_control_max_age(headers) == expected


# --------------------------------------------------------------------------
# JtiReplayGuard unit tests
# --------------------------------------------------------------------------


def test_jti_guard_first_observation_fresh_replay_rejected():
    guard = JtiReplayGuard()
    assert guard.observe("c1", "jti-a", 60) is True
    assert guard.observe("c1", "jti-a", 60) is False


def test_jti_guard_different_clients_do_not_collide():
    guard = JtiReplayGuard()
    assert guard.observe("c1", "jti-x", 60) is True
    assert guard.observe("c2", "jti-x", 60) is True


def test_jti_guard_expired_entry_fresh_again(monkeypatch):
    guard = JtiReplayGuard()
    clock = {"now": 1_000.0}
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])

    assert guard.observe("c1", "jti-z", 10) is True
    clock["now"] = 1_005.0
    assert guard.observe("c1", "jti-z", 10) is False
    clock["now"] = 1_011.0
    assert guard.observe("c1", "jti-z", 10) is True


def test_jti_guard_ttl_clamped_to_five_minutes(monkeypatch):
    guard = JtiReplayGuard()
    clock = {"now": 1_000.0}
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])

    assert guard.observe("c1", "jti-long", 86_400) is True
    clock["now"] = 1_000.0 + 301
    assert guard.observe("c1", "jti-long", 86_400) is True


def test_jti_guard_fails_closed_at_capacity_without_evicting_live_entries():
    guard = JtiReplayGuard(max_entries=2)
    assert guard.observe("c", "j-0", 60) is True
    assert guard.observe("c", "j-1", 60) is True
    with pytest.raises(JtiGuardFull):
        guard.observe("c", "j-2", 60)
    assert len(guard._entries) == 2
    # live entries were not evicted: both are still replays
    assert guard.observe("c", "j-0", 60) is False
    assert guard.observe("c", "j-1", 60) is False


def test_jti_guard_reclaims_expired_entries_at_capacity(monkeypatch):
    guard = JtiReplayGuard(max_entries=1)
    clock = {"now": 1_000.0}
    monkeypatch.setattr(time, "monotonic", lambda: clock["now"])
    assert guard.observe("c", "a", 10) is True
    clock["now"] += 11
    assert guard.observe("c", "b", 10) is True


# --------------------------------------------------------------------------
# Other endpoints
# --------------------------------------------------------------------------


async def test_introspection_accepts_client_secret_jwt(client_app):
    """Rust parity: every endpoint expects `aud` == TOKEN endpoint URL."""
    await reseed_secret_jwt_client(client_app)

    token_resp = await post_token(
        client_app,
        assertion_form(make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")),
    )
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]

    resp = await client_app.post(
        "/oauth/introspect",
        data={
            "token": access_token,
            "client_id": "client1",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256"),
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["active"] is True


async def test_assertion_spent_at_token_endpoint_rejected_at_introspect(client_app):
    """`app.state.jti_guard` is shared across every endpoint that
    authenticates a client, so an assertion already spent at /oauth/token
    cannot be replayed at /oauth/introspect."""
    await reseed_secret_jwt_client(client_app)
    assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256")

    token_resp = await post_token(client_app, assertion_form(assertion))
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]

    resp = await client_app.post(
        "/oauth/introspect",
        data={
            "token": access_token,
            "client_id": "client1",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": assertion,
        },
    )
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"
    assert resp.json()["error_description"] == "client_assertion jti has already been used"


async def test_introspection_accepts_private_key_jwt(client_app):
    private_pem, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )

    def fresh_assertion() -> str:
        return make_client_assertion(
            "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
        )

    token_resp = await post_token(client_app, assertion_form(fresh_assertion()))
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]

    resp = await client_app.post(
        "/oauth/introspect",
        data={
            "token": access_token,
            "client_id": "client1",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": fresh_assertion(),
        },
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["active"] is True


async def test_revocation_accepts_private_key_jwt(client_app):
    """/oauth/revoke authenticates the client the same way — and the
    expected `aud` is still the TOKEN endpoint URL."""
    private_pem, jwks = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps(jwks),
    )

    def fresh_assertion() -> str:
        return make_client_assertion(
            "client1", private_pem, "RS256", headers={"kid": "client-key-1"}
        )

    token_resp = await post_token(client_app, assertion_form(fresh_assertion()))
    assert token_resp.status_code == 200, token_resp.text
    access_token = token_resp.json()["access_token"]

    resp = await client_app.post(
        "/oauth/revoke",
        data={
            "token": access_token,
            "client_id": "client1",
            "client_assertion_type": JWT_BEARER_ASSERTION_TYPE,
            "client_assertion": fresh_assertion(),
        },
    )
    assert resp.status_code == 200, resp.text

    stored = await client_app.storage.get_token_by_access_token(access_token)
    assert stored.revoked is True


# --------------------------------------------------------------------------
# Registration
# --------------------------------------------------------------------------


async def test_rfc7591_private_key_jwt_requires_jwks(client_app):
    resp = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
        },
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_client_metadata"
    assert "jwks" in resp.json()["error_description"]

    _, jwks = generate_rsa_keypair()
    ok = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks,
        },
    )
    assert ok.status_code == 201, ok.text
    assert ok.json()["token_endpoint_auth_method"] == "private_key_jwt"
    assert ok.json()["jwks"] == jwks


async def test_rfc7591_jwks_and_jwks_uri_mutually_exclusive(client_app):
    _, jwks = generate_rsa_keypair()
    resp = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks,
            "jwks_uri": "https://app.example/jwks.json",
        },
    )
    assert resp.status_code == 400, resp.text
    assert resp.json()["error"] == "invalid_client_metadata"
    assert resp.json()["error_description"] == "jwks and jwks_uri are mutually exclusive"


async def test_registration_accepts_client_secret_jwt(client_app):
    resp = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "client_secret_jwt",
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["token_endpoint_auth_method"] == "client_secret_jwt"


async def test_registration_private_key_jwt_echoes_jwks_uri(client_app):
    resp = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": "https://app.example/jwks.json",
        },
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["jwks_uri"] == "https://app.example/jwks.json"


@pytest.mark.parametrize(
    "jwks_uri",
    [
        "http://app.example/jwks.json",
        "https://localhost/jwks.json",
        "https://localhost:8443/jwks.json",
        "https://127.0.0.1/jwks.json",
        "https://127.0.0.53:9200/jwks.json",
        "https://[::1]/jwks.json",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/jwks.json",
        # Alternative spellings of 127.0.0.1 that `ipaddress.ip_address`
        # rejects but `inet_aton` (and therefore every real resolver)
        # accepts.
        "https://2130706433/jwks.json",
        "https://0177.0.0.1/jwks.json",
        "https://127.1/jwks.json",
        # IPv4-mapped IPv6 loopback.
        "https://[::ffff:127.0.0.1]/jwks.json",
        "/jwks.json",
        "https:///jwks.json",
        "https://app.example/jwks.json#frag",
    ],
)
async def test_registration_rejects_unsafe_jwks_uri(client_app, jwks_uri):
    """SSRF / port-scan guard: `jwks_uri` is the one client-supplied URL the
    server itself dereferences, so it must be an absolute `https` URL that
    does not point back at the host's own network."""
    resp = await client_app.post(
        "/connect/register",
        json={
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": jwks_uri,
        },
    )
    assert resp.status_code == 400, resp.text
    assert resp.json() == {
        "error": "invalid_client_metadata",
        "error_description": "jwks_uri must be an absolute https URL",
    }


async def test_private_key_jwt_inline_jwks_not_an_object_rejected(client_app):
    """A syntactically-valid inline JWKS that is not a `{"keys": [...]}`
    object must still produce a 401, not an unhandled 500."""
    private_pem, _ = generate_rsa_keypair()
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks=json.dumps([{"kty": "RSA"}]),
    )
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Client JWKS missing 'keys' array"


async def test_private_key_jwt_inline_jwks_invalid_json_rejected(client_app):
    private_pem, _ = generate_rsa_keypair()
    await reseed_client(client_app, token_endpoint_auth_method="private_key_jwt", jwks="{not json")
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Client inline JWKS is not valid JSON"


async def test_private_key_jwt_jwks_uri_document_missing_keys_rejected(client_app):
    private_pem, _ = generate_rsa_keypair()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"not_keys": []})

    _install_mock_jwks_transport(client_app, handler)
    await reseed_client(
        client_app,
        token_endpoint_auth_method="private_key_jwt",
        jwks_uri="https://client.example/jwks.json",
    )
    assertion = make_client_assertion("client1", private_pem, "RS256")
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    description = resp.json()["error_description"]
    assert description == "jwks_uri returned an invalid JWKS document"
    assert "client.example" not in description


def _generate_ec_keypair(kid="ec-key-1"):
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = _pem(key)
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk["kid"] = kid
    return pem, {"keys": [jwk]}


@pytest.mark.parametrize("alg", ["RS256", "PS256", "ES256"])
async def test_private_key_jwt_without_kid_uses_matching_family(client_app, alg):
    rsa_pem, rsa_jwks = generate_rsa_keypair()
    ec_pem, ec_jwks = _generate_ec_keypair()
    if alg == "ES256":
        pem, keys = ec_pem, rsa_jwks["keys"] + ec_jwks["keys"]
    elif alg == "PS256":
        rsa_jwks["keys"][0].pop("alg", None)
        pem, keys = rsa_pem, ec_jwks["keys"] + rsa_jwks["keys"]
    else:
        pem, keys = rsa_pem, ec_jwks["keys"] + rsa_jwks["keys"]
    await reseed_client(
        client_app, token_endpoint_auth_method="private_key_jwt", jwks=json.dumps({"keys": keys})
    )
    assertion = make_client_assertion("client1", pem, alg)
    assert "kid" not in jwt.get_unverified_header(assertion)
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text


async def test_client_secret_jwt_par_audiences_are_endpoint_specific(client_app):
    await reseed_secret_jwt_client(client_app)
    issuer = "https://auth.example.com"
    for aud in (issuer, TOKEN_ENDPOINT, f"{issuer}/oauth/par"):
        assertion = make_client_assertion("client1", CLIENT_SECRET_JWT_SECRET, "HS256", aud=aud)
        resp = await client_app.post(
            "/oauth/par", data=assertion_form(assertion, grant_type=None, response_type="code")
        )
        assert resp.status_code == 201, (aud, resp.text)
    assertion = make_client_assertion(
        "client1", CLIENT_SECRET_JWT_SECRET, "HS256", aud=f"{issuer}/oauth/par"
    )
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


async def _reseed_pk(client_app, jwks):
    await reseed_client(client_app, token_endpoint_auth_method="private_key_jwt", jwks=jwks)


async def test_private_key_jwt_es256_accepted(client_app):
    pem, jwks = _generate_ec_keypair()
    await _reseed_pk(client_app, json.dumps(jwks))
    assertion = make_client_assertion("client1", pem, "ES256", headers={"kid": "ec-key-1"})
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text


async def test_private_key_jwt_ps256_accepted(client_app):
    pem, jwks = generate_rsa_keypair()
    jwks["keys"][0].pop("alg", None)  # unpinned RSA key may verify PS256
    await _reseed_pk(client_app, json.dumps(jwks))
    assertion = make_client_assertion("client1", pem, "PS256", headers={"kid": "client-key-1"})
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 200, resp.text


async def test_private_key_jwt_key_policy_rejects_ineligible_rsa(client_app):
    pem, jwks = generate_rsa_keypair()  # JWK pins alg="RS256"
    await _reseed_pk(client_app, json.dumps(jwks))
    assertion = make_client_assertion("client1", pem, "PS256", headers={"kid": "client-key-1"})
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Client JWKS key is not suitable for PS256"
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = _pem(key)
    jwk = jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key(), as_dict=True)
    jwk["kid"] = "small-key-1"
    await _reseed_pk(client_app, json.dumps({"keys": [jwk]}))
    assertion = make_client_assertion("client1", pem, "RS256", headers={"kid": "small-key-1"})
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error_description"] == "Client JWKS key is not suitable for RS256"


async def test_private_key_jwt_token_audience_is_issuer_only(client_app):
    pem, jwks = generate_rsa_keypair()
    await _reseed_pk(client_app, json.dumps(jwks))
    issuer = TOKEN_ENDPOINT.rsplit("/oauth/token", 1)[0]
    hdr = {"kid": "client-key-1"}
    for aud, expected in ((issuer, 200), (f"{issuer}/oauth/par", 401)):
        a = make_client_assertion("client1", pem, "RS256", aud=aud, headers=hdr)
        resp = await post_token(client_app, assertion_form(a))
        assert resp.status_code == expected, (aud, resp.text)


async def test_private_key_jwt_private_ec_jwk_rejected(client_app):
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    pem = _pem(key)
    jwk = jwt.algorithms.ECAlgorithm.to_jwk(key, as_dict=True)
    jwk["kid"] = "ec-key-1"
    await _reseed_pk(client_app, json.dumps({"keys": [jwk]}))
    assertion = make_client_assertion("client1", pem, "ES256", headers={"kid": "ec-key-1"})
    resp = await post_token(client_app, assertion_form(assertion))
    assert resp.status_code == 401, resp.text
    assert resp.json()["error"] == "invalid_client"


def test_shared_selector_key_policy_and_no_kid_ps256():
    _, rs = generate_rsa_keypair()
    _, ps = generate_rsa_keypair("ps")
    ps["keys"][0].pop("alg", None)
    key = verification_key_from_jwks({"keys": rs["keys"] + ps["keys"]}, None, "PS256")
    exp = jwt.algorithms.RSAAlgorithm.from_jwk(ps["keys"][0]).public_numbers()
    assert key.public_numbers() == exp
    for meta in ({"use": "enc"}, {"key_ops": ["encrypt"]}):
        bad = {"keys": [{**rs["keys"][0], **meta}]}
        with pytest.raises(OAuthError) as exc:
            verification_key_from_jwks(bad, "client-key-1", "RS256")
        assert exc.value.description == "Client JWKS key is not suitable for RS256"
        with pytest.raises(OAuthError):
            rsa_key_from_jwks(bad, "client-key-1")
