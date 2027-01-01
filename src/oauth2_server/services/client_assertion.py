"""RFC 7523 §3 JWT client authentication — `client_secret_jwt` (HS256) and
`private_key_jwt` (RS256, PS256, or ES256) client assertions, plus the
`(client_id, jti)` replay guard.

Ported from `validate_jwt_client_assertion` / `enforce_jti_replay`
(`crates/oauth2-actix/src/handlers/oauth.rs`) and `JtiReplayGuard`
(`crates/oauth2-actix/src/security/jti_replay.rs`); the
`invalid_client` descriptions below are reproduced verbatim from those
functions so the two servers' error bodies match.

**Single-process only** — like `DpopReplayStore` (services/dpop.py) and
`ParStore` (services/par.py), `JtiReplayGuard` keeps its state in a plain
`dict` on the instance rather than in shared storage. A multi-worker or
multi-instance deployment needs this backed by e.g. Redis before the
replay guarantee holds across replicas; the Rust implementation has the
same limitation (an in-process `Mutex<HashMap>` behind a `OnceLock`).
"""

from __future__ import annotations

import logging
import math
from collections.abc import Sequence

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from jwt.algorithms import ECAlgorithm, RSAAlgorithm

from oauth2_server.errors import OAuthError
from oauth2_server.models import Client
from oauth2_server import clock

logger = logging.getLogger(__name__)

# RFC 7523 §2.2 assertion type URI.
JWT_BEARER_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

# Upper bound on how long a single `(client_id, jti)` entry may live. RFC
# 7523 §3 does not cap `exp`, so an assertion with a multi-day window would
# otherwise turn the guard into a near-permanent store (jti_replay.rs
# `MAX_TTL_SECS`).
MAX_JTI_TTL_SECS = 300

# Tolerated forward clock drift between the client and this server when
# checking `iat`.
IAT_SKEW_SECS = 60

# Hard cap on in-memory entries so a client rotating `jti` values cannot
# exhaust memory (jti_replay.rs `DEFAULT_MAX_ENTRIES`).
DEFAULT_MAX_ENTRIES = 100_000

# Asymmetric algorithms accepted for `private_key_jwt`. The assertion
# header's `alg` must be one of these exactly; `client_secret_jwt` is
# pinned separately to HS256 below (zero downgrade between the two).
ASYMMETRIC_ASSERTION_ALGS = frozenset({"RS256", "PS256", "ES256"})

_REQUIRED_CLAIMS = ["exp", "sub", "iss", "aud"]


class JtiGuardFull(Exception):
    """Raised by `JtiReplayGuard.observe` when every slot holds a live entry."""


class JtiReplayGuard:
    """In-memory `(client_id, jti)` -> monotonic-expiry map guarding against
    client-assertion replay (RFC 7523 §3 / RFC 9700 §2.5).

    Mirrors `DpopReplayStore` (services/dpop.py): `clock.monotonic()` clock,
    a full sweep of expired entries on every call, and no external
    dependencies. **Single-process only** — see the module docstring.
    """

    def __init__(self, max_entries: int = DEFAULT_MAX_ENTRIES) -> None:
        self._entries: dict[str, float] = {}
        self._max_entries = max(1, max_entries)

    def _sweep_expired(self, now: float) -> None:
        expired = [key for key, expiry in self._entries.items() if expiry <= now]
        for key in expired:
            del self._entries[key]

    def observe(self, client_id: str, jti: str, ttl_secs: float) -> bool:
        """Record `(client_id, jti)` for `ttl_secs` (clamped to
        `MAX_JTI_TTL_SECS`). Returns True when the pair is fresh, False when
        it has already been seen within its validity window."""
        ttl = min(max(float(ttl_secs), 0.0), float(MAX_JTI_TTL_SECS))
        now = clock.monotonic()
        self._sweep_expired(now)

        key = f"{client_id}\0{jti}"
        if key in self._entries:
            return False

        # Hard cap — fail CLOSED. Evicting a still-live entry would let its
        # assertion be replayed within the validity window, so refuse the new
        # assertion instead (expired entries were already reclaimed above).
        if len(self._entries) >= self._max_entries:
            raise JtiGuardFull("jti replay guard is at capacity")

        self._entries[key] = now + ttl
        return True


def unverified_assertion_subject(assertion: str) -> str | None:
    """Best-effort read of a client assertion's `sub` WITHOUT verifying its
    signature.

    Two callers, both of which need only a lookup key rather than a trusted
    identity: `ClientService.authenticate` resolving the client for a form
    that carries `client_assertion` but no `client_id` (divergence 36), and
    `routes/token.py::_extract_client_id_for_penalty` picking the
    `invalid_client` penalty bucket. The value is always re-checked against
    the verified `sub`/`iss` in `validate_client_assertion` before it can
    authenticate anything.
    """
    if not assertion:
        return None
    try:
        claims = jwt.decode(assertion, options={"verify_signature": False})  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode -- untrusted subject selects candidate client only; full verify before accept (docs/security/static-analysis-dispositions.md)
    except jwt.PyJWTError:
        return None
    sub = claims.get("sub")
    return sub if isinstance(sub, str) and sub else None


def validate_client_assertion(
    client: Client,
    assertion: str,
    token_endpoint_url: str,
    *,
    jwks: dict | None,
    guard: JtiReplayGuard,
    issuer: str | None = None,
    extra_audiences: Sequence[str] = (),
) -> None:
    """Validate an RFC 7523 §3 client assertion for `client`, raising
    `OAuthError("invalid_client", ...)` on any failure.

    `jwks` must be pre-resolved by the caller (`jwks_cache.
    resolve_client_jwks`) for `private_key_jwt`; it is ignored for
    `client_secret_jwt`. Accept the token endpoint and the configured
    issuer as audiences. Only PAR supplies its own endpoint as an extra
    audience (RFC 9126 §2).
    """
    method = client.token_endpoint_auth_method
    if method not in ("client_secret_jwt", "private_key_jwt"):
        raise OAuthError("invalid_client", "Client is not configured for JWT authentication")

    try:
        header = jwt.get_unverified_header(assertion)
    except jwt.PyJWTError as exc:
        raise OAuthError("invalid_client", "Malformed client_assertion JWT") from exc

    header_alg = header.get("alg")
    if method == "client_secret_jwt":
        if header_alg != "HS256":
            raise OAuthError("invalid_client", f"{method} requires HS256 algorithm")
    elif not isinstance(header_alg, str) or header_alg not in ASYMMETRIC_ASSERTION_ALGS:
        raise OAuthError(
            "invalid_client", "private_key_jwt requires RS256, PS256 or ES256 algorithm"
        )

    if method == "client_secret_jwt":
        key: object = client.hmac_secret()
        if not key:
            raise OAuthError("invalid_client", "Client is not configured for JWT authentication")
    else:
        key = verification_key_from_jwks(jwks, header.get("kid"), header_alg)

    audiences = [
        a
        for a in (
            token_endpoint_url,
            issuer.rstrip("/") if issuer else "",
            *extra_audiences,
        )
        if a
    ]
    try:
        claims = jwt.decode(
            assertion,
            key,
            algorithms=[header_alg],
            audience=audiences,
            options={"require": _REQUIRED_CLAIMS, "verify_iat": False},
        )
    except jwt.PyJWTError as exc:
        raise OAuthError("invalid_client", f"{method} validation failed: {exc}") from exc

    _enforce_max_lifetime(claims)

    # RFC 7523 §3: `iss` and `sub` MUST both equal the client_id.
    if claims.get("iss") != client.client_id or claims.get("sub") != client.client_id:
        raise OAuthError("invalid_client", "JWT iss/sub must equal client_id")

    _enforce_jti_replay(client.client_id, claims, guard)


def rsa_key_from_jwks(
    jwks: dict | None, kid: str | None, *, error: str = "invalid_client", context: str = ""
):
    return verification_key_from_jwks(jwks, kid, "RS256", error=error, context=context)


_PRIVATE_JWK_FIELDS = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth"})

# RFC 7518 §3.3 / §3.5: RSA modulus floor for RS256/PS256 verification keys.
_MIN_RSA_BITS = 2048


def _jwk_use_allows_alg(k: dict, alg: str) -> bool:
    """Apply RFC 7517 §4.2/§4.3 key-use metadata and the JWK `alg` pin.

    A key that declares a different `alg`, a `use` other than `sig`, or a
    `key_ops` list that omits `verify` must not be selected for `alg`.
    Absent fields are unconstrained (RFC 7517 makes them optional).
    """
    pinned = k.get("alg")
    if pinned is not None and pinned != alg:
        return False
    use = k.get("use")
    if use is not None and use != "sig":
        return False
    key_ops = k.get("key_ops")
    if key_ops is not None and (not isinstance(key_ops, list) or "verify" not in key_ops):
        return False
    return True


def _jwk_family_matches(k: dict, alg: str) -> bool:
    if alg in ("RS256", "PS256"):
        return k.get("kty") == "RSA"
    return k.get("kty") == "EC" and k.get("crv") == "P-256"


def _rsa_modulus_bits(jwk: dict) -> int | None:
    """Bit length of the JWK's `n` modulus, or None when it is absent/invalid."""
    n_b64 = jwk.get("n")
    if not isinstance(n_b64, str) or not n_b64:
        return None
    try:
        raw = jwt.utils.base64url_decode(n_b64.encode("ascii"))
    except Exception:
        return None
    return int.from_bytes(raw, "big").bit_length() if raw else 0


def verification_key_from_jwks(
    jwks: dict | None,
    kid: str | None,
    alg: str,
    *,
    error: str = "invalid_client",
    context: str = "",
):
    """Select the JWKS key the JWT header points at and build a PyJWT
    verification key.

    Selection is policy-bound: a JWK is only eligible when its family/curve
    matches `alg`, its `alg`/`use`/`key_ops` metadata permits verifying with
    `alg`, and for RSA its modulus is at least `_MIN_RSA_BITS`. A matching
    `kid` that fails the policy is rejected (never skipped to another key);
    without `kid` the first eligible key wins. Any JWK carrying private
    material is rejected outright.
    """
    if not isinstance(alg, str) or alg not in ASYMMETRIC_ASSERTION_ALGS:
        raise OAuthError(error, f"Unsupported client_assertion algorithm{context}")
    if jwks is None:
        raise OAuthError(error, "Client must register jwks or jwks_uri for private_key_jwt")
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list):
        raise OAuthError(error, "Client JWKS missing 'keys' array")

    def _eligible(k: object) -> bool:
        if not isinstance(k, dict) or _PRIVATE_JWK_FIELDS.intersection(k):
            return False
        if not _jwk_family_matches(k, alg):
            return False
        if not _jwk_use_allows_alg(k, alg):
            return False
        if alg in ("RS256", "PS256"):
            bits = _rsa_modulus_bits(k)
            return bits is not None and bits >= _MIN_RSA_BITS
        return True

    def _private_error() -> OAuthError:
        return OAuthError(
            error,
            "Client JWKS key is not an RSA public key"
            if alg in ("RS256", "PS256")
            else "Client JWKS key is not an EC P-256 public key",
        )

    if kid is not None:
        match = next((k for k in keys if isinstance(k, dict) and k.get("kid") == kid), None)
        if match is None:
            raise OAuthError(error, f"No matching kid in client JWKS{context}")
        if _PRIVATE_JWK_FIELDS.intersection(match):
            raise _private_error()
        if not _eligible(match):
            raise OAuthError(error, f"Client JWKS key is not suitable for {alg}{context}")
    else:
        match = next((k for k in keys if _eligible(k)), None)
        if match is None:
            label = "RSA" if alg in ("RS256", "PS256") else "EC"
            raise OAuthError(error, f"No {label} key found in client JWKS{context}")
    try:
        key = (RSAAlgorithm if alg in ("RS256", "PS256") else ECAlgorithm).from_jwk(match)
    except Exception as exc:
        raise OAuthError(error, f"Failed to construct {alg} key from client JWKS") from exc
    if alg in ("RS256", "PS256"):
        if not isinstance(key, RSAPublicKey):
            raise OAuthError(error, "Client JWKS key is not an RSA public key")
    elif not isinstance(key, EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise OAuthError(error, "Client JWKS key is not an EC P-256 public key")
    return key


def _claim_number(claims: dict, name: str) -> float:
    value = claims.get(name)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise OAuthError("invalid_client", f"client_assertion {name} claim is not a number")
    try:
        out = float(value)
    except OverflowError:
        out = math.inf
    if not math.isfinite(out):
        raise OAuthError("invalid_client", f"client_assertion {name} claim is out of range")
    return out


def _enforce_max_lifetime(claims: dict) -> None:
    """Reject an assertion that stays valid longer than the replay guard
    remembers its `jti` (`MAX_JTI_TTL_SECS`).

    Two bounds: `exp` must be at most `MAX_JTI_TTL_SECS` from now (the guard
    records exactly the remaining lifetime), and, when `iat` is present,
    `exp - iat` must not exceed it either. `iat` is optional and
    client-controlled, so it can only tighten the check, never relax the
    `exp - now` bound. An `iat` more than `IAT_SKEW_SECS` in the future is
    rejected.
    """
    now = clock.time()
    exp = _claim_number(claims, "exp")
    too_long = OAuthError(
        "invalid_client",
        f"client_assertion lifetime exceeds the maximum of {MAX_JTI_TTL_SECS} seconds",
    )
    if exp - now > MAX_JTI_TTL_SECS:
        raise too_long
    if "iat" in claims:
        iat = _claim_number(claims, "iat")
        if iat > now + IAT_SKEW_SECS:
            raise OAuthError("invalid_client", "client_assertion iat is in the future")
        if exp - iat > MAX_JTI_TTL_SECS:
            raise too_long


def _enforce_jti_replay(client_id: str, claims: dict, guard: JtiReplayGuard) -> None:
    """RFC 7523 §3 / RFC 9700 §2.5: record the validated assertion's `jti`
    against the client, rejecting a pair already seen in its window.

    `exp` has already been checked by `jwt.decode` (it is in `_REQUIRED_
    CLAIMS` and PyJWT verifies it), so the remaining lifetime is only ever
    used to size the guard entry.
    """
    jti = claims.get("jti")
    if not isinstance(jti, str) or not jti:
        raise OAuthError(
            "invalid_client", "client_assertion missing required jti claim (RFC 7523 §3)"
        )

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        raise OAuthError("invalid_client", "client_assertion missing exp claim")

    ttl = max(float(exp) - clock.time(), 0.0)
    try:
        fresh = guard.observe(client_id, jti, ttl)
    except JtiGuardFull as exc:
        logger.error("RFC 7523 §3: jti replay guard at capacity; refusing client_assertion")
        raise OAuthError("invalid_client", "client_assertion replay guard unavailable") from exc
    if not fresh:
        logger.warning(
            "RFC 7523 §3: rejected replayed client_assertion jti (client_id=%s)", client_id
        )
        raise OAuthError("invalid_client", "client_assertion jti has already been used")
