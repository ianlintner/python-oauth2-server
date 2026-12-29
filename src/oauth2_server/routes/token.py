"""POST /oauth/token — RFC 6749 §3.2 token endpoint.

RFC 9449 DPoP notes (see `.superpowers/sdd/research-dpop.md` for the Rust
source this is ported from):

- **htu is issuer-based, not Host-header-reconstructed.** The Rust handler
  rebuilds the compared URL from `connection_info()` (scheme/host, honoring
  `Forwarded`/`X-Forwarded-*` per actix config) + `req.path()`. This port
  instead compares against `config.issuer.rstrip("/") + "/oauth/token"` —
  simpler and arguably more secure (immune to a spoofed/misconfigured Host
  header) but strictly less flexible: a deployment fronted by a proxy whose
  externally-visible scheme/host doesn't match `OAUTH2_ISSUER` exactly would
  reject every DPoP-bound token request that Rust would accept. Documented,
  deliberate hardening simplification.
- **Non-UTF-8 `DPoP` header detection.** Starlette's `request.headers.get`
  hands back a `str` that has already been latin-1-decoded from the raw ASGI
  bytes — latin-1 maps every byte 0-255 to a codepoint, so it can never
  observe a decode failure the way Rust's `HeaderValue::to_str()` (which
  requires valid UTF-8) does. To reproduce that check, `_read_dpop_header`
  (an alias for `services.dpop.read_dpop_header`, shared with
  `routes/introspect.py`) reads `request.headers.raw` directly and
  UTF-8-decodes the value itself instead of going through `.get`.
- **Client auth runs BEFORE DPoP proof validation** (Rust validates the
  proof first). Deliberate ordering divergence: an unauthenticated caller
  can neither burn replay-store jti entries nor farm nonces here, closing a
  DoS surface the Rust ordering exposes. Observable consequence: a request
  with both a bad client secret and a bad/replayed proof gets 401
  `invalid_client` (Rust: 400 `invalid_dpop_proof`) and its jti is NOT
  recorded.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import secrets
import uuid
from datetime import timedelta
from urllib.parse import unquote_plus

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from oauth2_server.config import Config
from oauth2_server.errors import OAuthError, oauth_error
from oauth2_server.keys import KeySet
from oauth2_server.models import Client, Token, User
from oauth2_server.security import decode_unverified_claims
from oauth2_server.services.auth import scope_is_subset
from oauth2_server.services.users import load_active_user
from oauth2_server.services.claims_request import ClaimsSelection, select_id_token_claims
from oauth2_server.services.client_assertion import unverified_assertion_subject
from oauth2_server.services.clients import ClientService
from oauth2_server.services.dpop import (
    DpopError,
    DpopValidated,
    validate_dpop_proof,
)
from oauth2_server.services.dpop import (
    read_dpop_header as _read_dpop_header,
)
from oauth2_server.services.dpop_nonce import DpopNonceIssuer, use_dpop_nonce_response
from oauth2_server.services.events_bus import emit_event
from oauth2_server.services.id_token import mint_id_token
from oauth2_server.services.jwt_bearer_grant import JWT_BEARER_GRANT, redeem_jwt_bearer_assertion
from oauth2_server.services.mtls import mtls_headers
from oauth2_server.services.rar import RarError, validate_authorization_details
from oauth2_server.services.resource import validate_resources_for_client
from oauth2_server.services.tokens import TokenService
from oauth2_server import clock

logger = logging.getLogger(__name__)

router = APIRouter()

_MIN_VERIFIER_LEN = 43
_MAX_VERIFIER_LEN = 128

# RFC 8693 §2.1 grant identifier and the single subject/requested token type
# this server supports exchanging (access tokens only — no id_token/SAML/JWT
# subject types, matching the Rust server's storage-lookup-only model; see
# `.superpowers/sdd/research-rar-token-exchange.md` token-exchange section).
_TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
_ACCESS_TOKEN_TYPE_URN = "urn:ietf:params:oauth:token-type:access_token"

# RFC 6749 §5.2: grant_type is REQUIRED. An absent grant_type is 400
# invalid_request, and an unrecognized one is 400 unsupported_grant_type —
# both BEFORE client authentication, because the error is about the request
# shape, not about who sent it.
_KNOWN_GRANT_TYPES = frozenset(
    {
        "authorization_code",
        "client_credentials",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
        _TOKEN_EXCHANGE_GRANT,
        JWT_BEARER_GRANT,
    }
)


def _extract_client_id_for_penalty(form: dict, authorization_header: str | None) -> str | None:
    """Best-effort recovery of the client_id an `invalid_client` outcome
    should be penalized against (RFC 9700 §2.5), mirroring `ClientService.
    authenticate`'s own precedence (`services/clients.py`: Basic header wins
    over the form) WITHOUT re-raising on a malformed header — this only
    needs a bucket key, not a validated credential, so a decode failure
    just means "no key, skip the penalty" rather than another error path.

    The RFC 7523 `client_assertion` fallback mirrors divergence 36 in
    `authenticate` — a JWT-authenticated client may omit `client_id`
    entirely, and without this its failures would land in no bucket at all.
    """
    if authorization_header and authorization_header.lower().startswith("basic "):
        encoded = authorization_header[len("Basic ") :].strip()
        try:
            decoded = base64.b64decode(encoded).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            decoded = None
        if decoded and ":" in decoded:
            raw_client_id, _, _ = decoded.partition(":")
            return unquote_plus(raw_client_id) or None
    client_id = form.get("client_id")
    if client_id:
        return client_id
    assertion = form.get("client_assertion")
    if isinstance(assertion, str):
        return unverified_assertion_subject(assertion)
    return None


def _invalid_client_response(
    request: Request, client_id: str | None, description: str | None
) -> JSONResponse:
    """Build the `401 invalid_client` response for `client_id`, first
    consuming a token from the invalid_client penalty bucket (RFC 9700
    §2.5, `app.state.invalid_client_limiter` — built in `create_app` only
    when `config.rate_limit_invalid_client_max_requests > 0`, ON by default;
    Rust parity). When the bucket is exhausted, the 401 is replaced by a 429
    whose body is EXACTLY `{"error":"too_many_requests","error_description":
    "Too many failed authentication attempts. Retry after {N}s.",
    "error_uri":null}` — note `error_uri` is present-and-null (unlike
    `oauth_error()`'s normal shape, which omits absent fields entirely) and
    there is deliberately NO `Retry-After` HEADER on this response (the
    retry-seconds value only appears inside `error_description`'s text —
    Rust parity, research doc gotchas). Successes and non-invalid_client
    errors never call this function, so they never consume the bucket.
    Fails OPEN: a limiter backend error, or no recoverable `client_id`
    (e.g. `authenticate()` never got far enough to see one), just returns
    the plain 401.
    """
    limiter = request.app.state.invalid_client_limiter
    if limiter is not None and client_id:
        try:
            result = limiter.check(client_id)
        except Exception:
            logger.warning("invalid_client rate limiter backend error; failing open", exc_info=True)
            result = None
        if result is not None and not result.allowed:
            body = {
                "error": "too_many_requests",
                "error_description": (
                    f"Too many failed authentication attempts. Retry after {result.retry_after}s."
                ),
                "error_uri": None,
            }
            return JSONResponse(body, status_code=429, headers={"Cache-Control": "no-store"})
    return oauth_error("invalid_client", description)


def client_auth_failure_response(
    request: Request, form: dict, exc: OAuthError, *, authorization_header: str | None = None
) -> JSONResponse:
    """Error response for a failed `ClientService.authenticate` call.

    Shared by every endpoint that authenticates a client (token,
    introspection, revocation, PAR, device authorization) so they all spend
    from the same per-`client_id` invalid_client penalty bucket — one budget
    per client, not one per endpoint. Other errors pass through unchanged.
    """
    if exc.error == "invalid_client":
        header = (
            authorization_header
            if authorization_header is not None
            else request.headers.get("authorization")
        )
        client_id = _extract_client_id_for_penalty(form, header)
        return _invalid_client_response(request, client_id, exc.description)
    return oauth_error(exc.error, exc.description, exc.status)


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _pkce_matches(computed_challenge: str, stored_challenge: str) -> bool:
    """Constant-time compare, safe for a non-ASCII stored code_challenge.

    ``secrets.compare_digest`` raises ``TypeError`` when either ``str``
    operand contains a non-ASCII character instead of returning ``False``.
    `/oauth/authorize` (and PAR) only length-check ``code_challenge`` —
    RFC 7636's base64url charset is never enforced — so a client can store
    a non-ASCII ``code_challenge`` on the authorization code and turn the
    verifier check below into an unhandled 500 instead of the documented
    ``invalid_grant``. Compare on the UTF-8 byte representation instead,
    which has no such restriction; ``computed_challenge`` is always
    base64url/ASCII, so this only changes behavior for the malicious case.
    """
    return secrets.compare_digest(
        computed_challenge.encode("utf-8"), stored_challenge.encode("utf-8")
    )


def _salvage_old_cnf(old_token: Token) -> dict | None:
    """Refresh-grant cnf carry-over (RFC 9449 parity gap, documented in
    research-dpop.md `key_behaviors`: the refresh grant "does not demand or
    verify a fresh DPoP proof on the refresh request"). Returns the `cnf`
    claim recorded on the OLD token row at issuance (`Token.cnf`; the stored
    access token is only a digest, so it can no longer be decoded), so a
    DPoP-bound token stays bound across a refresh with no fresh proof
    required. Returns `None` for an opaque old access token or a token with
    no (or non-dict) `cnf`, including rows predating the column.
    """
    try:
        cnf = json.loads(old_token.cnf) if old_token.cnf else None
    except ValueError:
        return None
    return cnf if isinstance(cnf, dict) else None


def _salvage_old_aud(old_token: Token) -> list[str] | None:
    """The audience the OLD access token was issued for, or `None`.

    Divergence 60 needs the originally granted audience set to enforce
    RFC 8707 §2.2 on refresh. It is the `Token.audience` list recorded on the
    row at issuance (the stored access token is only a digest).

    `None` means "unknown" (an opaque access token, a JWT with no usable
    `aud`, a row predating the column); callers then keep the pre-divergence
    behavior.
    """
    try:
        aud = json.loads(old_token.audience) if old_token.audience else None
    except ValueError:
        return None
    if isinstance(aud, list) and aud and all(isinstance(entry, str) for entry in aud):
        return list(aud)
    return None


def _salvage_subject_cnf(subject: Token, presented: str) -> dict | None:
    """Sender constraint of a token-exchange subject token.

    `Token.cnf` is authoritative on rows issued with the dedicated column.
    Legacy rows predating it may still be presented as a JWT; decode the
    *presented* value (never the stored digest) in that case only. The stored
    access token is a digest under current hashing-at-rest semantics and can
    never be decoded.
    """
    recorded = _salvage_old_cnf(subject)
    if recorded is not None or subject.cnf:
        return recorded
    found = decode_unverified_claims(presented).get("cnf")
    return found if isinstance(found, dict) else None


def _salvage_subject_aud(subject: Token, presented: str) -> list[str] | None:
    """Audience of a token-exchange subject token.

    Same record-first / legacy-presented-JWT fallback as `_salvage_subject_cnf`.
    """
    recorded = _salvage_old_aud(subject)
    if recorded is not None or subject.audience:
        return recorded
    aud = decode_unverified_claims(presented).get("aud")
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, list) and aud and all(isinstance(entry, str) for entry in aud):
        return list(aud)
    return None


def _with_dpop_nonce(
    response: JSONResponse,
    client: Client,
    dpop_validated: DpopValidated | None,
    issuer: DpopNonceIssuer,
) -> JSONResponse:
    """Divergence 53: attach a fresh `DPoP-Nonce` to a SUCCESSFUL response.

    RFC 9449 §8 lets the AS supply a nonce on any response, not just the 400
    `use_dpop_nonce` challenge; Rust (and this port through phase 4b) only
    ever set it on the challenge, so a client whose nonce went stale had to
    eat a 400 to get the next one. Emitted only when the client actually
    requires nonces AND this request carried a validated proof — a nonce is
    meaningless to a request that was not proof-of-possession, and handing
    one to a client that never has to send one would only invite it to start.
    """
    if issuer.required_for(client) and dpop_validated is not None:
        response.headers["DPoP-Nonce"] = issuer.issue()
    return response


def _mint_id_token(
    config: Config,
    client: Client,
    user_id: str,
    user: User | None,
    scope: str,
    access_token: str,
    keyset: KeySet | None,
    *,
    nonce: str | None = None,
    code: str | None = None,
    claims_selection: ClaimsSelection | None = None,
    sid: str | None = None,
    auth_time: int | None = None,
) -> str:
    """Thin wrapper over `services.id_token.mint_id_token` for this endpoint's
    three grant branches (authorization_code, refresh_token, device_code).

    Every token-endpoint id_token hashes an access token into `at_hash`;
    `nonce`/`code` are only supplied on the initial code exchange (OIDC Core
    §12.2 forbids echoing `nonce` on a refreshed id_token, and there is no
    code to hash on refresh). `auth_time` is the browser login session's
    authentication time carried on the authorization code
    (`AuthorizationCode.auth_time`); supplied only on the authorization_code
    branch, so the redeemed ID token repeats it (OIDC-3.1.2.1-auth-time-claim,
    D5). `claims_selection` (divergence 59) is supplied on the authorization_code
    branch only: it is derived from the `claims` request stored on the code,
    and there is no stored request to honor on refresh or device_code.
    Raises `ValueError` (caught by all three call sites and turned into a 500
    `server_error`) when RS256 is configured with no usable signing key.
    """
    return mint_id_token(
        config=config,
        keyset=keyset,
        client=client,
        user_id=user_id,
        user=user,
        scope=scope,
        nonce=nonce,
        access_token=access_token,
        code=code,
        claims_selection=claims_selection,
        sid=sid,
        auth_time=auth_time,
    )


@router.post("/token")
async def token(request: Request) -> JSONResponse:
    form_data = await request.form()

    # RFC 6749 §3.2: request parameters MUST NOT be included more than once.
    # Reject a repeated name (body, query string, or across both) before any
    # client authentication or grant dispatch, rather than letting `dict()`
    # silently keep one of the values.
    #
    # RFC 8707 §2 (multi-`resource`): the ONE exception is a repeated
    # `resource` FORM field, which encodes a list of resource indicators and
    # is therefore legal. A repeated `resource` in the QUERY string, or a
    # `resource` present in BOTH the query string and the form body, is
    # still a duplicate and rejected here.
    query_seen: set[str] = set()
    for key, _ in request.query_params.multi_items():
        if key in query_seen:
            return oauth_error("invalid_request", "duplicate parameter")
        query_seen.add(key)
    if query_seen & set(form_data.keys()):
        return oauth_error("invalid_request", "duplicate parameter")
    form_seen: set[str] = set()
    for key, _ in form_data.multi_items():
        if key != "resource" and key in form_seen:
            return oauth_error("invalid_request", "duplicate parameter")
        form_seen.add(key)

    form = dict(form_data)
    storage = request.app.state.storage
    config = request.app.state.config
    keyset = request.app.state.keyset
    event_bus = request.app.state.event_bus

    # RFC 6749 §5.2: validate grant_type BEFORE client authentication.
    # An absent grant_type is 400 invalid_request (it is a REQUIRED param).
    # An unrecognized grant_type is 400 unsupported_grant_type.
    grant_type = form.get("grant_type")
    if not grant_type:
        return oauth_error("invalid_request", "grant_type is required")
    if grant_type not in _KNOWN_GRANT_TYPES:
        return oauth_error("unsupported_grant_type", f"grant_type '{grant_type}' is not supported")

    try:
        client = await ClientService.from_app(request.app.state).authenticate(
            form, request.headers.get("authorization"), mtls=mtls_headers(request, config)
        )
    except OAuthError as exc:
        # Rust parity site (oauth.rs bad-client-auth): every client-auth
        # failure at the token endpoint counts as a failed authentication.
        request.app.state.metrics.oauth_failed_authentications.inc()
        if exc.error == "invalid_client":
            # RFC 9700 §2.5 penalty bucket: client_id must be recovered
            # independently here since `authenticate()` raised before ever
            # returning a `Client` — see `_extract_client_id_for_penalty`.
            client_id = _extract_client_id_for_penalty(form, request.headers.get("authorization"))
            return _invalid_client_response(request, client_id, exc.description)
        return oauth_error(exc.error, exc.description, exc.status)

    # RFC 9449 DPoP: read + validate an optional proof once, before dispatching
    # on grant_type, mirroring the Rust handler's shared pre-grant block
    # (research-dpop.md `endpoints` POST /oauth/token entry). `cnf` below is
    # what authorization_code/client_credentials bind onto the new token;
    # refresh_token instead salvages the OLD token's cnf (`_salvage_old_cnf`)
    # and device_code never binds regardless of `cnf`'s value.
    try:
        dpop_header = _read_dpop_header(request)
    except DpopError as exc:
        return oauth_error(exc.error, exc.description)

    dpop_validated: DpopValidated | None = None
    # RFC 9449 §8 (D6): when nonce enforcement is active for this client, the
    # nonce is verified INSIDE `validate_dpop_proof` — before the ±300s `iat`
    # window and before the replay-store insert — so a stale-nonce proof is
    # answered `use_dpop_nonce`, not `invalid_dpop_proof`. `required_for` is
    # consulted once here; `nonce_issuer=None` preserves the nonce-OFF path.
    dpop_nonce_issuer = request.app.state.dpop_nonce_issuer
    active_nonce_issuer = dpop_nonce_issuer if dpop_nonce_issuer.required_for(client) else None
    if dpop_header is not None:
        try:
            dpop_validated = validate_dpop_proof(
                dpop_header,
                "POST",
                config.issuer.rstrip("/") + "/oauth/token",
                request.app.state.dpop_replay,
                nonce_issuer=active_nonce_issuer,
            )
        except DpopError as exc:
            if exc.error == "use_dpop_nonce" and active_nonce_issuer is not None:
                return use_dpop_nonce_response(active_nonce_issuer, exc.description)
            return oauth_error(exc.error, exc.description)

    # RFC 9449 §6.1 / RFC 8705 §3.1 `cnf` precedence (Rust parity): a valid
    # DPoP proof wins outright; otherwise the token is certificate-bound
    # whenever a thumbprint header is present — regardless of how the client
    # authenticated, since `mtls_headers` already gates the header on
    # `trust_proxy_headers` (divergence 47), so an untrusted proxy yields
    # `None` and binds nothing. The thumbprint is stored verbatim; only a
    # `jkt` binding flips `token_type` to "DPoP" (services/tokens.py).
    cnf: dict | None = None
    if dpop_validated is not None:
        cnf = {"jkt": dpop_validated.jkt}
    else:
        cert_thumbprint = mtls_headers(request, config)[0]
        if cert_thumbprint is not None:
            cnf = {"x5t#S256": cert_thumbprint}

    if grant_type == "client_credentials":
        if client.is_public():
            return _invalid_client_response(
                request,
                client.client_id,
                "Public clients cannot use the client_credentials grant",
            )

        if "client_credentials" not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        requested_scope = form.get("scope") or ""
        if requested_scope:
            if not scope_is_subset(requested_scope, client.scope):
                return oauth_error("invalid_scope", "requested scope exceeds client scope")
            scope = requested_scope
        else:
            scope = client.scope

        # RFC 9396: client_credentials has no consent step, so the form
        # value (if any) is validated directly and embedded verbatim — no
        # stored counterpart to reconcile against (unlike authorization_code
        # redemption below).
        authorization_details = None
        raw_details = form.get("authorization_details")
        if raw_details is not None:
            try:
                authorization_details = validate_authorization_details(
                    raw_details, config.rar_types_supported
                )
            except RarError as exc:
                return oauth_error(exc.error, exc.description)

        try:
            resources = validate_resources_for_client(client, config, form_data.getlist("resource"))
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)

        token_response = await TokenService(storage, config, keyset).issue(
            client,
            None,
            scope,
            with_refresh=False,
            cnf=cnf,
            authorization_details=authorization_details,
            audience=resources,
        )
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            client_id=client.client_id,
            metadata={"scope": scope, "has_refresh_token": "false"},
        )
        response = JSONResponse(token_response.model_dump(exclude_none=True))
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    if grant_type == "authorization_code":
        if "authorization_code" not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        code_value = form.get("code")
        auth_code = await storage.get_authorization_code(code_value) if code_value else None
        if auth_code is None:
            return oauth_error("invalid_grant", "authorization code not found")

        if auth_code.client_id != client.client_id:
            return oauth_error("invalid_grant", "authorization code was not issued to this client")

        if auth_code.expires_at < clock.now():
            emit_event(
                event_bus,
                "authorization_code_expired",
                severity="warning",
                user_id=auth_code.user_id,
                client_id=auth_code.client_id,
            )
            return oauth_error("invalid_grant", "authorization code has expired")

        if auth_code.used:
            # RFC 9700 §2.1.5: replaying a used code revokes the whole token family.
            if auth_code.token_family:
                await storage.revoke_token_family(auth_code.token_family)
            return oauth_error("invalid_grant", "authorization code has already been used")

        if form.get("redirect_uri") != auth_code.redirect_uri:
            return oauth_error(
                "invalid_grant", "redirect_uri does not match the authorization request"
            )

        if auth_code.code_challenge:
            verifier = form.get("code_verifier")
            if not verifier:
                # RFC 7636 §4.3: the verifier is *absent*, so the code↔verifier
                # pairing can never be validated — that is an invalid grant
                # (matching the "wrong verifier" case below), not a malformed
                # request.
                return oauth_error("invalid_grant", "code_verifier is missing")
            if not (_MIN_VERIFIER_LEN <= len(verifier) <= _MAX_VERIFIER_LEN):
                return oauth_error(
                    "invalid_request", "code_verifier must be between 43 and 128 characters"
                )
            if not _pkce_matches(_pkce_challenge(verifier), auth_code.code_challenge):
                return oauth_error("invalid_grant", "code_verifier does not match code_challenge")
        else:
            return oauth_error("invalid_grant", "PKCE is required")

        # RFC 9396: the details the user consented to at authorize time
        # (stored on the auth code) win. A token-request value is only
        # accepted when there was no stored value (validate + use); when
        # BOTH are present and differ (string comparison — no semantic
        # diffing), this is a validation error, NOT a replay — the code
        # must stay usable and the token family must NOT be revoked, unlike
        # the "already used" branch above/below.
        stored_details = auth_code.authorization_details
        form_details = form.get("authorization_details")
        if (
            stored_details is not None
            and form_details is not None
            and form_details != stored_details
        ):
            return oauth_error(
                "invalid_authorization_details",
                "authorization_details must not be altered at redemption",
            )
        raw_details = stored_details if stored_details is not None else form_details
        authorization_details = None
        if raw_details is not None:
            try:
                authorization_details = validate_authorization_details(
                    raw_details, config.rar_types_supported
                )
            except RarError as exc:
                return oauth_error(exc.error, exc.description)

        claimed = await storage.mark_authorization_code_used(code_value)
        if claimed == 0:
            # Lost the race to a concurrent request that already claimed this code.
            if auth_code.token_family:
                await storage.revoke_token_family(auth_code.token_family)
            return oauth_error("invalid_grant", "authorization code has already been used")

        # RFC 9449 §10 / divergence 52: enforce the `dpop_jkt` the client
        # pre-bound this code to at /oauth/authorize.
        #
        # A mismatch needs no extra burn: the code is already claimed above,
        # so it cannot be retried with a different key.
        #
        # An absent binding means the code was never DPoP-bound. The binding
        # is persisted on the code row (Rust migration V22), so it holds
        # across instances (divergence 52).
        expected_jkt = auth_code.dpop_jkt
        if expected_jkt is not None and (
            dpop_validated is None
            # UTF-8 bytes, not `str`: `compare_digest` raises TypeError on
            # non-ASCII `str` operands, and `expected_jkt` came off a query
            # parameter. The regex at /oauth/authorize already restricts it to
            # base64url, but compare on bytes anyway — same house rule as
            # `_pkce_matches` above.
            or not hmac.compare_digest(
                dpop_validated.jkt.encode("utf-8"), expected_jkt.encode("utf-8")
            )
        ):
            return oauth_error(
                "invalid_grant", "authorization code is bound to a different DPoP key"
            )

        emit_event(
            event_bus,
            "authorization_code_validated",
            user_id=auth_code.user_id,
            client_id=auth_code.client_id,
        )

        # RFC 8707: the `aud` binding comes from the resource the user's
        # authorization request asked for (stored on the code, already
        # validated at /oauth/authorize) — a `resource` form value on this
        # request is deliberately ignored rather than allowed to narrow it
        # (Rust parity; RFC 8707 §2.2 would permit narrowing).
        if await load_active_user(storage, auth_code.user_id) is None:
            return oauth_error("invalid_grant", "authorization code is no longer valid")

        token_response = await TokenService(storage, config, keyset).issue(
            client,
            auth_code.user_id,
            auth_code.scope,
            with_refresh=True,
            token_family=auth_code.token_family,
            cnf=cnf,
            authorization_details=authorization_details,
            resource=auth_code.resource,
            sid=auth_code.sid,
        )
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            user_id=auth_code.user_id,
            client_id=client.client_id,
            metadata={"scope": auth_code.scope, "has_refresh_token": "true"},
        )

        scope_set = set(auth_code.scope.split())
        if "openid" in scope_set:
            user = await storage.get_user_by_id(auth_code.user_id)
            try:
                token_response.id_token = _mint_id_token(
                    config,
                    client,
                    auth_code.user_id,
                    user,
                    auth_code.scope,
                    token_response.access_token,
                    keyset,
                    nonce=auth_code.nonce,
                    code=code_value,
                    claims_selection=select_id_token_claims(
                        auth_code.claims_request, scope=auth_code.scope
                    ),
                    sid=auth_code.sid,
                    auth_time=auth_code.auth_time,
                )
            except ValueError as exc:
                logger.error("ID token issuance failed: %r", exc)
                return oauth_error("server_error", "ID token issuance failed", status=500)

        response = JSONResponse(token_response.model_dump(exclude_none=True))
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    if grant_type == "refresh_token":
        if "refresh_token" not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        refresh_token_value = form.get("refresh_token")
        old_token = (
            await storage.get_token_by_refresh_token(refresh_token_value)
            if refresh_token_value
            else None
        )
        if old_token is None:
            # Rust parity site (oauth.rs bad-refresh): an unrecognized
            # refresh_token counts as a failed authentication.
            request.app.state.metrics.oauth_failed_authentications.inc()
            return oauth_error("invalid_grant", "refresh token not found")

        if old_token.client_id != client.client_id:
            return oauth_error("invalid_grant", "refresh token does not belong to this client")

        if old_token.revoked:
            # OAuth 2.0 Security BCP §4.13.2: reuse of a rotated refresh token
            # revokes the whole token family.
            if old_token.token_family:
                await storage.revoke_token_family(old_token.token_family)
            return oauth_error("invalid_grant", "refresh token has been revoked")

        refresh_deadline = old_token.created_at + timedelta(seconds=config.refresh_token_ttl_secs)
        if clock.now() >= refresh_deadline:
            return oauth_error("invalid_grant", "refresh token has expired")

        requested_scope = form.get("scope")
        if requested_scope:
            if not scope_is_subset(requested_scope, old_token.scope):
                return oauth_error("invalid_scope", "requested scope exceeds the original grant")
            scope = requested_scope
        else:
            scope = old_token.scope

        # RFC 8707 §2.2 / divergence 60: a refresh may NARROW the audience the
        # grant was originally issued for, never widen it. The old token's
        # `aud` is the authoritative record of that set (`_salvage_old_aud`);
        # when it is unknown (opaque access tokens) the pre-divergence
        # pass-through is kept. Both the `resource` validation and the subset
        # check run BEFORE `revoke_token` so a rejected request leaves the
        # refresh token — and its family — usable for the corrected retry.
        try:
            resources = validate_resources_for_client(client, config, form_data.getlist("resource"))
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)

        old_audience = _salvage_old_aud(old_token)
        if old_audience is not None:
            if resources is not None:
                if not all(r in old_audience for r in resources):
                    return oauth_error(
                        "invalid_target",
                        "resource is not among the audiences originally granted",
                    )
                issued_audience = resources
            else:
                # No `resource` on this request: carry the granted audience
                # forward instead of silently widening back to [client_id].
                issued_audience = old_audience
        else:
            issued_audience = resources

        # Refresh carries the OLD access token's cnf forward; `cnf` (from this
        # request's own header, if any) is deliberately unused — see
        # `_salvage_old_cnf` and the module docstring. Salvaged HERE, before
        # the revocation below, because divergence 54 gates that revocation on
        # what the old binding turns out to be.
        refresh_cnf = _salvage_old_cnf(old_token)

        # RFC 9449 §5 / divergence 54: a PUBLIC client refreshing a
        # `jkt`-bound token must present a fresh proof from the SAME key.
        # Without client authentication, silent cnf carry-over would let a
        # stolen refresh token mint fresh DPoP-bound access tokens with no
        # possession of the bound key at all. Confidential clients keep the
        # documented parity-gap salvage (their secret is the second factor),
        # and `x5t#S256` bindings are untouched (there is no proof to
        # present — the certificate is checked at the TLS terminator).
        # Deliberately BEFORE `revoke_token`: a rejected refresh must leave
        # the old token and its family intact, otherwise the client's retry
        # with the right proof would look like refresh-token reuse.
        bound_jkt = refresh_cnf.get("jkt") if refresh_cnf else None
        if isinstance(bound_jkt, str) and bound_jkt and client.is_public():  # noqa: SIM102 - DPoP binding gate, keep nested for readability
            if dpop_validated is None or not hmac.compare_digest(
                dpop_validated.jkt.encode("utf-8"), bound_jkt.encode("utf-8")
            ):
                return oauth_error(
                    "invalid_grant",
                    "refresh token is bound to a DPoP key; present a proof with the same key",
                )

        if (
            old_token.user_id is not None
            and await load_active_user(storage, old_token.user_id) is None
        ):
            return oauth_error("invalid_grant", "refresh token is no longer valid")

        family = old_token.token_family or uuid.uuid4().hex
        # RFC 9396 details are DROPPED on refresh (Rust parity,
        # research-rar-token-exchange.md `endpoints`: "authorization_details:
        # None on the rotated token") — unlike `cnf` above, there is no
        # carry-over from the old access token's JWT claim; `authorization_details`
        # is deliberately left unset here.
        #
        # Ordering is load-bearing: the successor is persisted BEFORE the old
        # token is claimed. A losing request revokes the family only after
        # its claim returned 0, i.e. after the winner's claim succeeded, and
        # the winner's claim happens after its successor row exists. So the
        # family revocation always covers the winner's successor — there is
        # no window where a revoke finishes first and a valid successor is
        # saved afterwards. A loser's own (never returned) successor sits in
        # the same family and is revoked with it.
        token_response = await TokenService(storage, config, keyset).issue(
            client,
            old_token.user_id,
            scope,
            with_refresh=True,
            token_family=family,
            cnf=refresh_cnf,
            audience=issued_audience,
            sid=old_token.sid,
        )

        # Atomic claim: exactly one concurrent request can transition the
        # row to revoked (this also revokes the paired access token). A
        # loser presented an already-consumed token: revoke the family
        # (including the successor it just persisted).
        if await storage.claim_refresh_token(refresh_token_value) == 0:
            await storage.revoke_token_family(family)
            return oauth_error("invalid_grant", "refresh token has been revoked")
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            user_id=old_token.user_id,
            client_id=client.client_id,
            metadata={"scope": scope, "has_refresh_token": "true"},
        )

        scope_set = set(scope.split())
        if "openid" in scope_set and old_token.user_id:
            user = await storage.get_user_by_id(old_token.user_id)
            try:
                token_response.id_token = _mint_id_token(
                    config,
                    client,
                    old_token.user_id,
                    user,
                    scope,
                    token_response.access_token,
                    keyset,
                    sid=old_token.sid,
                )
            except ValueError as exc:
                logger.error("ID token issuance failed: %r", exc)
                return oauth_error("server_error", "ID token issuance failed", status=500)

        response = JSONResponse(token_response.model_dump(exclude_none=True))
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    if grant_type == "urn:ietf:params:oauth:grant-type:device_code":
        if grant_type not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        # RFC 8628 §3.4: device_code is REQUIRED on the device_code grant.
        # RFC 6749 §3.1: a parameter sent without a value is treated as
        # omitted, so an empty device_code is "missing" too. RFC 6749 §5.2:
        # a missing required parameter is invalid_request — distinct from
        # RFC 8628 §3.5 invalid_grant for a device_code that is present but
        # unknown or not issued to this client.
        device_code = form.get("device_code")
        if not device_code:
            return oauth_error("invalid_request", "device_code is required")
        device = await storage.get_device_authorization_by_device_code(device_code)
        if device is None or device.client_id != client.client_id:
            return oauth_error("invalid_grant", "device_code not found for this client")

        # RFC 8628 §3.5 slow_down (services/device_poll.py, divergence 35 —
        # no Rust analogue). Checked before expiry/denied/used/pending below
        # so an over-fast poller is throttled regardless of the device
        # code's current state, and reset via `forget()` once the code is
        # actually redeemed further down.
        new_interval = request.app.state.device_poll.observe(device_code, device.interval_seconds)
        if new_interval is not None:
            return JSONResponse(
                {
                    "error": "slow_down",
                    "error_description": "polling too frequently; increase interval",
                    "interval": new_interval,
                },
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        if device.expires_at <= clock.now():
            return oauth_error("expired_token", "device_code has expired")

        if device.denied:
            return oauth_error("access_denied", "user denied the device authorization request")

        if device.used:
            return oauth_error("invalid_grant", "device_code has already been redeemed")

        if not device.approved:
            return oauth_error("authorization_pending", "authorization request is still pending")

        try:
            resources = validate_resources_for_client(client, config, form_data.getlist("resource"))
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)

        claimed = await storage.mark_device_authorization_used(device_code)
        if claimed == 0:
            # Lost the race to a concurrent request that already claimed this code.
            return oauth_error("invalid_grant", "device_code has already been redeemed")

        # Redeemed: no further polling of this code is legitimate, so drop
        # its slow_down tracking state.
        request.app.state.device_poll.forget(device_code)

        # Device grant never binds cnf, even when the client presented a
        # valid DPoP proof on this request (Rust parity, research-dpop.md
        # gotchas: "device_code grant hardcodes cnf: None") — `cnf` is
        # deliberately not passed through here. RFC 9396 details are
        # likewise dropped for this grant (Rust parity,
        # research-rar-token-exchange.md `endpoints`: "Same for
        # device_code grant") — DeviceAuthorization has no
        # authorization_details field at all, so there's nothing to embed.
        if await load_active_user(storage, device.user_id) is None:
            return oauth_error("invalid_grant", "device authorization is no longer valid")

        token_response = await TokenService(storage, config, keyset).issue(
            client,
            device.user_id,
            device.scope,
            with_refresh=True,
            token_family=uuid.uuid4().hex,
            audience=resources,
        )
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            user_id=device.user_id,
            client_id=client.client_id,
            metadata={"scope": device.scope, "has_refresh_token": "true"},
        )

        scope_set = set(device.scope.split())
        if "openid" in scope_set and device.user_id:
            user = await storage.get_user_by_id(device.user_id)
            try:
                token_response.id_token = _mint_id_token(
                    config,
                    client,
                    device.user_id,
                    user,
                    device.scope,
                    token_response.access_token,
                    keyset,
                )
            except ValueError as exc:
                logger.error("ID token issuance failed: %r", exc)
                return oauth_error("server_error", "ID token issuance failed", status=500)

        response = JSONResponse(token_response.model_dump(exclude_none=True))
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    if grant_type == _TOKEN_EXCHANGE_GRANT:
        # RFC 8693 token exchange. Check order per
        # `.superpowers/sdd/task-6-brief.md`: grant allow-list -> public-
        # client rejection -> subject_token presence -> subject_token_type
        # validation -> requested_token_type validation -> storage lookup ->
        # validity -> scope subset -> issue. Confidential clients only, and
        # the client must register the full URN (exact match, same
        # `grant_type_list()` check as every other branch above) — there is
        # no short alias, unlike device_code.
        if grant_type not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        if client.is_public():
            return _invalid_client_response(
                request, client.client_id, "Public clients cannot use token-exchange"
            )

        subject_token = form.get("subject_token")
        if not subject_token:
            return oauth_error("invalid_request", "Missing subject_token")

        # RFC 8693 §2.1 / divergence 18 (research doc): Rust parses
        # subject_token_type/actor_token_type and then ignores them
        # (`#[allow(dead_code)]`) — an id_token or SAML assertion type
        # silently behaves like an access token. This port actually
        # enforces the single type it supports (storage only ever holds
        # access tokens), rejecting anything else including a missing value.
        if form.get("subject_token_type") != _ACCESS_TOKEN_TYPE_URN:
            return oauth_error(
                "invalid_request",
                f"unsupported subject_token_type: only '{_ACCESS_TOKEN_TYPE_URN}' is supported",
            )

        requested_token_type = form.get("requested_token_type")
        if requested_token_type is not None and requested_token_type != _ACCESS_TOKEN_TYPE_URN:
            return oauth_error(
                "invalid_request",
                f"unsupported requested_token_type: only '{_ACCESS_TOKEN_TYPE_URN}' is supported",
            )

        # An actor_token cannot be validated by this server, so it is
        # rejected rather than ignored (RFC 8693 §2.1).
        if form.get("actor_token") is not None:
            return oauth_error("invalid_request", "actor_token is not supported")

        # subject_token is resolved by STORAGE LOOKUP, not JWT signature
        # verification — only a token this server issued and still holds
        # can be exchanged (Rust parity, research doc `key_behaviors`).
        subject_row = await storage.get_token_by_access_token(subject_token)
        if subject_row is None:
            return oauth_error("invalid_grant", "subject_token not found or expired")

        if subject_row.revoked or subject_row.expires_at <= clock.now():
            return oauth_error("invalid_grant", "subject_token is expired or revoked")

        # The caller must be entitled to the subject token: either it is the
        # client the token was issued to, or the (caller, subject client)
        # pair is configured in `token_exchange_allowed_pairs`.
        if subject_row.client_id != client.client_id and (
            f"{client.client_id}->{subject_row.client_id}"
            not in config.token_exchange_allowed_pairs
        ):
            return oauth_error("invalid_grant", "subject_token was not issued to this client")

        # Issued scope is bounded by BOTH the subject token and the caller's
        # own registered scope.
        client_scope = client.scope or ""
        requested_scope = form.get("scope")
        if requested_scope:
            if not scope_is_subset(requested_scope, subject_row.scope) or not scope_is_subset(
                requested_scope, client_scope
            ):
                return oauth_error("invalid_scope", "requested scope exceeds client permissions")
            scope = requested_scope
        else:
            registered = set(client_scope.split())
            scope = " ".join(s for s in subject_row.scope.split() if s in registered)
            if not scope:
                return oauth_error("invalid_scope", "requested scope exceeds client permissions")

        # Sender constraint: a bound subject token stays bound, and the
        # caller must prove possession of the same key / certificate.
        subject_cnf = _salvage_subject_cnf(subject_row, str(subject_token))
        issue_cnf = cnf
        if subject_cnf:
            bound_jkt = subject_cnf.get("jkt")
            bound_x5t = subject_cnf.get("x5t#S256")
            presented_jkt = cnf.get("jkt") if cnf else None
            presented_x5t = cnf.get("x5t#S256") if cnf else None
            if isinstance(bound_jkt, str) and bound_jkt:
                matches = isinstance(presented_jkt, str) and hmac.compare_digest(
                    presented_jkt.encode("utf-8"), bound_jkt.encode("utf-8")
                )
            elif isinstance(bound_x5t, str) and bound_x5t:
                matches = isinstance(presented_x5t, str) and hmac.compare_digest(
                    presented_x5t.encode("utf-8"), bound_x5t.encode("utf-8")
                )
            else:
                matches = False
            if not matches:
                return oauth_error(
                    "invalid_grant",
                    "subject_token is sender-constrained; present proof of the same key",
                )
            # Opaque access tokens cannot carry a `cnf` claim and no binding
            # is persisted, so the exchanged token would silently be an
            # unbound bearer token. Refuse rather than downgrade.
            if config.access_tokens_opaque:
                return oauth_error(
                    "invalid_grant",
                    "subject_token is sender-constrained and the issued token "
                    "cannot preserve the binding",
                )
            issue_cnf = subject_cnf

        # Audience: never wider than the subject token's. When the subject
        # audience cannot be recovered (opaque token) no `resource` is
        # accepted, since it cannot be checked.
        try:
            resources = validate_resources_for_client(client, config, form_data.getlist("resource"))
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)
        subject_audience = _salvage_subject_aud(subject_row, str(subject_token))
        if resources is not None:
            if subject_audience is None or not all(r in subject_audience for r in resources):
                return oauth_error(
                    "invalid_target", "resource is not among the subject token's audiences"
                )
            issued_audience = resources
        else:
            issued_audience = subject_audience

        # Impersonation model (Rust parity): issued token carries the
        # SUBJECT token's user_id but the EXCHANGING client's client_id.
        # Never a refresh token (`with_refresh=False`, no `token_family`).
        # No `act` claim is issued: no actor is ever validated.
        token_response = await TokenService(storage, config, keyset).issue(
            client,
            subject_row.user_id,
            scope,
            with_refresh=False,
            cnf=issue_cnf,
            audience=issued_audience,
        )
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            user_id=subject_row.user_id,
            client_id=client.client_id,
            metadata={"scope": scope, "has_refresh_token": "false"},
        )

        body: dict[str, object] = {
            "access_token": token_response.access_token,
            "issued_token_type": _ACCESS_TOKEN_TYPE_URN,
            "token_type": token_response.token_type,
            "expires_in": token_response.expires_in,
            "scope": token_response.scope,
        }
        response = JSONResponse(body)
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    if grant_type == JWT_BEARER_GRANT:
        # RFC 7523 §2.1 jwt-bearer authorization grant. The authenticated
        # confidential client presents `assertion`, a signed JWT whose `iss`
        # names an enabled TrustedIssuer registry entry. EVERY validation
        # failure (bad signature, unknown issuer, wrong aud, expired/replayed
        # jti, missing sub, disabled/bad subject) is `invalid_grant` per
        # RFC 7523 §3.1. See services/jwt_bearer_grant.py.
        if grant_type not in client.grant_type_list():
            return oauth_error(
                "unauthorized_client", "client is not authorized for this grant type"
            )

        if client.is_public():
            return _invalid_client_response(
                request, client.client_id, "Public clients cannot use the jwt-bearer grant"
            )

        assertion = form.get("assertion")
        if not isinstance(assertion, str) or not assertion:
            return oauth_error("invalid_request", "assertion is required")

        try:
            user_id = await redeem_jwt_bearer_assertion(
                assertion,
                client,
                storage=storage,
                jwks_cache=request.app.state.jwks_cache,
                guard=request.app.state.jti_guard,
                our_issuer=config.issuer.rstrip("/"),
                token_endpoint_url=config.issuer.rstrip("/") + "/oauth/token",
            )
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)

        requested_scope = form.get("scope") or ""
        if requested_scope:
            if not scope_is_subset(requested_scope, client.scope):
                return oauth_error("invalid_scope", "requested scope exceeds client scope")
            scope = requested_scope
        else:
            scope = client.scope

        try:
            resources = validate_resources_for_client(client, config, form_data.getlist("resource"))
        except OAuthError as exc:
            return oauth_error(exc.error, exc.description, exc.status)

        token_response = await TokenService(storage, config, keyset).issue(
            client,
            user_id,
            scope,
            with_refresh=False,
            cnf=cnf,
            audience=resources,
        )
        request.app.state.metrics.oauth_token_issued_total.inc()
        emit_event(
            event_bus,
            "token_created",
            user_id=user_id,
            client_id=client.client_id,
            metadata={"scope": scope, "has_refresh_token": "false"},
        )
        response = JSONResponse(token_response.model_dump(exclude_none=True))
        response.headers["Cache-Control"] = "no-store"
        return _with_dpop_nonce(
            response, client, dpop_validated, request.app.state.dpop_nonce_issuer
        )

    # Every grant_type in _KNOWN_GRANT_TYPES is handled above, and the early-
    # return validation at the top rejects anything outside that set, so this
    # line is unreachable.  Pyright cannot prove exhaustiveness of string
    # comparisons, so we give it an explicit return to satisfy the type checker.
    return oauth_error("server_error", "unreachable")  # pragma: no cover
