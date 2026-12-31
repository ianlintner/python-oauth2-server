"""POST /connect/register — RFC 7591 dynamic client registration."""

from __future__ import annotations

import json
import secrets
import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError

from oauth2_server.models import Client, ClientRegistration, ClientRegistrationResponse
from oauth2_server.services.clients import (
    BACKCHANNEL_LOGOUT_URI_ERROR,
    JWKS_URI_ERROR,
    KNOWN_GRANT_TYPES,
    RESERVED_REGISTRATION_SCOPES,
    SELF_REGISTRABLE_GRANT_TYPES,
    SELF_SIGNED_REQUIRES_JWKS_ERROR,
    SUPPORTED_RESPONSE_TYPES,
    VALID_AUTH_METHODS,
    _secrets_equal,
    is_valid_backchannel_logout_uri,
    is_valid_jwks_uri,
    is_valid_redirect_uri,
    validate_subject_dn,
)
from oauth2_server.services.client_secrets import protect_client_secret
from oauth2_server.services.events_bus import emit_event
from oauth2_server import clock

router = APIRouter()
_SECRET_AUTH_METHODS = frozenset({"client_secret_basic", "client_secret_post", "client_secret_jwt"})


def _registration_error(description: str, code: str = "invalid_client_metadata") -> JSONResponse:
    return JSONResponse(
        {"error": code, "error_description": description},
        status_code=400,
        headers={"Cache-Control": "no-store"},
    )


# Moved to `services/clients.py` so the admin client API can share it; the
# module-local name stays as the call sites (and tests) already spell it.
_is_valid_redirect_uri = is_valid_redirect_uri


def _presented_bearer(request: Request) -> str | None:
    header = request.headers.get("authorization") or ""
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _policy_error(reg: ClientRegistration, config, *, trusted: bool) -> str | None:
    """Metadata policy (RFC 7591 §2): every unsupported or non-self-service
    value is rejected, never dropped. Returns the error description or None."""
    for grant in reg.grant_types:
        if grant not in KNOWN_GRANT_TYPES:
            return f"unsupported grant_type: {grant!r}"
        if grant not in SELF_REGISTRABLE_GRANT_TYPES and not trusted:
            return f"grant_type {grant!r} requires an initial access token"
    for response_type in reg.response_types:
        if response_type not in SUPPORTED_RESPONSE_TYPES:
            return f"unsupported response_type: {response_type!r}"
    allowed = {s.strip() for s in config.self_registration_scopes if s.strip()}
    for scope in reg.scope.split():
        if scope in RESERVED_REGISTRATION_SCOPES or scope not in allowed:
            return f"scope {scope!r} is not available for registration"
    return None


def _validate_registration_metadata(
    reg: ClientRegistration, config, *, trusted: bool
) -> tuple[str, str] | None:
    """All RFC 7591 §2 metadata rules shared by POST and PUT. Returns
    `(error_description, error_code)` or None."""
    error = _policy_error(reg, config, trusted=trusted)
    if error is not None:
        return error, "invalid_client_metadata"
    # RFC 7591 §3.2.2: a missing/invalid redirect URI is reported as
    # `invalid_redirect_uri`; every other metadata error uses
    # `invalid_client_metadata`.
    if not reg.redirect_uris or not all(_is_valid_redirect_uri(u) for u in reg.redirect_uris):
        return "redirect_uris must be a non-empty list of absolute URLs", "invalid_redirect_uri"
    if reg.backchannel_logout_uri and not is_valid_backchannel_logout_uri(
        reg.backchannel_logout_uri
    ):
        return BACKCHANNEL_LOGOUT_URI_ERROR, "invalid_client_metadata"
    if reg.frontchannel_logout_uri and not _is_valid_redirect_uri(reg.frontchannel_logout_uri):
        return (
            "frontchannel_logout_uri must be an absolute http(s) URL without fragment",
            "invalid_client_metadata",
        )
    if reg.post_logout_redirect_uris and not all(
        _is_valid_redirect_uri(u) for u in reg.post_logout_redirect_uris
    ):
        return (
            "post_logout_redirect_uris must be a list of absolute http(s) URLs without fragment",
            "invalid_client_metadata",
        )
    if reg.token_endpoint_auth_method not in VALID_AUTH_METHODS:
        return (
            f"token_endpoint_auth_method must be one of {sorted(VALID_AUTH_METHODS)}",
            "invalid_client_metadata",
        )
    # Auth-method names compared here are protocol identifiers, not secrets.
    if reg.token_endpoint_auth_method in (
        "private_key_jwt",
        "self_signed_tls_client_auth",
    ) and not (reg.jwks or reg.jwks_uri):
        return (
            "private_key_jwt requires jwks or jwks_uri"
            if reg.token_endpoint_auth_method == "private_key_jwt"  # nosec B105 - auth method identifier, not a password
            else SELF_SIGNED_REQUIRES_JWKS_ERROR,
            "invalid_client_metadata",
        )
    if reg.jwks is not None and reg.jwks_uri:
        return "jwks and jwks_uri are mutually exclusive", "invalid_client_metadata"
    dn_error = validate_subject_dn(
        reg.token_endpoint_auth_method, reg.tls_client_certificate_subject_dn
    )
    if dn_error is not None:
        return dn_error, "invalid_client_metadata"
    if reg.jwks_uri and not is_valid_jwks_uri(reg.jwks_uri):
        return JWKS_URI_ERROR, "invalid_client_metadata"
    if reg.token_endpoint_auth_method == "none" and "client_credentials" in reg.grant_types:  # nosec B105 - auth method identifier, not a password
        return (
            "public clients (token_endpoint_auth_method=none) cannot use the "
            "client_credentials grant",
            "invalid_client_metadata",
        )
    return None


def _build_registration_response(
    *,
    config,
    client_id: str,
    client_secret: str | None,
    client_id_issued_at: int,
    client_secret_expires_at: int | None,
    registration_access_token: str,
    reg: ClientRegistration,
) -> ClientRegistrationResponse:
    return ClientRegistrationResponse(
        client_id=client_id,
        client_secret=client_secret,
        client_id_issued_at=client_id_issued_at,
        client_secret_expires_at=client_secret_expires_at,
        registration_access_token=registration_access_token,
        registration_client_uri=f"{config.issuer.rstrip('/')}/connect/register/{client_id}",
        post_logout_redirect_uris=reg.post_logout_redirect_uris or None,
        redirect_uris=reg.redirect_uris,
        grant_types=reg.grant_types,
        response_types=reg.response_types,
        token_endpoint_auth_method=reg.token_endpoint_auth_method,
        client_name=reg.client_name,
        scope=reg.scope,
        contacts=reg.contacts or None,
        jwks=reg.jwks,
        jwks_uri=reg.jwks_uri or None,
        tls_client_certificate_subject_dn=reg.tls_client_certificate_subject_dn or None,
        backchannel_logout_uri=reg.backchannel_logout_uri or None,
        backchannel_logout_session_required=reg.backchannel_logout_session_required,
        frontchannel_logout_uri=reg.frontchannel_logout_uri or None,
        frontchannel_logout_session_required=reg.frontchannel_logout_session_required,
    )


def _response_from_client(
    *, config, client: Client, registration_access_token: str
) -> ClientRegistrationResponse:
    jwks = None
    if client.jwks:
        try:
            parsed = json.loads(client.jwks)
            jwks = parsed if isinstance(parsed, dict) else None
        except ValueError:
            pass
    reg = ClientRegistration(
        redirect_uris=client.redirect_uri_list(),
        grant_types=client.grant_type_list(),
        response_types=json.loads(client.response_types) if client.response_types else [],
        token_endpoint_auth_method=client.token_endpoint_auth_method,
        client_name=client.name,
        scope=client.scope,
        contacts=_parse_client_contacts(client.contacts),
        jwks=jwks,
        jwks_uri=client.jwks_uri or None,
        tls_client_certificate_subject_dn=client.tls_client_certificate_subject_dn or None,
        backchannel_logout_uri=client.backchannel_logout_uri or None,
        backchannel_logout_session_required=client.backchannel_logout_session_required,
        frontchannel_logout_uri=client.frontchannel_logout_uri or None,
        frontchannel_logout_session_required=client.frontchannel_logout_session_required,
        post_logout_redirect_uris=client.get_post_logout_redirect_uris(),
    )
    return _build_registration_response(
        config=config,
        client_id=client.client_id,
        client_secret=None,
        client_id_issued_at=int(client.created_at.timestamp()),
        client_secret_expires_at=None if client.is_public() else 0,
        registration_access_token=registration_access_token,
        reg=reg,
    )


def _parse_client_contacts(raw: str) -> list[str]:
    """Stored `contacts` is JSON-encoded text; a malformed row must not 500."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _registration_disabled_response() -> JSONResponse:
    return JSONResponse(
        {"error": "access_denied", "error_description": "dynamic client registration is disabled"},
        status_code=403,
        headers={"Cache-Control": "no-store"},
    )


def _unauthorized(error: str, description: str, challenge: str) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=401,
        headers={"Cache-Control": "no-store", "WWW-Authenticate": challenge},
    )


async def _authenticate_registration_token(
    request: Request, client_id: str
) -> tuple[Client | None, JSONResponse | None, str | None]:
    """RFC 7592 §2.1 bearer check: Case A omits `error=`, Case B adds
    `error="invalid_token"` (RFC 6750 §3.1)."""
    config = request.app.state.config
    presented = _presented_bearer(request)
    if presented is None:
        return (
            None,
            _unauthorized(
                "invalid_client",
                "Missing registration_access_token",
                f'Bearer realm="{config.issuer}"',
            ),
            None,
        )
    client = await request.app.state.storage.resolve_registration_access_token(presented)
    if client is None or client.client_id != client_id or not client.enabled:
        return (
            None,
            _unauthorized(
                "invalid_token",
                "Invalid registration_access_token",
                f'Bearer realm="{config.issuer}", error="invalid_token"',
            ),
            None,
        )
    return client, None, presented


@router.post("/register")
async def register_client(request: Request) -> JSONResponse:
    config = request.app.state.config
    if not config.dynamic_registration_enabled:
        return _registration_disabled_response()

    # Intake authentication (RFC 7591 §3): a configured initial access token
    # is always required; with none configured, anonymous registration must
    # have been enabled explicitly.
    initial_token = config.dynamic_registration_initial_access_token or ""
    trusted = False
    if initial_token:
        presented = _presented_bearer(request)
        if presented is None or not _secrets_equal(presented, initial_token):
            return JSONResponse(
                {
                    "error": "invalid_token",
                    "error_description": "a valid initial access token is required",
                },
                status_code=401,
                headers={"Cache-Control": "no-store", "WWW-Authenticate": "Bearer"},
            )
        trusted = True
    elif not config.dynamic_registration_anonymous:
        return JSONResponse(
            {
                "error": "access_denied",
                "error_description": "dynamic client registration is not open",
            },
            status_code=403,
            headers={"Cache-Control": "no-store"},
        )

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return _registration_error("invalid registration request")

    try:
        reg = ClientRegistration.model_validate(body)
    except ValidationError:
        return _registration_error("invalid registration request")

    metadata_error = _validate_registration_metadata(reg, config, trusted=trusted)
    if metadata_error is not None:
        description, code = metadata_error
        return _registration_error(description, code)

    storage = request.app.state.storage

    is_public = reg.token_endpoint_auth_method == "none"  # nosec B105 - auth method identifier, not a password
    now = clock.now()
    client_id = secrets.token_urlsafe(16)
    client_secret = "" if is_public else secrets.token_urlsafe(32)
    registration_access_token = secrets.token_urlsafe(32)
    # Persist only the verifier + sealed HMAC key; the plaintext secret and
    # registration access token go back in this response once and are never
    # stored (storage digests the registration access token on save).
    secret_verifier_value, sealed_secret_key = await protect_client_secret(
        client_secret, client_id, config.jwt_secret
    )

    client = Client(
        id=uuid.uuid4().hex,
        client_id=client_id,
        client_secret=secret_verifier_value,
        client_secret_key=sealed_secret_key,
        redirect_uris=json.dumps(reg.redirect_uris),
        grant_types=json.dumps(reg.grant_types),
        response_types=json.dumps(reg.response_types),
        scope=reg.scope,
        name=reg.client_name,
        created_at=now,
        updated_at=now,
        token_endpoint_auth_method=reg.token_endpoint_auth_method,
        registration_access_token=registration_access_token,
        contacts=json.dumps(reg.contacts),
        backchannel_logout_uri=reg.backchannel_logout_uri or "",
        backchannel_logout_session_required=reg.backchannel_logout_session_required,
        frontchannel_logout_uri=reg.frontchannel_logout_uri or "",
        frontchannel_logout_session_required=reg.frontchannel_logout_session_required,
        post_logout_redirect_uris=json.dumps(reg.post_logout_redirect_uris),
        jwks=json.dumps(reg.jwks) if reg.jwks else "",
        jwks_uri=reg.jwks_uri or "",
        tls_client_certificate_subject_dn=reg.tls_client_certificate_subject_dn or "",
        enabled=True,
    )
    await storage.save_client(client)
    emit_event(
        request.app.state.event_bus,
        "client_registered",
        client_id=client_id,
        metadata={"client_name": reg.client_name, "scope": reg.scope},
    )

    response_body = _build_registration_response(
        config=config,
        client_id=client_id,
        client_secret=None if is_public else client_secret,
        client_id_issued_at=int(now.timestamp()),
        client_secret_expires_at=None if is_public else 0,
        registration_access_token=registration_access_token,
        reg=reg,
    )
    return JSONResponse(
        response_body.model_dump(exclude_none=True),
        status_code=201,
        headers={"Cache-Control": "no-store"},
    )


@router.get("/register/{client_id}")
async def read_client_registration(request: Request, client_id: str) -> JSONResponse:
    """RFC 7592 §2.1: read a client's registration, authenticated by its
    registration_access_token (RFC 6750 bearer)."""
    config = request.app.state.config
    if not config.dynamic_registration_enabled:
        return _registration_disabled_response()
    client, error, presented = await _authenticate_registration_token(request, client_id)
    if error is not None:
        return error
    body = _response_from_client(config=config, client=client, registration_access_token=presented)
    return JSONResponse(
        body.model_dump(exclude_none=True),
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


@router.put("/register/{client_id}")
async def update_client_registration(request: Request, client_id: str) -> JSONResponse:
    """RFC 7592 §2.2: full replacement of a client's registration metadata."""
    config = request.app.state.config
    if not config.dynamic_registration_enabled:
        return _registration_disabled_response()
    client, error, presented = await _authenticate_registration_token(request, client_id)
    if error is not None:
        return error

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return _registration_error("invalid registration request")
    if not isinstance(body, dict):
        return _registration_error("registration request must be a JSON object")
    if "client_id" in body and body["client_id"] != client_id:
        return _registration_error("client_id does not match the registration URI")

    # Strip server-managed read-only fields so attacker-supplied values
    # cannot overwrite stored credentials or fail strict validation.
    read_only = (
        "client_id",
        "client_secret",
        "registration_access_token",
        "client_id_issued_at",
        "client_secret_expires_at",
    )
    clean = {key: value for key, value in body.items() if key not in read_only}
    try:
        reg = ClientRegistration.model_validate(clean)
    except ValidationError:
        return _registration_error("invalid registration request")

    # POST and PUT share the exact same grant policy: a registration access
    # token authorises managing an existing registration, it is NOT an
    # operator-issued initial access token and must never let an anonymous
    # registrant self-grant operator-gated grants (client_credentials,
    # token-exchange, jwt-bearer). A PUT may only keep operator-gated grants
    # the registration already holds (they were granted by a trusted POST);
    # adding a new operator-gated grant is rejected.
    stored_grants = set(client.grant_type_list())
    privileged_new = [
        g
        for g in reg.grant_types
        if g not in SELF_REGISTRABLE_GRANT_TYPES and g not in stored_grants
    ]
    if privileged_new:
        return _registration_error(
            f"grant_type {privileged_new[0]!r} requires an initial access token"
        )
    metadata_error = _validate_registration_metadata(reg, config, trusted=True)
    if metadata_error is not None:
        description, code = metadata_error
        return _registration_error(description, code)

    storage = request.app.state.storage
    is_public = reg.token_endpoint_auth_method == "none"  # nosec B105 - auth method identifier, not a password
    echo_secret: str | None = None
    won = False
    for _ in range(2):
        snapshot_updated_at = client.updated_at
        snapshot_secret = client.client_secret
        echo_secret = None
        new_secret_pair: tuple[str, str] | None = None
        if reg.token_endpoint_auth_method in _SECRET_AUTH_METHODS and not snapshot_secret:
            new_secret = secrets.token_urlsafe(32)
            verifier_value, sealed_key = await protect_client_secret(
                new_secret, client_id, config.jwt_secret
            )
            new_secret_pair = (verifier_value, sealed_key)
            echo_secret = new_secret
        # Full replacement: omitted optionals clear to [] / "".
        client.name = reg.client_name
        client.redirect_uris = json.dumps(reg.redirect_uris)
        client.grant_types = json.dumps(reg.grant_types)
        client.response_types = json.dumps(reg.response_types)
        client.scope = reg.scope
        client.token_endpoint_auth_method = reg.token_endpoint_auth_method
        client.contacts = json.dumps(reg.contacts)
        client.backchannel_logout_uri = reg.backchannel_logout_uri or ""
        client.backchannel_logout_session_required = reg.backchannel_logout_session_required
        client.frontchannel_logout_uri = reg.frontchannel_logout_uri or ""
        client.frontchannel_logout_session_required = reg.frontchannel_logout_session_required
        client.post_logout_redirect_uris = json.dumps(reg.post_logout_redirect_uris)
        client.jwks = json.dumps(reg.jwks) if reg.jwks else ""
        client.jwks_uri = reg.jwks_uri or ""
        client.tls_client_certificate_subject_dn = reg.tls_client_certificate_subject_dn or ""
        client.updated_at = clock.now()
        # Atomic conditional write: applies only while the row is unchanged
        # since we read it (updated_at + secret columns + enabled). A
        # concurrent disable/rotation wins and we must NOT return a success
        # response carrying a secret the client cannot use.
        won = await storage.replace_client_state(
            client, expected_updated_at=snapshot_updated_at, new_secret=new_secret_pair
        )
        if won:
            break
        fresh = await storage.get_client(client_id)
        if fresh is None or not fresh.enabled:
            return _registration_error("registration is no longer active", code="invalid_token")
        client = fresh
    if not won:
        return _registration_error(
            "registration changed concurrently; retry", code="invalid_client_metadata"
        )

    response_body = _build_registration_response(
        config=config,
        client_id=client_id,
        client_secret=echo_secret,
        client_id_issued_at=int(client.created_at.timestamp()),
        client_secret_expires_at=None if is_public else 0,
        registration_access_token=presented,
        reg=reg,
    )
    return JSONResponse(
        response_body.model_dump(exclude_none=True),
        status_code=200,
        headers={"Cache-Control": "no-store"},
    )


@router.delete("/register/{client_id}")
async def delete_client_registration(request: Request, client_id: str) -> JSONResponse:
    """RFC 7592 §2.3: delete a client and revoke its tokens."""
    config = request.app.state.config
    if not config.dynamic_registration_enabled:
        return _registration_disabled_response()
    _, error, _ = await _authenticate_registration_token(request, client_id)
    if error is not None:
        return error
    storage = request.app.state.storage
    # Single transaction: revoke/remove tokens + auth codes + device auths +
    # consent grants scoped to this client, then delete the client row.
    await storage.delete_client_cascade(client_id)
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
