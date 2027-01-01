"""Admin JSON API — OAuth client CRUD.

Ported from `crates/oauth2-actix/src/handlers/{admin,admin_extra}.rs`. Routes
are attached to `admin_router` (see `routes/admin/__init__.py`), which carries
`Depends(require_admin)` as a router-level dependency, so every handler here
is already guarded; handlers that write an audit entry additionally declare
`actor: AdminActor = AdminDep` to pull the cached actor identity (see
`guard.AdminDep`; the router-level dependency and the per-request dependency
cache mean `require_admin` still only runs once per request).

Client identity duality (see research-admin-api.md gotchas): the path `{id}`
addresses the internal `Client.id` UUID, while the storage layer keys on the
`client_id` string. Every mutation resolves `id -> client_id` by scanning
`list_all_clients()`. List/detail responses expose `grant_types`,
`redirect_uris`, `response_types`, and `contacts` as the raw JSON-encoded
strings stored in the DB (NOT parsed arrays) — only the `POST` create
response returns real arrays.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictBool, StrictStr

from oauth2_server.errors import OAuthError
from oauth2_server.models import Client
from oauth2_server.routes.admin._util import _json_body, _parse_body
from oauth2_server.routes.admin.guard import AdminActor, AdminDep
from oauth2_server.services.audit import build_audit, record_audit
from oauth2_server.services.client_secrets import protect_client_secret
from oauth2_server.services.clients import (
    BACKCHANNEL_LOGOUT_URI_ERROR,
    JWKS_URI_ERROR,
    SELF_SIGNED_REQUIRES_JWKS_ERROR,
    VALID_AUTH_METHODS,
    is_valid_backchannel_logout_uri,
    is_valid_jwks_uri,
    is_valid_redirect_uri,
    validate_subject_dn,
)
from oauth2_server.services.resource import validate_resource
from oauth2_server.storage.paging import ListQuery, page_envelope

router = APIRouter()
logger = logging.getLogger(__name__)

_DEFAULT_GRANT_TYPES = ["authorization_code", "refresh_token"]
_DEFAULT_AUTH_METHOD = "client_secret_basic"


class ClientUpdateBody(BaseModel):
    """PUT /clients/{id} body — all fields optional, unknown keys ignored.
    Mirrors `UserUpdateBody` (`routes/admin/users.py`): strict-typed so
    garbage (e.g. a string for `enabled`, a non-list for `redirect_uris`)
    400s instead of persisting, and `model_fields_set` distinguishes
    "provided" from "defaulted" so partial updates behave the same as the
    raw-dict version they replace."""

    model_config = ConfigDict(extra="ignore")

    name: StrictStr | None = None
    redirect_uris: list[StrictStr] | None = None
    grant_types: list[StrictStr] | None = None
    scope: StrictStr | None = None
    token_endpoint_auth_method: StrictStr | None = None
    enabled: StrictBool | None = None
    # RFC 7523 §3 key material. An empty object / empty string CLEARS the
    # column (an explicit JSON `null` is refused by `_parse_body`), which is
    # why `_validate_key_material` below runs against the merged row: a
    # `private_key_jwt` client must not be left with nothing to verify
    # assertions against.
    jwks: dict | None = None
    jwks_uri: StrictStr | None = None
    # RFC 8705 §2.1.2 expected certificate Subject DN; "" clears it, which
    # makes a `tls_client_auth` client accept any certificate the proxy
    # vouched for (see `services/clients.py::_authenticate_tls_client_auth`).
    tls_client_certificate_subject_dn: StrictStr | None = None
    # OIDC logout endpoints. Accepted here (they were previously only
    # settable via RFC 7591 registration) and validated with exactly the
    # rule registration uses — divergence 58. "" clears a single URI.
    backchannel_logout_uri: StrictStr | None = None
    frontchannel_logout_uri: StrictStr | None = None
    post_logout_redirect_uris: list[StrictStr] | None = None
    # RFC 8707 per-client resource allow-list; [] clears it.
    resources: list[StrictStr] | None = None


def _client_not_found() -> JSONResponse:
    return JSONResponse({"error": "client not found"}, status_code=404)


def _bad_request(description: str) -> JSONResponse:
    return JSONResponse(
        {"error": "invalid_request", "error_description": description}, status_code=400
    )


_MIN_CLIENT_SECRET_LENGTH = 16


def _validate_client_secret(secret: str) -> JSONResponse | None:
    """Reject a caller-supplied client secret that is too short or too simple.

    Requires at least `_MIN_CLIENT_SECRET_LENGTH` characters drawn from at
    least two character classes (lower, upper, digit, other). Generated
    secrets (32 hex characters) always satisfy this. Returns the 400 to
    return verbatim, or `None` when the secret is acceptable.
    """
    if len(secret) < _MIN_CLIENT_SECRET_LENGTH:
        return _bad_request(
            f"client_secret must be at least {_MIN_CLIENT_SECRET_LENGTH} characters"
        )
    classes = (
        any(c.islower() for c in secret),
        any(c.isupper() for c in secret),
        any(c.isdigit() for c in secret),
        any(not c.isalnum() for c in secret),
    )
    if sum(classes) < 2:
        return _bad_request("client_secret must mix at least two character types")
    return None


def _validate_redirect_uris(
    redirect_uris: object,
    *,
    backchannel_logout_uri: str | None = None,
    frontchannel_logout_uri: str | None = None,
    post_logout_redirect_uris: object = None,
    resources: object = None,
) -> JSONResponse | None:
    """Divergence 58: the admin API validates client URIs the way RFC 7591
    dynamic registration does.

    Before this, `POST`/`PUT /admin/api/clients` persisted `redirect_uris`
    verbatim — so an admin (or anything that reached the admin API) could
    register `javascript:` or fragment-bearing callbacks that
    `/oauth/authorize` would then happily redirect to. The one difference
    from registration is that an EMPTY admin `redirect_uris` list stays
    allowed: the admin API is also how non-redirect clients
    (client_credentials, device) are created.

    Each argument is skipped when it is `None` ("not provided"); `""` clears
    a single-URI field and is likewise not validated. Returns the 400 to
    return verbatim, or `None` when everything is acceptable.
    """
    if redirect_uris is not None:
        if not isinstance(redirect_uris, list) or not all(
            isinstance(uri, str) for uri in redirect_uris
        ):
            return _bad_request("redirect_uris must be a list of strings")
        if not all(is_valid_redirect_uri(uri) for uri in redirect_uris):
            return _bad_request("redirect_uris must be absolute http(s) URLs without fragments")

    if backchannel_logout_uri and not is_valid_backchannel_logout_uri(backchannel_logout_uri):
        return _bad_request(BACKCHANNEL_LOGOUT_URI_ERROR)

    if frontchannel_logout_uri and not is_valid_redirect_uri(frontchannel_logout_uri):
        return _bad_request(
            "frontchannel_logout_uri must be an absolute http(s) URL without a fragment"
        )

    if post_logout_redirect_uris is not None:
        if not isinstance(post_logout_redirect_uris, list) or not all(
            isinstance(uri, str) for uri in post_logout_redirect_uris
        ):
            return _bad_request("post_logout_redirect_uris must be a list of strings")
        if not all(is_valid_redirect_uri(uri) for uri in post_logout_redirect_uris):
            return _bad_request(
                "post_logout_redirect_uris must be absolute http(s) URLs without fragments"
            )

    if resources is not None:
        if not isinstance(resources, list) or not all(isinstance(r, str) for r in resources):
            return _bad_request("resources must be a list of strings")
        for resource in resources:
            try:
                validate_resource(resource)
            except OAuthError:
                return _bad_request("resources must be absolute URIs without fragments")
    return None


def _validate_key_material(auth_method: str, jwks_json: str, jwks_uri: str) -> JSONResponse | None:
    """The three client-metadata rules `routes/register.py` applies to
    RFC 7591 registrations, enforced identically here.

    Callers pass the values that WILL be persisted — for an update that
    means the merged (existing + updated) row, not just the submitted
    fields. Returns the 400 to return verbatim, or `None` when valid.
    """
    if auth_method not in VALID_AUTH_METHODS:
        return _bad_request(
            f"token_endpoint_auth_method must be one of {sorted(VALID_AUTH_METHODS)}"
        )
    if jwks_json and jwks_uri:
        return _bad_request("jwks and jwks_uri are mutually exclusive")
    if jwks_uri and not is_valid_jwks_uri(jwks_uri):
        return _bad_request(JWKS_URI_ERROR)
    if auth_method == "private_key_jwt" and not jwks_json and not jwks_uri:
        return _bad_request("private_key_jwt requires jwks or jwks_uri")
    if auth_method == "self_signed_tls_client_auth" and not jwks_json and not jwks_uri:
        return _bad_request(SELF_SIGNED_REQUIRES_JWKS_ERROR)
    return None


async def _resolve_client(storage, client_uuid: str) -> Client | None:
    for client in await storage.list_all_clients():
        if client.id == client_uuid:
            return client
    return None


def _client_info(client: Client) -> dict:
    return {
        "id": client.id,
        "client_id": client.client_id,
        "name": client.name,
        "scope": client.scope,
        "grant_types": client.grant_types,
        "token_endpoint_auth_method": client.token_endpoint_auth_method,
        "redirect_uris": client.redirect_uris,
        "jwks_uri": client.jwks_uri,
        "created_at": client.created_at.isoformat(),
    }


def _client_detail(client: Client) -> dict:
    return {
        "id": client.id,
        "client_id": client.client_id,
        "name": client.name,
        "scope": client.scope,
        "grant_types": client.grant_types,
        "redirect_uris": client.redirect_uris,
        "token_endpoint_auth_method": client.token_endpoint_auth_method,
        "response_types": client.response_types,
        "contacts": client.contacts,
        "logo_uri": client.logo_uri,
        "client_uri": client.client_uri,
        "policy_uri": client.policy_uri,
        "tos_uri": client.tos_uri,
        "jwks": client.jwks,
        "jwks_uri": client.jwks_uri,
        "tls_client_certificate_subject_dn": client.tls_client_certificate_subject_dn,
        "resources": client.resources,
        "created_at": client.created_at.isoformat(),
        "updated_at": client.updated_at.isoformat(),
    }


async def _best_effort_revoke_by_client(storage, client_id: str) -> None:
    """Mirrors the Rust `let _ = revoke_tokens_by_client_id(...)` — never
    lets a revocation failure block the enable/disable response."""
    try:
        await storage.revoke_tokens_by_client_id(client_id)
    except Exception:
        logger.warning("failed to revoke tokens for client_id=%s", client_id, exc_info=True)  # nosemgrep: python.lang.security.audit.logging.logger-credential-leak.python-logger-credential-disclosure -- logs client_id, not a secret (docs/security/static-analysis-dispositions.md)


def _invalidate_jwks_cache(request: Request, *clients: Client) -> None:
    """Drop cached JWKS documents for the given clients' `jwks_uri` values.

    The cache is per-process; there is nothing to distribute. A missing
    `jwks_cache` on `app.state` is tolerated for tests and deployments that
    do not enable remote JWKS.
    """
    cache = getattr(request.app.state, "jwks_cache", None)
    if cache is None:
        return
    for client in clients:
        cache.invalidate_for_client(client)


@router.get("/clients")
async def list_clients(
    request: Request,
    limit: int | None = None,
    offset: int = 0,
    sort_by: str | None = None,
    sort_dir: str = "desc",
    search: str | None = None,
) -> JSONResponse:
    storage = request.app.state.storage
    q = ListQuery(limit=limit, offset=offset, sort_by=sort_by, sort_dir=sort_dir, search=search)
    items, total = await storage.list_clients_page(q)
    body = page_envelope([_client_info(c) for c in items], total, q.effective_limit(), q.offset)
    return JSONResponse(body)


@router.post("/clients", status_code=201)
async def create_client(request: Request, actor: AdminActor = AdminDep) -> JSONResponse:
    storage = request.app.state.storage
    events = request.app.state.events
    body = await _json_body(request)

    name = str(body.get("name") or "").strip()
    if not name:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "name is required"},
            status_code=400,
        )

    requested_client_id = body.get("client_id")
    if requested_client_id and await storage.get_client(str(requested_client_id)) is not None:
        return JSONResponse(
            {"error": "already_exists", "error_description": "client_id already registered"},
            status_code=409,
        )
    client_id = requested_client_id or f"client-{uuid.uuid4().hex[:12]}"
    auth_method = body.get("token_endpoint_auth_method") or _DEFAULT_AUTH_METHOD
    if not isinstance(auth_method, str):
        return _bad_request("token_endpoint_auth_method must be a string")

    jwks = body.get("jwks")
    if jwks is not None and not isinstance(jwks, dict):
        return _bad_request("jwks must be a JSON object")
    jwks_uri = body.get("jwks_uri") or ""
    if not isinstance(jwks_uri, str):
        return _bad_request("jwks_uri must be a string")
    jwks_json = json.dumps(jwks) if jwks else ""

    subject_dn = body.get("tls_client_certificate_subject_dn") or ""
    if not isinstance(subject_dn, str):
        return _bad_request("tls_client_certificate_subject_dn must be a string")
    dn_error = validate_subject_dn(auth_method, subject_dn)
    if dn_error is not None:
        return _bad_request(dn_error)

    invalid = _validate_key_material(auth_method, jwks_json, jwks_uri)
    if invalid is not None:
        return invalid

    is_public = auth_method == "none"
    client_secret = "" if is_public else str(body.get("client_secret") or uuid.uuid4().hex)
    if not is_public and body.get("client_secret"):
        weak_secret = _validate_client_secret(client_secret)
        if weak_secret is not None:
            return weak_secret

    redirect_uris = body.get("redirect_uris", [])
    grant_types = body["grant_types"] if "grant_types" in body else list(_DEFAULT_GRANT_TYPES)
    scope = body.get("scope") or ""

    backchannel_logout_uri = body.get("backchannel_logout_uri") or ""
    frontchannel_logout_uri = body.get("frontchannel_logout_uri") or ""
    post_logout_redirect_uris = body.get("post_logout_redirect_uris")
    resources = body.get("resources")
    if not isinstance(backchannel_logout_uri, str) or not isinstance(frontchannel_logout_uri, str):
        return _bad_request("logout URIs must be strings")

    invalid = _validate_redirect_uris(
        redirect_uris,
        backchannel_logout_uri=backchannel_logout_uri,
        frontchannel_logout_uri=frontchannel_logout_uri,
        post_logout_redirect_uris=post_logout_redirect_uris,
        resources=resources,
    )
    if invalid is not None:
        return invalid

    now = datetime.now(UTC)
    secret_verifier_value, sealed_secret_key = await protect_client_secret(
        client_secret, client_id, request.app.state.config.jwt_secret
    )
    client = Client(
        resources=json.dumps(resources or []),
        id=uuid.uuid4().hex,
        client_id=client_id,
        client_secret=secret_verifier_value,
        client_secret_key=sealed_secret_key,
        redirect_uris=json.dumps(redirect_uris),
        grant_types=json.dumps(grant_types),
        scope=scope,
        name=name,
        created_at=now,
        updated_at=now,
        token_endpoint_auth_method=auth_method,
        jwks=jwks_json,
        jwks_uri=jwks_uri,
        tls_client_certificate_subject_dn=subject_dn,
        backchannel_logout_uri=backchannel_logout_uri,
        frontchannel_logout_uri=frontchannel_logout_uri,
        post_logout_redirect_uris=(
            json.dumps(post_logout_redirect_uris) if post_logout_redirect_uris else ""
        ),
        enabled=True,
    )
    await storage.save_client(client)

    await record_audit(
        storage,
        events,
        build_audit(
            request,
            actor,
            "client.create",
            "client",
            client.id,
            {"client_id": client_id, "name": name},
        ),
    )

    return JSONResponse(
        {
            "id": client.id,
            "client_id": client.client_id,
            "client_secret": None if is_public else client_secret,
            "name": client.name,
            "redirect_uris": redirect_uris,
            "grant_types": grant_types,
            "scope": scope,
            "token_endpoint_auth_method": auth_method,
            "jwks": jwks,
            "jwks_uri": jwks_uri,
            "tls_client_certificate_subject_dn": subject_dn,
            "enabled": True,
            "created_at": now.isoformat(),
        },
        status_code=201,
    )


@router.get("/clients/{client_id}")
async def get_client(client_id: str, request: Request) -> JSONResponse:
    storage = request.app.state.storage
    client = await _resolve_client(storage, client_id)
    if client is None:
        return _client_not_found()
    return JSONResponse(_client_detail(client))


@router.put("/clients/{client_id}")
async def update_client(
    client_id: str, request: Request, actor: AdminActor = AdminDep
) -> JSONResponse:
    storage = request.app.state.storage
    events = request.app.state.events
    client = await _resolve_client(storage, client_id)
    if client is None:
        return _client_not_found()

    body_model, error = await _parse_body(request, ClientUpdateBody)
    if error is not None:
        return error

    fields_set = body_model.model_fields_set
    updates: dict = {}
    if "name" in fields_set:
        updates["name"] = body_model.name
    if "redirect_uris" in fields_set:
        updates["redirect_uris"] = json.dumps(body_model.redirect_uris)
    if "grant_types" in fields_set:
        updates["grant_types"] = json.dumps(body_model.grant_types)
    if "scope" in fields_set:
        updates["scope"] = body_model.scope
    if "token_endpoint_auth_method" in fields_set:
        updates["token_endpoint_auth_method"] = body_model.token_endpoint_auth_method
    if "enabled" in fields_set:
        updates["enabled"] = body_model.enabled
    if "jwks" in fields_set:
        updates["jwks"] = json.dumps(body_model.jwks) if body_model.jwks else ""
    if "jwks_uri" in fields_set:
        updates["jwks_uri"] = body_model.jwks_uri
    if "tls_client_certificate_subject_dn" in fields_set:
        updates["tls_client_certificate_subject_dn"] = body_model.tls_client_certificate_subject_dn
    if "backchannel_logout_uri" in fields_set:
        updates["backchannel_logout_uri"] = body_model.backchannel_logout_uri
    if "frontchannel_logout_uri" in fields_set:
        updates["frontchannel_logout_uri"] = body_model.frontchannel_logout_uri
    if "post_logout_redirect_uris" in fields_set:
        updates["post_logout_redirect_uris"] = (
            json.dumps(body_model.post_logout_redirect_uris)
            if body_model.post_logout_redirect_uris
            else ""
        )

    if "resources" in fields_set:
        updates["resources"] = json.dumps(body_model.resources or [])

    # Divergence 58: only the SUBMITTED URIs are validated — a stored row that
    # predates this rule keeps working until someone edits it.
    invalid = _validate_redirect_uris(
        body_model.redirect_uris if "redirect_uris" in fields_set else None,
        backchannel_logout_uri=body_model.backchannel_logout_uri,
        frontchannel_logout_uri=body_model.frontchannel_logout_uri,
        post_logout_redirect_uris=body_model.post_logout_redirect_uris,
        resources=body_model.resources,
    )
    if invalid is not None:
        return invalid

    # Validate the row as it would be AFTER the merge, so a partial update
    # cannot combine with the stored values into an unusable client.
    invalid = _validate_key_material(
        updates.get("token_endpoint_auth_method", client.token_endpoint_auth_method),
        updates.get("jwks", client.jwks),
        updates.get("jwks_uri", client.jwks_uri),
    )
    if invalid is not None:
        return invalid

    # Same merged-row rule for the Subject DN: switching a client to
    # `tls_client_auth`, or clearing its DN, must not leave it without one.
    # Only when the update touches one of those two fields, so a legacy row
    # can still be disabled or renamed before its DN is fixed.
    if {"token_endpoint_auth_method", "tls_client_certificate_subject_dn"} & updates.keys():
        dn_error = validate_subject_dn(
            updates.get("token_endpoint_auth_method", client.token_endpoint_auth_method),
            updates.get(
                "tls_client_certificate_subject_dn", client.tls_client_certificate_subject_dn
            ),
        )
        if dn_error is not None:
            return _bad_request(dn_error)

    now = datetime.now(UTC)
    updated = client.model_copy(update={**updates, "updated_at": now})
    await storage.update_client(updated)

    # A changed URL, inline jwks, auth method or enabled flag changes which
    # keys may be used: drop the old and new URLs from the cache.
    _invalidate_jwks_cache(request, client, updated)

    if updates.get("enabled") is False:
        await _best_effort_revoke_by_client(storage, client.client_id)

    await record_audit(
        storage,
        events,
        build_audit(
            request, actor, "client.update", "client", client.id, {"fields": sorted(updates)}
        ),
    )

    return JSONResponse(
        {
            "id": updated.id,
            "client_id": updated.client_id,
            "name": updated.name,
            "enabled": updated.enabled,
            "updated_at": now.isoformat(),
        }
    )


@router.delete("/clients/{client_id}")
async def delete_client(
    client_id: str, request: Request, actor: AdminActor = AdminDep
) -> JSONResponse:
    storage = request.app.state.storage
    events = request.app.state.events
    client = await _resolve_client(storage, client_id)
    if client is None:
        return _client_not_found()

    # Revoke first: if revocation raises, the request fails (5xx) and the
    # client row is kept, so live tokens are never left behind a vanished client.
    revoked_tokens = await storage.revoke_tokens_by_client_id(client.client_id)
    await storage.delete_client(client.client_id)
    _invalidate_jwks_cache(request, client)

    # Deliberate divergence from Rust (which forgot to audit this handler):
    # client.delete IS audited here.
    await record_audit(
        storage,
        events,
        build_audit(
            request,
            actor,
            "client.delete",
            "client",
            client.id,
            {"client_id": client.client_id, "tokens_revoked": revoked_tokens},
        ),
    )

    return JSONResponse({"message": "Client deleted"})


@router.post("/clients/{client_id}/enabled")
async def set_client_enabled(
    client_id: str, request: Request, actor: AdminActor = AdminDep
) -> JSONResponse:
    storage = request.app.state.storage
    events = request.app.state.events
    client = await _resolve_client(storage, client_id)
    if client is None:
        return _client_not_found()

    body = await _json_body(request)
    if not isinstance(body.get("enabled"), bool):
        return JSONResponse(
            {"error": "invalid_request", "error_description": "enabled must be a boolean"},
            status_code=400,
        )
    enabled = body["enabled"]

    await storage.set_client_enabled(client.client_id, enabled)
    _invalidate_jwks_cache(request, client)
    if not enabled:
        await _best_effort_revoke_by_client(storage, client.client_id)

    await record_audit(
        storage,
        events,
        build_audit(
            request,
            actor,
            "client.enable" if enabled else "client.disable",
            "client",
            client.id,
            {"enabled": enabled},
        ),
    )

    return JSONResponse({"enabled": enabled})


@router.post("/clients/{client_id}/regenerate-secret")
async def regenerate_client_secret(
    client_id: str, request: Request, actor: AdminActor = AdminDep
) -> JSONResponse:
    storage = request.app.state.storage
    events = request.app.state.events
    client = await _resolve_client(storage, client_id)
    if client is None:
        return _client_not_found()

    if client.is_public():
        return JSONResponse(
            {"error": "invalid_request", "error_description": "public clients have no secret"},
            status_code=400,
        )

    new_secret = uuid.uuid4().hex
    verifier_value, sealed_key = await protect_client_secret(
        new_secret, client.client_id, request.app.state.config.jwt_secret
    )
    await storage.set_client_secret(client.client_id, verifier_value, sealed_key)

    await record_audit(
        storage,
        events,
        build_audit(request, actor, "client.regenerate_secret", "client", client.id, {}),
    )

    return JSONResponse({"client_id": client.client_id, "client_secret": new_secret})
