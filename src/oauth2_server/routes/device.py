"""RFC 8628 Device Authorization Grant.

- `POST /oauth/device_authorization` — client requests a device_code/user_code pair.
- `GET /oauth/device/verify` — HTML form for a logged-in user to approve/deny by
  user_code (redirects to login, storing `return_to`, when no session).
- `POST /oauth/device/verify` — logged-in user approves/denies by user_code.
  Stays JSON rather than the Rust server's HTML confirmation page (an
  intentional Python-port divergence).

Token-endpoint polling for the `urn:ietf:params:oauth:grant-type:device_code`
grant is handled in `routes/token.py`.
"""

from __future__ import annotations

import html
import secrets
import uuid
from datetime import timedelta
from urllib.parse import parse_qsl, quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from oauth2_server import clock
from oauth2_server.csrf import FORM_FIELD, csrf_request_ok, session_csrf_token
from oauth2_server.errors import OAuthError, oauth_error
from oauth2_server.models import DeviceAuthorization
from oauth2_server.routes.token import client_auth_failure_response
from oauth2_server.services.clients import ClientService
from oauth2_server.services.csrf import require_same_origin
from oauth2_server.services.mtls import mtls_headers
from oauth2_server.sessions import load_session_user

router = APIRouter()

_DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
_USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"
_EXPIRES_IN = 600
_INTERVAL = 5


def _random_part() -> str:
    return "".join(secrets.choice(_USER_CODE_ALPHABET) for _ in range(4))


def _generate_user_code() -> str:
    return f"{_random_part()}-{_random_part()}"


def _normalize_user_code(raw: str) -> str:
    value = raw.strip().upper()
    if "-" not in value and len(value) == 8:
        value = f"{value[:4]}-{value[4:]}"
    return value


@router.post("/device_authorization")
async def device_authorization(request: Request) -> JSONResponse:
    try:
        body_str = (await request.body()).decode("utf-8")
    except UnicodeDecodeError:
        return oauth_error("invalid_request", "Invalid device authorization request body encoding")
    form: dict[str, str] = {}
    seen: set[str] = set()
    for key, value in parse_qsl(body_str, keep_blank_values=True):
        if key in seen:
            return oauth_error(
                "invalid_request", "Duplicate parameter in device authorization request"
            )
        seen.add(key)
        form[key] = value
    storage = request.app.state.storage
    config = request.app.state.config

    try:
        client = await ClientService.from_app(request.app.state).authenticate(
            form, request.headers.get("authorization"), mtls=mtls_headers(request, config)
        )
    except OAuthError as exc:
        return client_auth_failure_response(request, form, exc)

    if _DEVICE_GRANT_TYPE not in client.grant_type_list():
        return oauth_error("unauthorized_client", "client is not authorized for this grant type")

    requested_scope = form.get("scope") or ""
    if requested_scope:
        client_scopes = set(client.scope.split())
        if not set(requested_scope.split()).issubset(client_scopes):
            return oauth_error("invalid_scope", "requested scope exceeds client scope")
        scope = requested_scope
    else:
        scope = client.scope

    now = clock.now()
    device = DeviceAuthorization(
        id=uuid.uuid4().hex,
        device_code=secrets.token_urlsafe(32),
        user_code=_generate_user_code(),
        client_id=client.client_id,
        scope=scope,
        expires_at=now + timedelta(seconds=_EXPIRES_IN),
        interval_seconds=_INTERVAL,
    )
    await storage.save_device_authorization(device)

    base = config.issuer.rstrip("/")
    verification_uri = f"{base}/oauth/device/verify"
    response = JSONResponse(
        {
            "device_code": device.device_code,
            "user_code": device.user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": f"{verification_uri}?user_code={device.user_code}",
            "expires_in": _EXPIRES_IN,
            "interval": _INTERVAL,
        }
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _render_device_verify_page(
    user_code: str,
    *,
    device: DeviceAuthorization | None = None,
    client_name: str = "",
    account: str = "",
    csrf_token: str = "",
) -> str:
    """Ported from `render_device_verify_page` (device.rs). Every dynamic value
    is html-escaped before being embedded (reflected-XSS hardening — see the
    ported unit tests `user_code_is_html_escaped` / `normal_user_code_is_preserved`).

    With a resolved `device` the page names the requesting client, requested
    scopes and signed-in account and offers a CSRF-protected approve/deny form;
    otherwise it only offers a code lookup (a GET form), so the decision
    buttons never appear for a code the server has not resolved."""
    escaped = html.escape(user_code, quote=True)
    details = ""
    if device is not None:
        details = (
            "<dl>\n"
            f"  <dt>Client</dt><dd>{html.escape(client_name or device.client_id, quote=True)}</dd>\n"
            f"  <dt>Scopes</dt><dd>{html.escape(device.scope, quote=True)}</dd>\n"
            f"  <dt>Account</dt><dd>{html.escape(account, quote=True)}</dd>\n"
            "</dl>\n"
        )
        fields = {
            "user_code": user_code,
            "client_id": device.client_id,
            "scope": device.scope,
            FORM_FIELD: csrf_token,
        }
        hidden = "\n  ".join(
            f'<input type="hidden" name="{name}" value="{html.escape(value, quote=True)}">'
            for name, value in fields.items()
        )
        body = f"""{details}<p>Code: <strong>{escaped}</strong></p>
<form method="post" action="/oauth/device/verify">
  {hidden}
  <button type="submit" name="action" value="approve">Approve</button>
  <button type="submit" name="action" value="deny">Deny</button>
</form>"""
    else:
        body = f"""<form method="get" action="/oauth/device/verify">
  <label for="user_code">Code</label>
  <input type="text" id="user_code" name="user_code" value="{escaped}" autocomplete="off" required>
  <button type="submit">Continue</button>
</form>"""
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Authorize Device</title></head>
<body>
<h1>Authorize Device</h1>
{body}
</body>
</html>
"""


@router.get("/device/verify")
async def device_verify_page(request: Request):
    session_user = await load_session_user(request)
    if session_user is None:
        target = "/oauth/device/verify"
        raw_user_code = request.query_params.get("user_code")
        if raw_user_code:
            target += f"?user_code={quote(raw_user_code, safe='')}"
        request.session["return_to"] = target
        # Timestamped identically to GET /oauth/authorize's pending redirect
        # (routes/authorize.py) so POST /auth/login's shared freshness check
        # (RETURN_TO_MAX_AGE_SECS) applies uniformly to both replay targets.
        request.session["return_to_ts"] = int(clock.time())
        return RedirectResponse("/auth/login", status_code=302)

    user_code = request.query_params.get("user_code", "")
    device = None
    client_name = ""
    account = ""
    if user_code:
        device = await _pending_device(request.app.state.storage, _normalize_user_code(user_code))
        if device is not None:
            client = await request.app.state.storage.get_client(device.client_id)
            if client is None or not client.enabled:
                device = None
            else:
                client_name = client.name
                user = await request.app.state.storage.get_user_by_id(session_user.id)
                account = user.username if user is not None else ""
    # Normalize the displayed/echoed code so the POST matches the resolved row.
    shown = _normalize_user_code(user_code) if device is not None else user_code
    response = HTMLResponse(
        _render_device_verify_page(
            shown,
            device=device,
            client_name=client_name,
            account=account,
            csrf_token=session_csrf_token(request) if device is not None else "",
        )
    )
    response.headers["Cache-Control"] = "no-store"
    return response


async def _pending_device(storage, user_code: str) -> DeviceAuthorization | None:
    device = await storage.get_device_authorization_by_user_code(user_code)
    if (
        device is None
        or device.used
        or device.approved
        or device.denied
        or device.expires_at <= clock.now()
    ):
        return None
    return device


@router.post("/device/verify")
async def device_verify(request: Request) -> Response:
    rejection = require_same_origin(request)
    if rejection is not None:
        return rejection
    session_user = await load_session_user(request)
    if session_user is None:
        return JSONResponse({"error": "login_required"}, status_code=401)
    user_id = session_user.id

    form = dict(await request.form())
    if not csrf_request_ok(request, form.get(FORM_FIELD), request.app.state.config.issuer):
        return JSONResponse({"error": "invalid_request"}, status_code=403)

    raw_user_code = form.get("user_code")
    action = form.get("action")
    if not raw_user_code:
        return JSONResponse({"error": "invalid_user_code"}, status_code=400)

    user_code = _normalize_user_code(raw_user_code)
    storage = request.app.state.storage
    device = await _pending_device(storage, user_code)
    invalid = JSONResponse({"error": "invalid_user_code"}, status_code=400)
    if device is None:
        return invalid

    # The POST may only repeat what the page displayed.
    for field, actual in (("client_id", device.client_id), ("scope", device.scope)):
        if field in form and form[field] != actual:
            return invalid

    if action == "approve":
        client = await storage.get_client(device.client_id)
        if client is None or not client.enabled:
            return invalid
        if await storage.approve_device_authorization(user_code, user_id) != 1:
            return invalid
        return JSONResponse({"status": "approved"})
    if action == "deny":
        if await storage.deny_device_authorization(user_code, user_id) != 1:
            return invalid
        return JSONResponse({"status": "denied"})

    return JSONResponse({"error": "invalid_request"}, status_code=400)
