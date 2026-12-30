"""POST /oauth/par — RFC 9126 pushed authorization requests.

Ported from `handlers::oauth::par` (`crates/oauth2-actix/src/handlers/oauth.rs`).
The request body is parsed manually from raw bytes (not via FastAPI's form
parsing) so duplicate parameters can be rejected per RFC 6749 §3.1, mirroring
the Rust handler's use of `form_urlencoded::parse` over the raw body instead
of serde.

Validation order (all before client lookup/auth): non-UTF-8 body -> 400;
duplicate parameter -> 400; missing client_id -> 400; missing response_type
-> 400. Client authentication then reuses `ClientService.authenticate` — the
same RFC 6749 §2.3 logic as the token endpoint (Basic auth wins over body
credentials; public clients pass with a bare client_id).
"""

from __future__ import annotations

from urllib.parse import parse_qsl

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from oauth2_server.errors import OAuthError
from oauth2_server.routes.token import client_auth_failure_response
from oauth2_server.services.clients import ClientService
from oauth2_server.services.mtls import mtls_headers

router = APIRouter()

# Divergence 5: strip credentials out of the stored param map before they sit
# in memory for up to PAR_TTL_SECS. The Rust implementation stores the raw
# map verbatim (nothing leaks in practice since only the 10 whitelisted keys
# are ever read back at /oauth/authorize), but stripping is strictly safer.
_STRIPPED_KEYS = frozenset({"client_secret", "client_assertion", "client_assertion_type"})


def _par_error(status: int, error: str, description: str) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status,
        headers={"Cache-Control": "no-store"},
    )


async def form_request_pairs(request: Request, encoding_message: str):
    """Read a form body as ordered pairs; reject non-form media types and bad UTF-8."""
    media = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media == "multipart/form-data":
        return list((await request.form()).multi_items()), None
    if media not in ("", "application/x-www-form-urlencoded"):
        if await request.body():
            return None, "Unsupported content type for request body"
        return [], None
    try:
        pairs = parse_qsl(
            (await request.body()).decode("utf-8"), keep_blank_values=True, errors="strict"
        )
    except UnicodeDecodeError:
        return None, encoding_message
    return pairs, None


@router.post("/par")
async def par(request: Request) -> JSONResponse:
    pairs, error_description = await form_request_pairs(
        request, "Invalid PAR request body encoding"
    )
    if pairs is None:
        return _par_error(400, "invalid_request", error_description or "")

    params: dict[str, str] = {}
    for key, value in pairs:
        if key in params:
            return _par_error(400, "invalid_request", "Duplicate parameter in PAR request")
        params[key] = value

    if "request_uri" in params:
        return _par_error(
            400, "invalid_request", "request_uri parameter is not allowed at the PAR endpoint"
        )

    client_id = params.get("client_id")
    if not client_id:
        return _par_error(400, "invalid_request", "Missing client_id in PAR request")

    response_type = params.get("response_type")
    if not response_type:
        return _par_error(400, "invalid_request", "Missing response_type in PAR request")

    config = request.app.state.config
    par_audiences = [f"{config.issuer.rstrip('/')}/oauth/par"]
    if config.trust_proxy_headers and config.mtls_endpoint_base_url:
        par_audiences.append(f"{config.mtls_endpoint_base_url.rstrip('/')}/oauth/par")
    try:
        await ClientService.from_app(request.app.state).authenticate(
            params,
            request.headers.get("authorization"),
            mtls=mtls_headers(request, config),
            extra_audiences=tuple(par_audiences),
        )
    except OAuthError as exc:
        return client_auth_failure_response(request, params, exc)

    stored_params = {k: v for k, v in params.items() if k not in _STRIPPED_KEYS}
    request_uri = request.app.state.par_store.store(client_id, stored_params)

    response = JSONResponse({"request_uri": request_uri, "expires_in": 60}, status_code=201)
    response.headers["Cache-Control"] = "no-store"
    return response
