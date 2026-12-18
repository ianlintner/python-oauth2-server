"""SUT interface v2 routes (`contract/sut-interface.md` section 7).

The router is included by `app.build()` **only** when conformance mode is on
(`OAUTH2_CONFORMANCE_MODE=1` plus a valid seed). With the mode off the paths
are never registered, so they answer `404` like any unknown path and the test
clock can never move; `create_app` alone never mounts them.

Implemented capabilities (advertised verbatim at `GET /conformance/capabilities`):

* `test-clock`        — `POST /conformance/clock`          (`oauth2_server.clock`)
* `dpop-nonce-mode`   — `POST /conformance/dpop-nonce`     (`DpopNonceIssuer.require_all`)
* `storage-fault`     — `POST /conformance/storage-fault` (`app.state.storage_fault`; `/ready`)

* `provider-base-url-configurable` — per-provider endpoint overrides (`OAUTH2_<PROVIDER>_{AUTH,TOKEN,USERINFO}_URL`); conformance/test only for loopback http.

* `mtls` — advertised with its HTTPS base URL only when the optional loopback
  listener is configured.

Not implemented, therefore not advertised: `restart`, `multi-instance`.
"""

from __future__ import annotations

import json

from fastapi import APIRouter, Request
from fastapi.responses import ORJSONResponse

from oauth2_server import clock

INTERFACE_VERSION = 2
CAPABILITIES = [
    "test-clock",
    "dpop-nonce-mode",
    "storage-fault",
    "provider-base-url-configurable",
]

router = APIRouter(prefix="/conformance", tags=["conformance"])


def _bad_request(description: str) -> ORJSONResponse:
    return ORJSONResponse({"error": "invalid_request", "error_description": description}, 400)


async def _json_object(request: Request) -> dict | None:
    try:
        body = json.loads(await request.body())
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


@router.get("/capabilities")
async def capabilities(request: Request) -> ORJSONResponse:
    caps = list(CAPABILITIES)
    payload: dict = {"interface_version": INTERFACE_VERSION, "capabilities": caps}
    mtls_base_url = getattr(request.app.state, "conformance_mtls_base_url", None)
    if isinstance(mtls_base_url, str) and mtls_base_url:
        caps.append("mtls")
        payload["mtls"] = {"base_url": mtls_base_url}
    return ORJSONResponse(payload)


@router.post("/clock")
async def advance_clock(request: Request) -> ORJSONResponse:
    body = await _json_object(request)
    if body is None:
        return _bad_request("body must be a JSON object")
    seconds = body.get("advance_seconds")
    # bool is an int subclass; a fractional or numeric-string value is not an integer.
    if isinstance(seconds, bool) or not isinstance(seconds, int):
        return _bad_request("advance_seconds must be an integer")
    if not 0 <= seconds <= clock.MAX_ADVANCE_SECS:
        return _bad_request(f"advance_seconds must be between 0 and {clock.MAX_ADVANCE_SECS}")
    clock.advance(seconds)
    return ORJSONResponse({"now": int(clock.time())})


@router.post("/dpop-nonce")
async def set_dpop_nonce_mode(request: Request) -> ORJSONResponse:
    body = await _json_object(request)
    if body is None or not isinstance(body.get("required"), bool):
        return _bad_request("required must be a boolean")
    request.app.state.dpop_nonce_issuer.require_all = body["required"]
    return ORJSONResponse({"required": body["required"]})


@router.post("/storage-fault")
async def set_storage_fault(request: Request) -> ORJSONResponse:
    """Inject (or clear) a storage-health failure observable by `/ready`.

    Contract 7.9: only a single boolean `enabled` key is accepted; anything
    else is a 400 that changes nothing. The toggle is process-local app state
    (like the clock offset and DPoP nonce mode) so it resets on restart, and
    this router is only mounted in conformance mode.
    """
    body = await _json_object(request)
    if body is None or set(body) != {"enabled"} or not isinstance(body["enabled"], bool):
        return _bad_request("body must be an object with a boolean enabled field")
    enabled = body["enabled"]
    request.app.state.storage_fault = enabled
    return ORJSONResponse({"enabled": enabled})
