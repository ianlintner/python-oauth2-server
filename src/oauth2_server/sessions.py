"""Signed-cookie session helpers built on `starlette.middleware.sessions`."""

from __future__ import annotations

import json
import secrets
from typing import TYPE_CHECKING

from starlette.requests import Request
from oauth2_server import clock
from oauth2_server.csrf import session_csrf_token

from oauth2_server.services.users import load_active_user

if TYPE_CHECKING:
    from oauth2_server.models import User

# Bounded participating-RP tracking (D2.2): the session is a client-held
# cookie (~4 KB), so the list is capped on count and serialized size, with
# oldest entries evicted FIFO on overflow.
MAX_SESSION_CLIENTS = 32
MAX_SESSION_CLIENTS_BYTES = 1024


def current_user_id(request: Request) -> str | None:
    return request.session.get("user_id")


async def load_session_user(request: Request) -> User | None:
    """The active user behind this request's session, re-read from storage.

    The cookie is client-held, so it only names the user (`user_id`) and the
    `session_epoch` it was issued under; standing (enabled, denylist, role,
    epoch) always comes from the stored row. A session whose user is gone,
    inactive or at a different epoch is cleared and treated as logged out. A
    session without an epoch (issued before it existed) is also ended.
    """
    session = request.session
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = await load_active_user(request.app.state.storage, user_id)
    epoch = session.get("session_epoch")
    if user is None or not isinstance(epoch, int) or epoch != user.session_epoch:
        session.clear()
        return None
    return user


def current_acr(request: Request) -> str | None:
    """The Authentication Context Class Reference stamped at login (RFC 9470
    step-up). Server-side only: it is written by `set_login` from config and
    is never taken from a request parameter, so a client cannot talk its way
    into a stronger `acr` by asking for one."""
    return request.session.get("acr")


def current_amr(request: Request) -> list[str] | None:
    """The Authentication Methods References stamped at login (`["pwd"]` for
    password login, `["fed"]` for social/federated login)."""
    amr = request.session.get("amr")
    return amr if isinstance(amr, list) else None


def set_login(
    request: Request,
    user: User,
    *,
    acr: str | None = None,
    amr: list[str] | None = None,
) -> None:
    # Starlette sessions are cookie-based (signed, client-held) rather than a
    # server-side session id, so there is nothing to "rotate" server-side.
    # Clearing the session before writing the new identity is the equivalent
    # mitigation for session fixation: any pre-login session state is
    # discarded rather than reused post-authentication.
    request.session.clear()
    request.session["user_id"] = user.id
    request.session["auth_time"] = int(clock.time())
    # OIDC Back-Channel Logout 1.0 §2.4 `sid`: one random id per login
    # session, stamped on every ID token issued from it and on the logout
    # token sent to back-channel-subscribed RPs. Fresh event: no RPs yet.
    request.session["session_id"] = secrets.token_urlsafe(24)
    request.session["session_clients"] = []
    # role/email/username feed the admin guard (routes/admin/guard.py) and
    # future admin-surface actor attribution — mirrors the Rust session,
    # which stores the same fields at login.
    request.session["session_epoch"] = user.session_epoch
    request.session["role"] = user.role
    request.session["email"] = user.email
    request.session["email_verified"] = user.email_verified
    request.session["username"] = user.username
    # Mint the CSRF token with the login itself. Sessions live in the cookie,
    # so a token first created while rendering a page would only exist in the
    # cookie that response sets; a caller that keeps the login cookie would
    # then submit a form whose token its session does not hold.
    session_csrf_token(request)
    # RFC 9470 / OIDC Core §2: what this authentication event can attest to.
    # `acr` comes from `config.acr_values_supported[0]` and `amr` from the
    # route that authenticated the user — both server-chosen, never client
    # input. Omitted keys simply leave the session without the claim, which
    # makes every `acr_values` request unsatisfiable (fail closed).
    if acr is not None:
        request.session["acr"] = acr
    if amr is not None:
        request.session["amr"] = list(amr)


def session_id(request: Request) -> str | None:
    """The login session's `session_id` (`sid`), if it has one."""
    value = request.session.get("session_id")
    return value if isinstance(value, str) and value else None


def ensure_session_id(request: Request) -> str:
    """The session's `session_id`, minted on first use. A cookie issued
    before `session_id` existed gets one the first time an app signs in."""
    current = session_id(request)
    if current is None:
        current = secrets.token_urlsafe(24)
        request.session["session_id"] = current
    return current


def session_client_ids(request: Request) -> list[str]:
    """The client_ids that asked for an authorization code in this browser
    session, oldest-first. A cookie that is not a list of strings reads as
    no participants."""
    stored = request.session.get("session_clients")
    if not isinstance(stored, list):
        return []
    return [cid for cid in stored if isinstance(cid, str)]


def _session_clients_json_bytes(clients: list[str]) -> int:
    return len(json.dumps(clients).encode("utf-8"))


def record_session_client(request: Request, client_id: str) -> None:
    """Record `client_id` as a participant in this login session. Never fails
    authorization: past the cookie budget the oldest entries are evicted from
    the front, and a `client_id` that alone exceeds it is skipped."""
    clients = session_client_ids(request)
    if client_id in clients:
        clients.remove(client_id)
    clients.append(client_id)
    if _session_clients_json_bytes([client_id]) > MAX_SESSION_CLIENTS_BYTES:
        clients.remove(client_id)
    while clients and (
        len(clients) > MAX_SESSION_CLIENTS
        or _session_clients_json_bytes(clients) > MAX_SESSION_CLIENTS_BYTES
    ):
        clients.pop(0)
    request.session["session_clients"] = clients
