"""GET /auth/login/{provider} + GET /auth/callback/{provider} — social login
(Google/Microsoft/GitHub/Azure), plus Okta/Auth0 as 503 stubs.

Ported from `crates/oauth2-social-login/src/handlers/auth.rs` (see
`.superpowers/sdd/research-social-login.md`). Mounted at `/auth` alongside
`routes/login.py` (which owns the *literal* `/auth/login` path — this
router's `/login/{provider}` and `/callback/{provider}` never collide with
it since `provider` always has a path segment after `/login`).

Session establishment reuses `sessions.py::set_login`. This port's session
convention has no separate Rust `authenticated` flag — `current_user_id`
treats a present `user_id` as authenticated — so `set_login`'s existing
fields (`user_id`, `auth_time`, `role`, `email`, `username`) are sufficient,
and its `request.session.clear()` closes a Rust gap for free: Rust never
clears `csrf_token`/`pkce_verifier`/`provider` after a successful callback
(research doc gotchas), leaving the state value replayable within the same
cookie session; here they're gone the moment login succeeds.

SECURITY NOTE: `OAUTH2_ADMIN_EMAILS` (see `routes/admin/guard.py`) grants
admin by provider-asserted `session["email"]` alone. Do not combine it with
self-service social login unless the provider's asserted email is actually
verified — `services/social.py` now enforces this for Google
(`verified_email`) and GitHub (`/user/emails` primary+verified), but
Microsoft/Azure's `userPrincipalName` carries no verification flag from
Graph and is only ever the AAD account identity, not a proven external
mailbox.
"""

from __future__ import annotations

import hmac
import logging
import re
import secrets
import uuid
from typing import TYPE_CHECKING

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse

from oauth2_server.middleware import check_subject_denylisted
from oauth2_server.models import User
from oauth2_server.security import hash_password_async
from oauth2_server.services.auth import fresh_return_to
from oauth2_server.services.social import (
    ALL_PROVIDERS,
    DISPLAY_NAMES,
    OAUTH_PROVIDERS,
    STUB_PROVIDERS,
    ProviderError,
    SocialUserInfo,
    build_authorize_url,
    exchange_code,
    fetch_userinfo,
    generate_pkce_pair,
    resolve_provider_config,
)
from oauth2_server.services.users import ensure_user_active
from oauth2_server.sessions import set_login
from oauth2_server import clock

if TYPE_CHECKING:
    from oauth2_server.config import Config
    from oauth2_server.storage.base import Storage

logger = logging.getLogger(__name__)

router = APIRouter()


def _log_field(value: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", "", value)


def _error(error: str, description: str, status: int) -> JSONResponse:
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


async def _subject_denylisted(storage, subjects: tuple[tuple[str, str | None], ...]) -> bool:
    for kind, value in subjects:
        reason = await check_subject_denylisted(storage, kind, value or "")
        if reason is not None:
            logger.warning("social login blocked: %s is denylisted (reason=%s)", kind, reason)
            return True
    return False


def _state_matches(presented: str, expected: str) -> bool:
    """Constant-time compare for the callback's `state` CSRF token.

    Same non-ASCII trap as `routes/events.py::_bearer_matches` and
    `routes/token.py::_pkce_matches` (Task 3c-3): `hmac.compare_digest`
    raises `TypeError` instead of returning `False` when either `str`
    operand contains a non-ASCII character, and `state` is an
    attacker-controlled query parameter. Encode both operands to bytes
    (which `compare_digest` compares with no ASCII restriction) rather than
    comparing `str` directly. Query-string values are latin-1-decoded from
    the header line by Starlette's low-level query parsing before being
    re-decoded as UTF-8 text (mirroring form bodies / Basic-auth, per the
    Task 3c-3 report) — `.encode("utf-8")` is therefore the lossless
    round-trip here, unlike the raw-header case which uses latin-1.
    """
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


@router.get("/login/{provider}")
async def social_login(provider: str, request: Request):
    if provider not in ALL_PROVIDERS:
        # No route exists for an unknown provider in the Rust server (fixed
        # literal path table, not a wildcard) — a plain 404 is the closest
        # match here.
        raise HTTPException(status_code=404)

    if provider in STUB_PROVIDERS:
        # Rust parity stub (divergence 25): plain-text 503, no session touch.
        return PlainTextResponse(
            f"{DISPLAY_NAMES[provider]} login not yet implemented", status_code=503
        )

    config = request.app.state.config
    rc = resolve_provider_config(config, provider)
    if rc is None:
        return _error(
            "provider_not_configured", f"{DISPLAY_NAMES[provider]} login not configured", 400
        )

    state = secrets.token_urlsafe(32)
    request.session["csrf_token"] = state
    request.session["provider"] = provider
    # Drop any stale verifier from a previously-abandoned (possibly
    # different-provider) attempt in this same cookie session before
    # conditionally repopulating it below.
    request.session.pop("pkce_verifier", None)

    code_challenge: str | None = None
    if rc.pkce:
        verifier, code_challenge = generate_pkce_pair()
        request.session["pkce_verifier"] = verifier

    return RedirectResponse(build_authorize_url(rc, state, code_challenge), status_code=302)


def _fold_email(email: str) -> str:
    """The single normalization used on BOTH sides of an account-linking
    comparison: strip surrounding whitespace, then `casefold()`. Never
    `lower()` — `casefold` is the Unicode-correct case-insensitive form."""
    return email.strip().casefold()


async def _link_by_verified_email(
    config: Config, storage: Storage, userinfo: SocialUserInfo
) -> User | None:
    """The existing local user this social login may be linked to, or
    `None` to provision a fresh `provider:id` account as before
    (divergence 56).

    Linking is IMPLICIT — the matched row is reused exactly as it is: its
    username, role and password hash are untouched and no link record is
    written, so the only effect is which row the session points at. That
    makes a wrong "yes" here an account takeover, so this fails closed
    unless ALL FOUR of the following hold:

    1. `config.social_link_by_verified_email` is on (default OFF).
    2. The provider VERIFIED the address (`services/social.py` sets
       `email_verified` only where it enforced verification itself —
       Microsoft/Azure never do, so they never link).
    3. Exactly ONE local row folds to the same address. Zero matches means
       nothing to link; two or more are ambiguous and are refused rather
       than resolved by picking one. `storage.get_users_by_email` is a
       candidate prefilter whose case semantics belong to the database, so
       every candidate is re-checked here against `_fold_email` before it
       counts.
    4. The candidate is neither privileged nor disabled: not
       `role == "admin"`, not an address in `config.admin_emails` (already
       lowercased by its validator — an admin-by-email account is exactly
       the row an attacker who can assert an address at a provider would
       want), and `enabled` is True. The `enabled` check matters HERE
       specifically: `routes/login.py` is the only other place that
       enforces it and nothing downstream of `set_login` re-checks it, so
       without it a DISABLED account could be signed back in by whoever
       controls its address at a provider.
    """
    if not config.social_link_by_verified_email or not userinfo.email_verified:
        return None
    folded = _fold_email(userinfo.email)
    if not folded:
        return None
    candidates = [
        u for u in await storage.get_users_by_email(folded) if _fold_email(u.email) == folded
    ]
    if len(candidates) != 1:
        if candidates:
            logger.warning(
                "social login email %r matches %d local accounts; refusing to link",
                folded,
                len(candidates),
            )
        return None
    candidate = candidates[0]
    # Both normalizations are checked against `admin_emails`: `casefold()`
    # is the strictly-safer Unicode form, while `lower()` is exactly what
    # `routes/admin/guard.py` will apply to `session["email"]` (i.e. to
    # this row's address) when deciding whether the session is an admin —
    # a row that the guard would treat as admin must never be linkable,
    # even where the two normalizations disagree.
    lowered = candidate.email.strip().lower()
    if (
        candidate.role == "admin"
        or folded in config.admin_emails
        or lowered in config.admin_emails
        or not candidate.enabled
    ):
        logger.warning(
            "refusing to link social login to privileged or disabled account %r",
            candidate.username,
        )
        return None
    return candidate


@router.get("/callback/{provider}")
async def social_callback(provider: str, request: Request):
    params = request.query_params

    state = params.get("state")
    if not state:
        return _error("access_denied", "CSRF state parameter is required", 403)

    session_csrf = request.session.get("csrf_token")
    if session_csrf is None or not _state_matches(state, session_csrf):
        return _error("access_denied", "CSRF token mismatch", 403)

    session_provider = request.session.get("provider")
    if session_provider != provider:
        return _error("invalid_request", "Provider mismatch", 400)

    if provider not in OAUTH_PROVIDERS:
        return _error("invalid_request", "Unsupported provider", 400)

    config = request.app.state.config
    rc = resolve_provider_config(config, provider)
    if rc is None:
        return _error(
            "provider_not_configured", f"{DISPLAY_NAMES[provider]} login not configured", 400
        )

    code = params.get("code")
    if not code:
        return _error("invalid_request", "Authorization code is required", 400)

    pkce_verifier = request.session.get("pkce_verifier")
    if rc.pkce and not pkce_verifier:
        return _error("session_error", "PKCE verifier missing from session", 400)

    http_client = request.app.state.http_client
    try:
        access_token = await exchange_code(
            http_client, rc, code, pkce_verifier if rc.pkce else None
        )
    except ProviderError as exc:
        logger.warning(
            "social login code exchange failed for %s: %s",
            _log_field(DISPLAY_NAMES[provider]),
            _log_field(str(exc)),
        )
        return _error("token_exchange_failed", "Token exchange failed", 400)

    # Circuit breaker guards ONLY the userinfo fetch below — the token
    # exchange above always runs (Rust parity, research doc key_behaviors).
    breaker = request.app.state.social_breakers[provider]
    if not await breaker.allow():
        return _error(
            "provider_unavailable", f"{DISPLAY_NAMES[provider]} circuit breaker open", 400
        )

    try:
        userinfo = await fetch_userinfo(http_client, rc, access_token)
    except ProviderError as exc:
        await breaker.record_failure()
        logger.warning(
            "social login userinfo fetch failed for %s: %s",
            _log_field(DISPLAY_NAMES[provider]),
            _log_field(str(exc)),
        )
        return _error("provider_error", "User info unavailable", 400)
    await breaker.record_success()

    storage = request.app.state.storage
    username = f"{provider}:{userinfo.provider_user_id}"
    # Same subject denylist as password login, checked on the identity the
    # provider asserted before any account is looked up, linked or created.
    if await _subject_denylisted(storage, (("username", username), ("email", userinfo.email))):
        return _error("access_denied", "account is blocked", 403)
    user = await storage.get_user_by_username(username)
    if user is None:
        user = await _link_by_verified_email(config, storage, userinfo)
    is_new = user is None
    if user is None:
        # Placeholder password: an Argon2id hash of a random UUIDv4, never
        # logged or returned — social users authenticate solely via the
        # provider, this hash just satisfies the User model's required
        # field and keeps the row unusable for password login (Rust
        # parity, research doc storage_methods).
        password_hash = await hash_password_async(uuid.uuid4().hex)
        user = User(
            id=uuid.uuid4().hex,
            username=username,
            password_hash=password_hash,
            email=userinfo.email,
            email_verified=userinfo.email_verified,
            role="user",
        )
    # Same standing rules as password login, applied to existing, linked AND
    # candidate (first sign-in) users — before anything is saved or signed:
    # disabled or denylisted accounts get neither a row nor a session. The
    # lookup is strict, so a storage error fails the request closed.
    if await ensure_user_active(storage, user) is None:
        return _error("access_denied", "account is not permitted to sign in", 403)
    if is_new:
        await storage.save_user(user)
    elif await _subject_denylisted(storage, (("user_id", user.id),)):
        # Linked/existing local account: also check its own id.
        return _error("access_denied", "account is blocked", 403)

    # Read before set_login() clears the session (mirrors routes/login.py).
    return_to_data = dict(request.session)
    # `amr=["fed"]`: the user was authenticated by an external identity
    # provider, not by a password presented here (OIDC Core §2 / RFC 8176).
    set_login(
        request,
        user,
        acr=config.default_acr,
        amr=["fed"],
    )

    target = fresh_return_to(return_to_data, "/profile", now=clock.time())
    return RedirectResponse(target, status_code=302)
