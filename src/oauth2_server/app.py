"""FastAPI application factory."""

from __future__ import annotations

import os
import secrets
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.sessions import SessionMiddleware

from oauth2_server.bootstrap import seed_admin_user, warn_tls_clients_without_subject_dn
from oauth2_server.config import Config
from oauth2_server import clock, conformance_sut
from oauth2_server.conformance import ConformanceError, apply_seed, seed_from_env
from oauth2_server.conformance_mtls import mtls_config_from_env, start_mtls_proxy
from oauth2_server.keys import seed_keyset
from oauth2_server.middleware import (
    apply_security_headers,
    DenylistGuard,
    FrontDoorGuard,
    MetricsMiddleware,
    security_csp_for_path,
)
from oauth2_server.middleware_ratelimit import RateLimitMiddleware, ResilienceMiddleware
from oauth2_server.routes.admin import admin_router
from oauth2_server.routes.admin._util import UnsupportedMediaTypeError
from oauth2_server.routes.admin.guard import AdminAuthError
from oauth2_server.routes.authorize import router as authorize_router
from oauth2_server.routes.device import router as device_router
from oauth2_server.routes.events import router as events_router
from oauth2_server.routes.introspect import router as introspect_router
from oauth2_server.routes.login import router as login_router
from oauth2_server.routes.logout import router as logout_router
from oauth2_server.routes.par import router as par_router
from oauth2_server.routes.register import router as register_router
from oauth2_server.routes.social import router as social_router
from oauth2_server.routes.system import router as system_router
from oauth2_server.routes.token import router as token_router
from oauth2_server.routes.wellknown import router as wellknown_router
from oauth2_server.security import derive_session_key
from oauth2_server.services.client_assertion import JtiReplayGuard
from oauth2_server.services.device_poll import DevicePollTracker
from oauth2_server.services.dpop import DpopReplayStore
from oauth2_server.services.dpop_nonce import DpopNonceIssuer, decode_dpop_nonce_secret
from oauth2_server.services.events import RecentEventsStore
from oauth2_server.services.events_bus import IdempotencyStore, build_event_bus
from oauth2_server.services.jwks_cache import JwksCache
from oauth2_server.services.limiter import TokenBucketLimiter
from oauth2_server.services.metrics import Metrics
from oauth2_server.services.consent import ConsentStore
from oauth2_server.services.par import ParStore
from oauth2_server.services.ratelimit import FixedWindowLimiter
from oauth2_server.services.resilience import CircuitBreaker, ConcurrencyLimiter
from oauth2_server.services.social import OAUTH_PROVIDERS, SocialCircuitBreaker
from oauth2_server.storage.base import Storage
from oauth2_server.storage.factory import create_storage
from oauth2_server.telemetry import instrument_app, setup_tracing


def create_app(
    config: Config,
    storage: Storage,
    *,
    lifespan: Callable[[FastAPI], AbstractAsyncContextManager[Any]] | None = None,
) -> FastAPI:
    app = FastAPI(default_response_class=JSONResponse, lifespan=lifespan)
    app.state.config = config
    app.state.conformance_mtls_proxy_token = None
    app.state.conformance_mtls_base_url = None
    app.state.storage = storage
    # Server key for unsealing HMAC client-secret key material (clients.
    # client_secret_key); derived from `jwt_secret`, so rotating it requires
    # re-issuing HMAC clients' secrets — see docs/credential-cutover.md.
    if storage is not None:  # some tests build the app shell without storage
        storage.configure_secret_key(config.jwt_secret)
    app.state.events = RecentEventsStore()
    # Dedicated CollectorRegistry per app instance (services/metrics.py) —
    # never the prometheus_client global default — so tests building
    # multiple apps never collide re-registering the same family names.
    # bootstrap_seed() touches the parity-only labeled families so a cold
    # scrape (before any traffic) still carries their TYPE/HELP + a
    # zero-valued series (Rust parity, research-events-observability.md).
    app.state.metrics = Metrics()
    app.state.metrics.bootstrap_seed()
    app.state.par_store = ParStore()
    app.state.consent_store = ConsentStore()
    # Conformance mode only: username -> client_ids whose consent is implicit
    # (the seed's `auto_approve_clients`). Empty — and so inert — otherwise.
    app.state.consent_auto_approve = {}
    app.state.login_limiter = FixedWindowLimiter(
        config.login_rate_limit_attempts, config.login_rate_limit_window_secs
    )
    # Rate limiting (services/limiter.py) + resilience (services/
    # resilience.py) state — always constructed (cheap, no background
    # tasks/threads) even when the corresponding middleware below isn't
    # mounted, so e.g. tests can manipulate `app.state.circuit_breaker`
    # directly without needing `resilience_enabled=True`. The global per-IP
    # limiter and the two resilience objects are read by
    # `middleware_ratelimit.py`'s `RateLimitMiddleware`/
    # `ResilienceMiddleware`; `invalid_client_limiter` is read directly by
    # `routes/token.py` (RFC 9700 §2.5 penalty bucket, independent of
    # `rate_limit_enabled` — active by default, `None` only when explicitly
    # disabled via `rate_limit_invalid_client_max_requests=0`).
    app.state.rate_limiter = TokenBucketLimiter(
        config.rate_limit_max_requests, config.rate_limit_window_secs
    )
    app.state.invalid_client_limiter = (
        TokenBucketLimiter(
            config.rate_limit_invalid_client_max_requests, config.rate_limit_window_secs
        )
        if config.rate_limit_invalid_client_max_requests > 0
        else None
    )
    app.state.circuit_breaker = CircuitBreaker(
        config.resilience_cb_failure_threshold,
        config.resilience_cb_success_threshold,
        config.resilience_cb_open_secs,
        config.resilience_cb_half_open_max_probes,
    )
    app.state.concurrency_limiter = ConcurrencyLimiter(config.resilience_max_concurrent)
    # One SocialCircuitBreaker per social-login OAuth provider (services/
    # social.py), guarding only each provider's userinfo fetch. Per-app-
    # instance (not module-global) so tests never leak breaker state across
    # apps/test cases, matching the pattern above.
    app.state.social_breakers = {provider: SocialCircuitBreaker() for provider in OAUTH_PROVIDERS}
    # Event bus (services/events_bus.py) — `None` when `events_enabled` is
    # False, matching Rust's "no EventActor registered" state (`app.state.
    # event_bus is None` is what `routes/events.py` and every emit call site
    # check to no-op). `event_idempotency` is cheap to construct
    # unconditionally (no background task) even though it's only ever read
    # from `POST /events/ingest`, which itself short-circuits before
    # touching it whenever the bus is absent.
    app.state.event_bus = (
        build_event_bus(config, app.state.events) if config.events_enabled else None
    )
    app.state.event_idempotency = IdempotencyStore()
    app.state.keyset = seed_keyset(config)
    # RFC 9449 DPoP: a single shared replay store + nonce issuer per app
    # instance, read directly by routes/token.py (and later introspect).
    # Unlike the Rust `Option<web::Data<...>>` handlers (research-dpop.md
    # gotcha: silently falls back to a fresh throwaway store per request when
    # app_data is missing, disabling replay protection with no error), this
    # state is mandatory — there is no fallback path, so a missing
    # `app.state.dpop_replay`/`dpop_nonce_issuer` is a hard `AttributeError`
    # rather than a silent security downgrade (divergence 14).
    app.state.dpop_replay = DpopReplayStore()
    # RFC 8628 §3.5: one shared, single-process poll-interval tracker per app
    # instance (services/device_poll.py) — enforces `slow_down` on the
    # device_code grant branch of routes/token.py (divergence 35: the Rust
    # server never implements slow_down, so there's no parity constraint
    # here). Same single-process caveat as `dpop_replay` above.
    app.state.device_poll = DevicePollTracker()
    # RFC 7523 §3: one shared client-assertion replay guard per app instance,
    # so every endpoint that accepts `client_secret_jwt`/`private_key_jwt`
    # sees the same `(client_id, jti)` history.
    app.state.jti_guard = JtiReplayGuard()
    app.state.dpop_nonce_issuer = DpopNonceIssuer(
        decode_dpop_nonce_secret(config.dpop_nonce_secret), config.dpop_nonce_lifetime_secs
    )
    # Shared client for outbound OIDC back-channel logout POSTs
    # (routes/logout.py). Tests swap this for an `httpx.MockTransport`-backed
    # client to capture/assert the dispatched request without real network
    # I/O. Not closed here — `create_app` has no lifespan of its own in the
    # test path, so it's `build()`'s lifespan that owns closing it.
    app.state.http_client = httpx.AsyncClient(timeout=10)
    # RFC 7523 §3 `private_key_jwt`: shared TTL cache for clients registered
    # with a `jwks_uri`, fetching through the same outbound client above.
    app.state.jwks_cache = JwksCache(app.state.http_client)

    # FastAPI dependencies (e.g. require_admin, see routes/admin/guard.py)
    # can't short-circuit a request by returning a Response directly, so the
    # guard raises AdminAuthError carrying a prebuilt Response; this handler
    # unwraps it back into the real HTTP response.
    @app.exception_handler(AdminAuthError)
    async def _admin_auth_error_handler(request: Request, exc: AdminAuthError):
        return exc.response

    @app.exception_handler(UnsupportedMediaTypeError)
    async def _unsupported_media_type_handler(request: Request, exc: UnsupportedMediaTypeError):
        return JSONResponse(
            {
                "error": "invalid_request",
                "error_description": "Content-Type must be application/json",
            },
            status_code=415,
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        # Browser-facing headers apply to every response, including error
        # paths and session/login pages. Route-specific values (e.g. the
        # cacheable JWKS/discovery documents, or authorize_response's tighter
        # CSP) are preserved. The CSP is chosen per path so OIDC pages with
        # inline scripts/iframes keep working.
        cfg: Config = request.app.state.config
        hsts = None
        if cfg.issuer.startswith("https://") and not cfg.allow_insecure_defaults:
            hsts = f"max-age={cfg.hsts_max_age_secs}"
            if cfg.hsts_include_subdomains:
                hsts += "; includeSubDomains"
        apply_security_headers(
            response.headers,
            csp=security_csp_for_path(request.url.path),
            hsts=hsts,
            allow_framing=request.url.path == "/oauth/check_session",
        )
        return response

    if config.allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=config.allowed_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=["DPoP-Nonce"],  # RFC 9449 §8: browser challenge and retry
        )

    app.add_middleware(
        SessionMiddleware,
        secret_key=derive_session_key(config.jwt_secret),
        session_cookie="oauth2_session",
        same_site="lax",
        https_only=not config.allow_insecure_defaults,
        max_age=config.session_max_age_secs,
    )

    # Registered after Session (so it wraps it), and BEFORE DenylistGuard
    # below (so DenylistGuard wraps IT) — only when enabled. This makes
    # DenylistGuard the outer layer relative to rate limiting, matching
    # Rust's `... -> DenylistGuard -> RateLimit -> Session -> ...` order: a
    # denylisted IP's request is rejected by DenylistGuard before it ever
    # reaches RateLimitMiddleware, so denylisted callers never consume
    # rate-limit quota. See middleware_ratelimit.py's module docstring for
    # the full ordering rationale (including where ResilienceMiddleware and
    # the pre-existing MetricsMiddleware fit).
    if config.rate_limit_enabled:
        app.add_middleware(RateLimitMiddleware)

    # Registered after security_headers/CORS/Session/RateLimit so it becomes
    # the outermost of those (Starlette runs the most-recently-
    # `add_middleware`d layer first) — every HTTP request, for every route
    # below, passes through DenylistGuard before session/CORS/security-header
    # handling, rate limiting, or routing. See middleware.py for behavior.
    app.add_middleware(DenylistGuard)

    # Registered after DenylistGuard (so it wraps it) but before
    # MetricsMiddleware below — only when enabled. Matches Rust's
    # `... -> Resilience -> DenylistGuard -> ...` order: resilience's 503
    # fast-fail (circuit open / at capacity) is the cheapest possible path,
    # firing even for requests that would otherwise be denylisted.
    if config.resilience_enabled:
        app.add_middleware(ResilienceMiddleware)

    # Optional Azure Front Door lock: reject requests lacking our profile's
    # X-Azure-FDID (except /health, /ready). Sits inside MetricsMiddleware so
    # rejections are still counted.
    if config.required_front_door_id:
        app.add_middleware(FrontDoorGuard, required_id=config.required_front_door_id)

    # Registered LAST of all — becomes the true outermost layer, wrapping
    # even DenylistGuard/RateLimit/Resilience, so it counts every
    # request/response that reaches this ASGI app, including ones
    # DenylistGuard short-circuits and scrapes of /metrics itself (Rust
    # MetricsMiddleware parity; see middleware.py's MetricsMiddleware
    # docstring for the full ordering rationale).
    app.add_middleware(MetricsMiddleware)

    app.include_router(token_router, prefix="/oauth")
    app.include_router(introspect_router, prefix="/oauth")
    app.include_router(authorize_router, prefix="/oauth")
    app.include_router(device_router, prefix="/oauth")
    app.include_router(logout_router, prefix="/oauth")
    app.include_router(par_router, prefix="/oauth")
    app.include_router(login_router, prefix="/auth")
    app.include_router(social_router, prefix="/auth")
    app.include_router(register_router, prefix="/connect")
    app.include_router(wellknown_router)
    app.include_router(admin_router)
    app.include_router(system_router)
    app.include_router(events_router, prefix="/events")

    return app


def build() -> FastAPI:
    """Factory entry point for `uvicorn --factory` / `granian --interface asgi`.

    Builds `Config` from `OAUTH2_*` env vars, constructs the storage backend
    selected by `config.database_url` via `create_storage` (storage/
    factory.py), and runs migrations on startup via a lifespan handler
    (required so each worker process — spawned independently by uvicorn's
    `workers=` option — applies migrations, though the runner is idempotent/
    backfill-only after the first).

    Conformance test mode (`OAUTH2_CONFORMANCE_MODE=1` + `OAUTH2_CONFORMANCE_SEED`)
    is resolved here too: fail closed before any storage is opened, apply the
    seed in the lifespan before `seed_admin_user` would run (the seed replaces
    the default admin), and report the applied seed via `/ready`.
    """
    config = Config()
    # Conformance mode is resolved first so a production-looking environment
    # or an invalid seed aborts startup before any storage is opened. The
    # seeded issuer is authoritative for `iss` and discovery.
    conformance_seed = seed_from_env(os.environ, config)
    conformance_mtls = None
    proxy_token = None
    if conformance_seed is not None:
        conformance_mtls = mtls_config_from_env(os.environ, conformance_seed)
        if conformance_mtls is not None:
            proxy_token = secrets.token_hex(32)
        config.issuer = conformance_seed.issuer
        # The contract's example issuer is plain http://localhost:8080, and a
        # `Secure` session cookie is never sent back over http, so the test
        # login could not work. This flag only drops `Secure` from the session
        # cookie (its sole use); an https:// seeded issuer keeps it.
        if conformance_seed.issuer.startswith("http://"):
            config.allow_insecure_defaults = True
    config.validate_for_production()
    # Before create_app: global httpx/pymongo instrumentation must precede client creation.
    tracing = setup_tracing()
    storage = create_storage(config)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        await storage.init()
        if conformance_seed is not None:
            # Process-local conformance state starts clean on every (re)start
            # (contract 7.4): the test clock offset and the DPoP nonce toggle.
            clock.reset()
            app.state.dpop_nonce_issuer.require_all = False
            # The seed replaces the default admin: only seeded identities
            # exist. Any failure aborts startup, so the server never serves
            # (or reports ready) with a partially applied seed.
            applied = await apply_seed(
                conformance_seed, storage, app.state.keyset, seal_master=config.jwt_secret
            )
            # Conformance mode must advertise and sign id_tokens with the
            # auto-provisioned RS256 key, but an explicit operator choice wins.
            if (
                "OAUTH2_ID_TOKEN_ALG" not in os.environ
                and app.state.keyset is not None
                and app.state.keyset.current_for_alg("RS256") is not None
            ):
                config.id_token_alg = "RS256"
            app.state.conformance = applied.readiness(app.state.keyset)
            app.state.consent_auto_approve = {
                u.username: frozenset(u.auto_approve_clients or []) for u in conformance_seed.users
            }
        else:
            await seed_admin_user(storage, config)
        await warn_tls_clients_without_subject_dn(storage)
        mtls_proxy = None
        try:
            if conformance_mtls is not None:
                if not proxy_token:
                    raise ConformanceError("Conformance mTLS requires a proxy token")
                mtls_proxy = await start_mtls_proxy(
                    conformance_mtls,
                    upstream_url=f"http://127.0.0.1:{config.port}",
                    proxy_token=proxy_token,
                )
            yield
        finally:
            if mtls_proxy is not None:
                await mtls_proxy.aclose()
            await app.state.http_client.aclose()

    app = create_app(config, storage, lifespan=lifespan)
    if conformance_seed is not None:
        if conformance_mtls is not None:
            app.state.conformance_mtls_proxy_token = proxy_token
            app.state.conformance_mtls_base_url = conformance_mtls.base_url
        # SUT interface v2 (/conformance/*): never mounted outside the mode.
        app.include_router(conformance_sut.router)
    if tracing:
        instrument_app(app)
    return app
