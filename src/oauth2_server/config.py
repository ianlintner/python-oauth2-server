"""Runtime configuration, sourced from `OAUTH2_*` environment variables.

Mirrors `crates/oauth2-config/src/lib.rs::ServerConfig`.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


def _is_exact_origin(value: str) -> bool:
    """True only for an absolute http(s) origin (scheme://host[:port])."""
    if "*" in value or any(c.isspace() for c in value):
        return False
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        return False
    return True


_INSECURE_JWT_SECRETS = {"secret", "changeme", "your-256-bit-secret", "jwt_secret"}


class Config(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="OAUTH2_", populate_by_name=True, hide_input_in_errors=True
    )

    database_url: str = "sqlite+aiosqlite://"
    jwt_secret: str
    issuer: str = Field(default="http://localhost:8080", validation_alias="OAUTH2_PUBLIC_URL")
    allowed_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)
    access_tokens_opaque: bool = False
    dynamic_registration_enabled: bool = False
    # RFC 7591 §3 intake policy for `POST /connect/register`. Registration is
    # fail-closed: with the endpoint enabled, a caller must present the
    # configured initial access token as a Bearer credential, unless the
    # operator has explicitly opted in to anonymous registration. A token
    # holder may also register the non-self-service grant types; anonymous
    # callers are limited to `services/clients.py::SELF_REGISTRABLE_GRANT_TYPES`.
    dynamic_registration_initial_access_token: str | None = None
    dynamic_registration_anonymous: bool = False
    # Scope values a registering client may request. Empty means "no scope
    # may be requested", never "any scope".
    self_registration_scopes: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["openid", "profile", "email", "offline_access", "read"]
    )
    access_token_ttl_secs: int = 3600
    refresh_token_ttl_secs: int = 86400
    authorization_code_ttl_secs: int = 600
    allow_insecure_defaults: bool = False
    # HSTS is opt-in per deployment: `includeSubDomains` affects every sibling
    # subdomain of the issuer, which only the operator can decide. Default is
    # a host-only max-age header on https issuers; set the explicit subdomain
    # flag only when all subdomains are known to be https-ready.
    hsts_include_subdomains: bool = False
    hsts_max_age_secs: int = 31536000
    # Lifetime of the signed session cookie (signature age and `Max-Age`).
    session_max_age_secs: int = Field(default=28800, gt=0)
    host: str = "0.0.0.0"
    port: int = 8080
    max_connections: Annotated[int, Field(validation_alias="OAUTH2_DATABASE_MAX_CONNECTIONS")] = 10
    seed_username: str = "admin"
    seed_password: str | None = None
    seed_email: str = "admin@example.com"
    admin_client_ids: Annotated[list[str], NoDecode] = Field(default_factory=list)
    admin_emails: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Token-exchange entitlements: entries of `caller_client_id->subject_client_id`.
    # Empty (default): a client may only exchange tokens issued to itself.
    token_exchange_allowed_pairs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Client IDs that skip the user-consent step (first-party clients). Empty
    # by default: every client needs a recorded user approval. Each entry
    # lets that client obtain codes for any user without a consent prompt, so
    # list only clients the operator fully controls.
    consent_trusted_client_ids: Annotated[list[str], NoDecode] = Field(default_factory=list)
    id_token_private_key_pem: str | None = None
    id_token_kid: str | None = None
    # Resolved by `_default_id_token_alg` below when left unset: "RS256"
    # when `id_token_private_key_pem` is configured, else "HS256". Setting
    # `OAUTH2_ID_TOKEN_ALG` explicitly always wins over that default.
    id_token_alg: str | None = None
    key_rotation_grace_hours: int = 24
    # Login rate limiting (services/ratelimit.py::FixedWindowLimiter), keyed
    # per-IP and per-username. Mirrors the Rust `LoginRateLimiter` default of
    # 10 attempts / 15 minutes (900s).
    login_rate_limit_attempts: int = 10
    login_rate_limit_window_secs: int = 900
    # Stateless DPoP nonce issuer (services/dpop_nonce.py::DpopNonceIssuer).
    # Secret decoding order (base64url-no-pad -> std base64 -> hex-when-64-
    # chars, else a random per-process fallback) lives in
    # `decode_dpop_nonce_secret`, not here — this field just carries the raw
    # env string through.
    dpop_nonce_secret: str | None = None
    dpop_nonce_lifetime_secs: int = 300
    # RFC 9396 §18.2 `authorization_details_types_supported` discovery value,
    # and the allowlist `services/rar.py::validate_authorization_details`
    # enforces. The Rust server advertises a hardcoded `["openid"]` but never
    # actually enforces it (research-rar-token-exchange.md gotchas, backlog
    # gap #20) — the Python port makes this config-driven and enforced.
    rar_types_supported: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["openid"])
    # RFC 8707: server-wide allow-list of resource indicators, applied to every
    # client without its own `resources` list. Empty (default) = unrestricted.
    resource_allow_list: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # RFC 9470 step-up: the Authentication Context Class References this
    # server can attest to. `[0]` is what a successful login stamps on the
    # session (`sessions.set_login`), and `GET /oauth/authorize` satisfies an
    # `acr_values` request iff the session's stamped value is one of the
    # requested ones. Rust hardcodes the bronze URN; divergence 42 makes it
    # config-driven (comma-separated env, like `rar_types_supported`) so a
    # deployment that really does run a stronger authenticator can say so.
    acr_values_supported: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["urn:mace:incommon:iap:bronze"]
    )
    # Rate limiting (services/limiter.py::TokenBucketLimiter) +
    # resilience (services/resilience.py, middleware_ratelimit.py) — ported
    # from `oauth2-ratelimit`/`oauth2-resilience` (research doc
    # research-ratelimit-resilience.md `config_keys`). Both master switches
    # default to False (Rust parity: `rate_limit.enabled`/`resilience.
    # enabled` are both off out of the box); `rate_limit_invalid_client_max_
    # requests` is independent of `rate_limit_enabled` and defaults ON (5),
    # matching Rust's always-active invalid_client penalty bucket.
    rate_limit_enabled: bool = False
    rate_limit_max_requests: int = 100
    rate_limit_window_secs: int = 60
    rate_limit_invalid_client_max_requests: int = 5
    # Shared by the global rate-limit middleware's IP-extraction (honor
    # `X-Forwarded-For` only when set) — env name matches Rust's
    # `server.trust_proxy_headers` (`OAUTH2_SERVER_TRUST_PROXY_HEADERS`),
    # not the `OAUTH2_RATE_LIMIT_*`-prefixed sibling fields above, since
    # Rust scopes this under `[server]`, not `[rate_limit]`.
    trust_proxy_headers: Annotated[
        bool, Field(validation_alias="OAUTH2_SERVER_TRUST_PROXY_HEADERS")
    ] = False
    # Peer allow-list for the proxy-supplied mTLS certificate headers
    # (`services/mtls.py::mtls_headers`), env `OAUTH2_TRUSTED_PROXY_CIDRS`
    # (comma-separated CIDRs). Empty (default) = no allow-list: with
    # `trust_proxy_headers` on, the headers are honored from any peer. When
    # non-empty, they are honored only from a TCP peer inside one of the ranges.
    trusted_proxy_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Env `OAUTH2_REQUIRED_FRONT_DOOR_ID`. When set, requests (except /health,
    # /ready) must carry a matching `X-Azure-FDID` header or get 403.
    required_front_door_id: str | None = None
    resilience_enabled: bool = False
    resilience_max_concurrent: int = 1000
    resilience_cb_failure_threshold: int = 5
    resilience_cb_success_threshold: int = 2
    resilience_cb_open_secs: int = 30
    resilience_cb_half_open_max_probes: int = 3
    # Event bus (services/events_bus.py) — ported from `crates/oauth2-events`
    # (research-events-observability.md `config_keys`). Enabled by default
    # (Rust parity: `OAUTH2_EVENTS_ENABLED` defaults true); `events_backend`
    # only recognizes `console`/`in_memory`/`both` in this port — the
    # feature-gated Redis Streams/Kafka/RabbitMQ backends are out of scope
    # (see `services/events_bus.py`'s module docstring). `events_ingest_
    # bearer_token` unset + `events_public_ingest` False means `POST
    # /events/ingest` fails CLOSED with 503 `event_ingest_auth_not_configured`
    # rather than ever accepting an unauthenticated request.
    events_enabled: bool = True
    events_public_ingest: bool = False
    events_ingest_bearer_token: str | None = None
    events_backend: str = "in_memory"
    events_filter_mode: str = "allow_all"
    events_types: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Social login (routes/social.py, services/social.py) — ported from
    # `oauth2-social-login`/`oauth2-config::SocialConfig` (research doc
    # research-social-login.md `config_keys`). A provider is "configured"
    # (Rust: `enabled`) iff BOTH `_client_id` and `_client_secret` are set;
    # Rust's config-file `enabled` bool is never actually checked by any
    # handler (decorative) and has no analogue in this env-var-only
    # `Config`, so it's intentionally not ported. `*_redirect_uri` falls
    # back to an issuer-based default (`services/social.py::resolve_
    # provider_config`) rather than Rust's hardcoded `localhost:8080`.
    # Azure has its own optional client_id/secret/redirect_uri but falls
    # back whole-hog to the Microsoft credentials when unset (Rust parity:
    # `config.azure.or(config.microsoft)`), always using ITS OWN
    # `azure_tenant_id` either way. Okta/Auth0 stay 503 stubs (divergence
    # 25) — their client_id/secret/redirect_uri fields are accepted for
    # forward-compat but never read by any handler.
    # Divergence 56 (opt-in, default OFF): when True, a social callback
    # whose provider-VERIFIED email folds to exactly one existing local
    # user reuses that row instead of provisioning a `provider:id`
    # account. Off by default because a wrong "yes" here is an account
    # takeover — see `routes/social.py`'s linking branch for the four
    # conditions that must ALL hold, and README's "Security note:
    # admin-by-email and social login".
    social_link_by_verified_email: bool = False
    # RFC 8705 §5: optional separate base URL (e.g. `https://mtls.auth.example`)
    # where a TLS-terminating proxy demands client certificates. When set AND
    # `trust_proxy_headers` is on, discovery advertises `mtls_endpoint_aliases`
    # under it (divergence 61). Unset = no aliases (mTLS clients use the
    # ordinary endpoints, as before).
    mtls_endpoint_base_url: str | None = None
    google_client_id: str | None = None
    google_client_secret: str | None = None
    google_redirect_uri: str | None = None
    # Per-provider endpoint overrides (contract §4.1 / §7.10, TS T-06 #66).
    # When unset, services/social.py uses its historic provider URLs. When set,
    # each is an absolute http(s) URL; http is accepted ONLY for loopback hosts
    # and only in conformance mode or a non-production `OAUTH2_ENV`
    # (`test`, `development`, `dev`, `local`) (see the validator below).
    google_auth_url: str | None = None
    google_token_url: str | None = None
    google_userinfo_url: str | None = None
    microsoft_client_id: str | None = None
    microsoft_client_secret: str | None = None
    microsoft_redirect_uri: str | None = None
    microsoft_tenant_id: str = "common"
    microsoft_auth_url: str | None = None
    microsoft_token_url: str | None = None
    microsoft_userinfo_url: str | None = None
    github_client_id: str | None = None
    github_client_secret: str | None = None
    github_redirect_uri: str | None = None
    github_auth_url: str | None = None
    github_token_url: str | None = None
    github_userinfo_url: str | None = None
    azure_client_id: str | None = None
    azure_client_secret: str | None = None
    azure_redirect_uri: str | None = None
    azure_tenant_id: str = "common"
    azure_auth_url: str | None = None
    azure_token_url: str | None = None
    azure_userinfo_url: str | None = None
    okta_client_id: str | None = None
    okta_client_secret: str | None = None
    okta_redirect_uri: str | None = None
    auth0_client_id: str | None = None
    auth0_client_secret: str | None = None
    auth0_redirect_uri: str | None = None

    @field_validator("events_types", mode="before")
    @classmethod
    def _split_events_types(cls, v: object) -> object:
        if isinstance(v, str):
            return [t.strip() for t in v.split(",") if t.strip()]
        return v

    @field_validator("trusted_proxy_cidrs", mode="before")
    @classmethod
    def _split_trusted_proxy_cidrs(cls, v: object) -> object:
        if isinstance(v, str):
            v = v.split(",")
        if isinstance(v, list):
            cidrs = [str(c).strip() for c in v if str(c).strip()]
            for cidr in cidrs:
                # Fail at startup on a typo rather than silently trusting
                # (or distrusting) the wrong range.
                ipaddress.ip_network(cidr, strict=False)
            return cidrs
        return v

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _validate_allowed_origins(cls, v: object) -> object:
        """Accept only concrete http(s) origins, never wildcards or patterns.

        `CORSMiddleware` is configured with `allow_credentials=True`, so an
        accepted `*` (or a partially wild host) would echo any caller's
        Origin with credential permission. Reject malformed entries here so
        a deployment typo fails at startup, not silently at request time.
        """
        raw = [t.strip() for t in v.split(",") if t.strip()] if isinstance(v, str) else v
        if not isinstance(raw, list):
            return v
        for origin in raw:
            if not isinstance(origin, str) or not _is_exact_origin(origin):
                raise ValueError(
                    f"allowed_origins entry is not an exact http(s) origin: {origin!r}"
                )
        return raw

    @field_validator("dpop_nonce_lifetime_secs")
    @classmethod
    def _clamp_dpop_nonce_lifetime(cls, v: int) -> int:
        # Rust parity (dpop_nonce.rs): a non-positive lifetime would make
        # every nonce bucket-id computation divide-by-zero or produce a
        # degenerate always-current window, so it's clamped to >= 1 rather
        # than rejected outright.
        return max(1, v)

    @field_validator("self_registration_scopes", mode="before")
    @classmethod
    def _split_self_registration_scopes(cls, v: object) -> object:
        if isinstance(v, str):
            return [t for t in v.replace(",", " ").split() if t]
        return v

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    @field_validator("resource_allow_list", mode="before")
    @classmethod
    def _split_resource_allow_list(cls, v: object) -> object:
        if isinstance(v, str):
            return [r.strip() for r in v.split(",") if r.strip()]
        return v

    @field_validator("rar_types_supported", mode="before")
    @classmethod
    def _split_rar_types(cls, v: object) -> object:
        if isinstance(v, str):
            return [t.strip() for t in v.split(",") if t.strip()]
        return v

    @property
    def default_acr(self) -> str | None:
        """The `acr` a successful login stamps on the session — the first
        supported value, or `None` when the list was configured empty (in
        which case every `acr_values` request is unsatisfiable rather than an
        IndexError)."""
        return self.acr_values_supported[0] if self.acr_values_supported else None

    @field_validator("acr_values_supported", mode="before")
    @classmethod
    def _split_acr_values(cls, v: object) -> object:
        if isinstance(v, str):
            return [a.strip() for a in v.split(",") if a.strip()]
        return v

    @field_validator("consent_trusted_client_ids", mode="before")
    @classmethod
    def _split_consent_trusted_client_ids(cls, v: object) -> object:
        if isinstance(v, str):
            return [client_id.strip() for client_id in v.split(",") if client_id.strip()]
        return v

    @field_validator("admin_client_ids", mode="before")
    @classmethod
    def _split_admin_client_ids(cls, v: object) -> object:
        if isinstance(v, str):
            return [client_id.strip() for client_id in v.split(",") if client_id.strip()]
        return v

    @field_validator("token_exchange_allowed_pairs", mode="before")
    @classmethod
    def _split_token_exchange_allowed_pairs(cls, v: object) -> object:
        if isinstance(v, str):
            return [pair.strip() for pair in v.split(",") if pair.strip()]
        return v

    @field_validator("admin_emails", mode="before")
    @classmethod
    def _split_admin_emails(cls, v: object) -> object:
        # Case-insensitive allowlist: lowercase both str (env, comma-split)
        # and list (e.g. test config_overrides) inputs alike.
        if isinstance(v, str):
            v = v.split(",")
        if isinstance(v, list):
            return [str(email).strip().lower() for email in v if str(email).strip()]
        return v

    @field_validator("id_token_private_key_pem", mode="before")
    @classmethod
    def _unescape_pem_newlines(cls, v: object) -> object:
        # A PEM passed as a single-line env var typically carries literal
        # "\n" two-character sequences instead of real newlines — replace
        # them so `cryptography`/PyJWT see a well-formed multi-line PEM.
        if isinstance(v, str):
            return v.replace("\\n", "\n")
        return v

    @field_validator("id_token_alg", mode="before")
    @classmethod
    def _normalize_id_token_alg(cls, v: object) -> object:
        # Rust compares OidcConfig.id_token_alg case-insensitively; normalize
        # to upper-case here so every `== "RS256"` check downstream doesn't
        # have to re-derive that (an operator-set `OAUTH2_ID_TOKEN_ALG=rs256`
        # must behave identically to `RS256`).
        if isinstance(v, str):
            return v.upper()
        return v

    @model_validator(mode="after")
    def _default_id_token_alg(self) -> Config:
        if self.id_token_alg is None:
            self.id_token_alg = "RS256" if self.id_token_private_key_pem else "HS256"
        return self

    @model_validator(mode="after")
    def _validate_social_endpoint_urls(self) -> Config:
        """Social-provider endpoint overrides are a sensitive config surface.

        Every override must be an absolute http(s) URL without credentials,
        query or fragment. `http` is accepted only for loopback hosts and only
        in conformance mode (`OAUTH2_CONFORMANCE_MODE=1`) or a non-production
        `OAUTH2_ENV` (`test`, `development`, `dev`, `local`), so the mock IdP works while
        production can never be pointed at a plaintext or internal endpoint.
        """
        insecure_ok = self.social_endpoints_allow_insecure
        for name in (
            "google",
            "microsoft",
            "github",
            "azure",
        ):
            for suffix in ("auth_url", "token_url", "userinfo_url"):
                field = f"{name}_{suffix}"
                value = getattr(self, field)
                if value is None:
                    continue
                try:
                    parts = urlsplit(value)
                except ValueError as exc:
                    raise ValueError(f"{field} must be an absolute http(s) URL") from exc
                if parts.scheme not in ("http", "https") or not parts.hostname:
                    raise ValueError(f"{field} must be an absolute http(s) URL")
                if parts.username is not None or parts.password is not None:
                    raise ValueError(f"{field} must not carry credentials")
                if parts.query or parts.fragment:
                    raise ValueError(f"{field} must not carry a query or fragment")
                if parts.scheme == "http" and not (
                    insecure_ok and parts.hostname in ("localhost", "127.0.0.1", "::1", "[::1]")
                ):
                    raise ValueError(
                        f"{field} must use https (loopback http is allowed only "
                        "in conformance mode or test environment)"
                    )
        return self

    @property
    def social_endpoints_allow_insecure(self) -> bool:
        """Whether loopback/http social-provider overrides may be used.

        Derived from the process environment because conformance mode is
        resolved after `Config()` in `app.build()`; both switches are explicit
        operator/test-harness choices, never production defaults.
        """
        if os.environ.get("OAUTH2_CONFORMANCE_MODE", "").strip() == "1":
            return True
        environment = os.environ.get("OAUTH2_ENV", "").strip().lower()
        return environment in ("test", "development", "dev", "local")

    def validate_for_production(self) -> None:
        if len(self.jwt_secret) < 32 or self.jwt_secret in _INSECURE_JWT_SECRETS:
            raise ValueError("jwt_secret is insecure: too short or a known default value")
