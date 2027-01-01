"""Client authentication — RFC 6749 §2.3, ported from oauth2-actix client auth."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import logging
import secrets
import socket
from collections.abc import Sequence
from urllib.parse import unquote_plus, urlparse

import anyio.to_thread

from oauth2_server.errors import OAuthError
from oauth2_server.middleware import check_subject_denylisted
from oauth2_server.models import Client
from oauth2_server.services.client_assertion import (
    JWT_BEARER_ASSERTION_TYPE,
    JtiReplayGuard,
    unverified_assertion_subject,
    validate_client_assertion,
)
from oauth2_server.services.credential_storage import verify_client_secret
from oauth2_server.services.events_bus import EventBus, emit_event
from oauth2_server.services.jwks_cache import JwksCache, resolve_client_jwks
from oauth2_server.services.outbound import is_loopback_http_uri, is_public_address
from oauth2_server.storage.base import Storage

logger = logging.getLogger(__name__)

_UNKNOWN_OR_DISABLED_CLIENT_MESSAGE = "unknown or disabled client"
_MULTIPLE_AUTH_METHODS = "Multiple client authentication methods in one request (RFC 6749 §2.3)"

# RFC 7523 §3 auth methods, dispatched on the client's REGISTERED
# `token_endpoint_auth_method` — never on what the request happens to
# present, so a JWT client cannot fall back to `client_secret_basic`.
_JWT_AUTH_METHODS = frozenset({"client_secret_jwt", "private_key_jwt"})

# RFC 8705 certificate-bound auth methods, dispatched the same way: on the
# REGISTERED method, never on what the request presents. A form/Basic
# `client_secret` therefore NEVER substitutes for a certificate on these —
# the secret-comparison branch below is unreachable for them.
TLS_CLIENT_AUTH = "tls_client_auth"
SELF_SIGNED_TLS_CLIENT_AUTH = "self_signed_tls_client_auth"

# Fixed descriptions, reproduced from the Rust implementation. None of them
# echoes the presented Subject DN or thumbprint back to the caller: an
# unauthenticated caller must not be able to use the error text to confirm
# what it just sent (or, for the DN, to probe the registered value).
_TLS_NO_CERT_MESSAGE = (
    "tls_client_auth requires a TLS client certificate (X-Client-Cert-Thumbprint header missing)"
)
_TLS_NO_DN_HEADER_MESSAGE = (
    "tls_client_auth requires X-SSL-Client-S-DN header when Subject DN is configured"
)
_TLS_DN_MISMATCH_MESSAGE = "tls_client_auth: client certificate Subject DN does not match"
_SELF_SIGNED_NO_CERT_MESSAGE = (
    "self_signed_tls_client_auth requires a TLS client certificate "
    "(X-Client-Cert-Thumbprint header missing)"
)
_SELF_SIGNED_NO_MATCH_MESSAGE = (
    "self_signed_tls_client_auth: certificate does not match a registered JWK"
)
SELF_SIGNED_REQUIRES_JWKS_ERROR = "self_signed_tls_client_auth requires jwks or jwks_uri"
TLS_CLIENT_AUTH_REQUIRES_DN_ERROR = (
    "tls_client_auth requires a non-blank tls_client_certificate_subject_dn"
)
BLANK_SUBJECT_DN_ERROR = "tls_client_certificate_subject_dn must not be blank"
SUBJECT_DN_MAX_LENGTH = 1024


def validate_subject_dn(auth_method: str, subject_dn: str | None) -> str | None:
    """Intake-time shape check for `tls_client_certificate_subject_dn`.

    Returns an error description, or `None` when acceptable. Shared by RFC
    7591 registration and the admin API so both enforce the same rule. The
    stored value is never normalised (authentication compares it byte-exactly
    against the presented DN); this only refuses values that cannot be a
    usable DN: empty/blank for `tls_client_auth`, blank for any method,
    over-long, or containing control characters.
    """
    dn = subject_dn or ""
    if dn and not dn.strip():
        return BLANK_SUBJECT_DN_ERROR
    if not dn:
        return TLS_CLIENT_AUTH_REQUIRES_DN_ERROR if auth_method == TLS_CLIENT_AUTH else None
    if len(dn) > SUBJECT_DN_MAX_LENGTH:
        return (
            f"tls_client_certificate_subject_dn must be at most {SUBJECT_DN_MAX_LENGTH} characters"
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in dn):
        return "tls_client_certificate_subject_dn must not contain control characters"
    return None


# Every `token_endpoint_auth_method` this server accepts at registration. It
# lives here rather than in `routes/register.py` because BOTH intake paths —
# RFC 7591 dynamic registration and the admin JSON API
# (`routes/admin/clients.py`) — must validate against exactly the same set,
# and a route module is an awkward thing for another route module to import.
VALID_AUTH_METHODS = frozenset(
    {
        "client_secret_basic",
        "client_secret_post",
        "client_secret_jwt",
        "private_key_jwt",
        TLS_CLIENT_AUTH,
        SELF_SIGNED_TLS_CLIENT_AUTH,
        "none",
    }
)

# Grant types a client may declare at registration. Anonymous self-service
# registration is limited to the first set; the remainder require the
# operator-issued initial access token (RFC 7591 §3). Anything outside
# `KNOWN_GRANT_TYPES` is rejected for every caller.
SELF_REGISTRABLE_GRANT_TYPES = frozenset(
    {
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
    }
)
KNOWN_GRANT_TYPES = SELF_REGISTRABLE_GRANT_TYPES | frozenset(
    {
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:ietf:params:oauth:grant-type:jwt-bearer",
    }
)

# `response_type` values `/oauth/authorize` implements.
SUPPORTED_RESPONSE_TYPES = frozenset({"code", "code id_token"})

# Never requestable through registration, even if an operator lists it in
# `self_registration_scopes`.
RESERVED_REGISTRATION_SCOPES = frozenset({"admin"})

JWKS_URI_ERROR = "jwks_uri must be an absolute https URL"


def is_valid_redirect_uri(uri: str) -> bool:
    """Whether `uri` is acceptable as a client `redirect_uri`.

    Moved here verbatim from `routes/register.py` so every client-intake
    path — RFC 7591 dynamic registration and the admin JSON API — validates
    redirect URIs identically, the same reason `VALID_AUTH_METHODS` and
    `is_valid_jwks_uri` live in this module rather than in a route.
    """
    try:
        parsed = urlparse(uri)
    except ValueError:
        # e.g. an unmatched IPv6 bracket (`https://[::1/bc`) — urlparse raises
        # lazily when reading `.netloc`; treat any malformed URL as invalid.
        return False
    # RFC 6749 §3.1.2 forbids fragments in redirect URIs
    has_fragment = bool(parsed.fragment) or uri.endswith("#")
    if parsed.scheme not in ("http", "https") or not parsed.netloc or has_fragment:
        return False
    if parsed.scheme == "http":
        # Plain http is only accepted for loopback hosts (RFC 8252 §7.3);
        # every other host must use https. This governs intake only —
        # `redirect_uri_matches` is unchanged and stored rows are not migrated.
        try:
            host = parsed.hostname
        except ValueError:
            return False
        return host == "localhost" or host in _LOOPBACK_IP_LITERALS
    return True


_LOOPBACK_IP_LITERALS = ("127.0.0.1", "::1")


def redirect_uri_matches(registered: str, requested: str) -> bool:
    """Exact-match `requested` against `registered`, admitting the RFC 8252
    §7.3 (and RFC 6749 §3.1.2) loopback any-port exception.

    The registered-URI comparison is exact except for ONE deviation: when the
    registered URI is an `http` URI on a loopback IP *literal* (`127.0.0.1` or
    `[::1]`) with no explicit port, it matches any port at request time on that
    same literal with the same scheme and path. RFC 8252 §7.3 scopes the
    any-port exception to loopback IP literals only — the `localhost` hostname
    (§8.3, NOT RECOMMENDED) does NOT receive it, so a `localhost` registration
    stays an exact match. Everything else — scheme, host, path, and any
    explicitly registered port — must still match exactly, so a non-loopback
    host, a different path, or a non-literals host is never admitted.
    """
    if requested == registered:
        return True

    # Only the loopback exception; a non-exact match is otherwise a miss.
    reg = urlparse(registered)
    req = urlparse(requested)
    if reg.scheme != "http" or reg.scheme != req.scheme:
        return False
    # Registered host must be a port-less loopback IP literal; requested host
    # must be the same literal (any port) with an identical path.
    if reg.hostname not in _LOOPBACK_IP_LITERALS or reg.hostname != req.hostname:
        return False
    if reg.port is not None:
        return False
    return reg.path == req.path


def is_valid_jwks_uri(uri: str) -> bool:
    """Whether `uri` is safe for this server to dereference as a client's
    JWKS endpoint.

    `jwks_uri` is the only client-supplied URL the server fetches itself
    (`services/jwks_cache.py`), so an unvalidated value is a server-side
    request forgery primitive: a registrant could aim it at an internal
    service or walk it across ports. The rule is an https-only variant of
    `is_valid_redirect_uri` above — absolute, `https`, a real netloc, no
    fragment — plus a rejection of hosts that resolve to the server's own
    machine or its link-local metadata range:

    * `localhost` (and any `*.localhost` name, which RFC 6761 §6.3 reserves
      for the loopback interface),
    * loopback literals (`127.0.0.0/8`, `::1`),
    * link-local literals (`169.254.0.0/16`, `fe80::/10`), and
    * the unspecified addresses (`0.0.0.0`, `::`), and
    * every other non-global range — private (`10/8`, `172.16/12`,
      `192.168/16`, `fc00::/7`), shared/CGNAT (`100.64/10`), reserved,
      multicast — including their IPv4-mapped forms.

    This is a registration-time guard, not a complete SSRF defense: a
    hostname that only resolves to a private address at fetch time still
    passes here. `services/outbound.py` checks the resolved address and
    pins the connection to it at dispatch time; network-layer egress
    filtering remains the deployment's responsibility.
    """
    try:
        parsed = urlparse(uri)
    except ValueError:
        # e.g. an unmatched IPv6 bracket (`https://[::1/bc`) — urlparse raises
        # eagerly or lazily when reading `.netloc` depending on the Python
        # version; treat any malformed URL as invalid rather than a 500.
        return False
    if parsed.scheme != "https" or not parsed.netloc:
        return False
    if parsed.fragment or uri.endswith("#"):
        return False

    # `.hostname` lowercases and strips the brackets off an IPv6 literal. It
    # does not raise on CPython (only `.port` parses an int); the guard is
    # defensive against a stricter urllib.
    try:
        host = parsed.hostname
    except ValueError:
        return False
    if not host:
        return False

    if host == "localhost" or host.endswith(".localhost"):
        return False

    # A host that is not an IP literal in any spelling is a registered name:
    # intake cannot know where it resolves (that is checked at fetch time in
    # `services/outbound.py`). A host made only of numeric labels that does
    # not parse as an address is refused — no legitimate registered name has
    # that shape, but resolvers still interpret it as an address.
    if host.replace(".", "").isdigit() and _loose_ipv4(host) is None:
        return False

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = _loose_ipv4(host)
        if address is None:
            return True
    # Unwrap IPv4-mapped IPv6 (`::ffff:127.0.0.1`) explicitly: `is_loopback`
    # on the mapped form only became True in CPython 3.12.4+/3.13, so older
    # 3.12 patch releases (as on CI) would let it through. `is_public_address`
    # performs the unwrap itself and rejects every private, reserved,
    # multicast, link-local, loopback and unspecified range.
    return is_public_address(address)


BACKCHANNEL_LOGOUT_URI_ERROR = (
    "backchannel_logout_uri must be an absolute https URL with a public host"
)

# Conformance-only loopback exception (D4): the contract's logout receiver is
# `http://127.0.0.1:<port>/...`. The one validation rule lives in
# `services/outbound.py::is_loopback_http_uri` and is shared by seed intake
# and the outbound dispatch: a plaintext loopback literal host, no embedded
# userinfo and no fragment (a query is allowed — a registered frontchannel
# URI may already carry one).


def is_valid_backchannel_logout_uri(uri: str, *, allow_insecure_loopback: bool = False) -> bool:
    """Whether `uri` is acceptable as a client `backchannel_logout_uri`.

    The server POSTs to this URL itself, so it must be an `https` URL (the RFC
    8252 loopback exception does not apply) whose host is not a loopback or
    link-local/unspecified name or literal (see `is_valid_jwks_uri`) and not a
    private or non-global IP literal in any spelling; hostnames are checked
    again against their resolved addresses at dispatch (`services/outbound.py`).

    `allow_insecure_loopback` is passed **only** by conformance seed loading,
    admitting `http://` on a literal loopback host (the contract's receiver);
    every other caller keeps the strict https + public-host rule.
    """
    if allow_insecure_loopback and is_loopback_http_uri(uri):
        return True
    # Parse the authority strictly first: an unmatched IPv6 bracket makes
    # `urlparse` raise, and a non-numeric, out-of-range or empty port is only
    # noticed when `.port` is read. All of those are plain validation failures.
    try:
        parsed = urlparse(uri)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return False
    if not host or (port is None and parsed.netloc.endswith(":")):
        return False
    if not is_valid_jwks_uri(uri):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = _loose_ipv4(host)
    return address is None or is_public_address(address)


def _loose_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse the legacy IPv4 spellings `ipaddress` refuses but resolvers
    accept, so the blocked-range check above sees the real address. Returns
    `None` for anything that is not an IPv4 address in some spelling.

    `ipaddress.ip_address` takes only dotted-quad decimal, so
    `https://2130706433/`, `https://0177.0.0.1/` and `https://127.1/` all
    slipped through as "registered names" while `getaddrinfo` (and every
    HTTP client on top of it) resolves each of them to 127.0.0.1 — a
    loopback-guard bypass. `inet_aton` implements exactly the historical
    grammar those clients use (decimal/octal/hex, 1-to-4 parts), so it is
    the right normalizer here.
    """
    try:
        return ipaddress.IPv4Address(socket.inet_ntoa(socket.inet_aton(host)))
    except OSError:
        return None


def _secrets_equal(a: str, b: str) -> bool:
    """Constant-time compare, safe for non-ASCII client secrets.

    ``secrets.compare_digest``/``hmac.compare_digest`` raise ``TypeError``
    when either ``str`` operand contains a non-ASCII character instead of
    returning ``False``. Both operands here can legitimately contain
    non-ASCII text — the Basic-auth password is UTF-8-decoded in
    ``_parse_basic_auth`` below with no ASCII restriction, and form bodies
    decode the same way — so a client sending a non-ASCII secret would
    otherwise turn a routine credential mismatch into an unhandled 500
    instead of the documented ``invalid_client`` error. Compare on the
    UTF-8 byte representation instead, which has no such restriction.
    """
    return secrets.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class ClientService:
    def __init__(
        self,
        storage: Storage,
        event_bus: EventBus | None = None,
        *,
        issuer: str | None = None,
        mtls_base: str | None = None,
        jwks_cache: JwksCache | None = None,
        jti_guard: JtiReplayGuard | None = None,
    ):
        self._storage = storage
        self._event_bus = event_bus
        self._issuer = issuer
        # RFC 8705 §5: the advertised mTLS endpoint base (`mtls_endpoint_aliases`)
        # when discovery publishes it (trusted proxy + configured base URL). A
        # JWT assertion may name the advertised token endpoint URL as its
        # audience when the client authenticates over that alias.
        self._mtls_base = mtls_base
        self._jwks_cache = jwks_cache
        self._jti_guard = jti_guard
        # Set per `authenticate()` call from the proxy's mTLS headers and
        # read by the RFC 8705 branches of `authenticate()` — see that
        # method — which dispatch on the client's registered
        # `token_endpoint_auth_method`.
        self._mtls: tuple[str | None, str | None] | None = None

    @classmethod
    def from_app(cls, state) -> ClientService:
        """Build a fully-wired service from `request.app.state`.

        Every route that authenticates a client goes through this so the
        RFC 7523 pieces (issuer, shared `JwksCache`, shared
        `JtiReplayGuard`) are never accidentally left unwired — a service
        built with the plain two-argument constructor still works for
        secret-based auth but rejects JWT methods outright (see
        `_authenticate_jwt`).
        """
        return cls(
            state.storage,
            state.event_bus,
            issuer=state.config.issuer,
            mtls_base=(
                state.config.mtls_endpoint_base_url.rstrip("/")
                if state.config.trust_proxy_headers and state.config.mtls_endpoint_base_url
                else None
            ),
            jwks_cache=state.jwks_cache,
            jti_guard=state.jti_guard,
        )

    def _emit_client_validated(self, client_id: str, success: bool) -> None:
        # `client_validated` (research doc `key_behaviors` EVENT TYPES:
        # "emitted on BOTH secret match and mismatch") — scoped narrowly to
        # the actual secret-comparison outcome below, not every possible
        # `authenticate()` failure (missing client_id, unknown/disabled
        # client, denylisted client_id raise before ever reaching here).
        emit_event(
            self._event_bus,
            "client_validated",
            client_id=client_id,
            metadata={"success": "true" if success else "false"},
        )

    async def authenticate(
        self,
        request_form: dict,
        authorization_header: str | None,
        *,
        mtls: tuple[str | None, str | None] | None = None,
        extra_audiences: Sequence[str] = (),
    ) -> Client:
        """Authenticate the client behind a request.

        `mtls` is the `(thumbprint, subject_dn)` pair read off the proxy's
        client-certificate headers by `services/mtls.py::mtls_headers` — it
        is `(None, None)` unless `trust_proxy_headers` is set (divergence
        47). It is recorded on the service and consumed by the RFC 8705
        branches below: a client registered `tls_client_auth` is
        authenticated by `_authenticate_tls_client_auth` (Subject DN) and one
        registered `self_signed_tls_client_auth` by
        `_authenticate_self_signed_tls_client_auth` (certificate thumbprint
        against the registered JWKS). For every other registered method the
        pair is ignored, so passing it changes nothing for secret- or
        JWT-authenticated clients.
        """
        self._mtls = mtls
        basic = _parse_basic_auth(authorization_header)
        form_client_id = request_form.get("client_id")
        form_client_secret = request_form.get("client_secret")
        # Count credentials before dispatch so no method can silently ignore
        # another. Either assertion field signals JWT auth, even when empty.
        has_assertion = (
            request_form.get("client_assertion") is not None
            or request_form.get("client_assertion_type") is not None
        )
        method_count = sum((basic is not None, form_client_secret is not None, has_assertion))
        if method_count > 1:
            raise OAuthError("invalid_request", _MULTIPLE_AUTH_METHODS, 400)

        if basic is not None:
            client_id, client_secret = basic
            if form_client_id and form_client_id != client_id:
                raise OAuthError("invalid_request", "client_id mismatch", 400)
        else:
            client_id = form_client_id
            client_secret = form_client_secret

        if not client_id:
            # Divergence 36 (deliberate): a form carrying `client_assertion`
            # but no `client_id` resolves the client from the assertion's
            # UNVERIFIED `sub`. That only picks which client row to load —
            # `validate_client_assertion` still re-checks the verified
            # `iss`/`sub` against that row's `client_id` before the request
            # is authenticated.
            client_id = unverified_assertion_subject(request_form.get("client_assertion") or "")

        if not client_id:
            raise OAuthError("invalid_client", "missing client_id")

        client = await self._storage.get_client(client_id)
        if client is None or not client.enabled:
            raise OAuthError("invalid_client", _UNKNOWN_OR_DISABLED_CLIENT_MESSAGE)

        # Subject-kind denylist (Phase 3a): a denylisted client_id is
        # rejected the same way as an unknown/disabled one — identical
        # error/description/status — so the response carries no oracle
        # distinguishing "denylisted" from "never registered".
        denylist_reason = await check_subject_denylisted(
            self._storage, "client_id", client.client_id
        )
        if denylist_reason is not None:
            logger.warning(
                "client auth blocked: client_id is denylisted (reason=%s)", denylist_reason
            )
            raise OAuthError("invalid_client", _UNKNOWN_OR_DISABLED_CLIENT_MESSAGE)

        if client.is_public():
            # Basic with an empty password alone carries just the public ID
            # (used by RFC 9701 introspection). Mixed methods failed above.
            if has_assertion or form_client_secret is not None or client_secret:
                self._emit_client_validated(client.client_id, success=False)
                if has_assertion:
                    raise OAuthError(
                        "invalid_client", "public client must not present an assertion"
                    )
                raise OAuthError("invalid_client", "public client must not present a secret")
            self._emit_client_validated(client.client_id, success=True)
            return client

        if client.token_endpoint_auth_method in _JWT_AUTH_METHODS:
            await self._authenticate_jwt(client, request_form, extra_audiences=extra_audiences)
            return client

        # RFC 8705 §2: certificate-bound methods. Reached before the secret
        # comparison below and returning unconditionally, so a presented
        # `client_secret` can never stand in for the certificate.
        thumbprint, subject_dn = self._mtls or (None, None)
        # A certificate used only for token binding is not a second auth method.
        if (
            client.token_endpoint_auth_method in (TLS_CLIENT_AUTH, SELF_SIGNED_TLS_CLIENT_AUTH)
            and thumbprint is not None
            and method_count
        ):
            raise OAuthError("invalid_request", _MULTIPLE_AUTH_METHODS, 400)
        if client.token_endpoint_auth_method == TLS_CLIENT_AUTH:
            _authenticate_tls_client_auth(client, thumbprint, subject_dn)
            return client
        if client.token_endpoint_auth_method == SELF_SIGNED_TLS_CLIENT_AUTH:
            await self._authenticate_self_signed_tls(client, thumbprint)
            return client

        # The stored value is a nonrecoverable Argon2id verifier; a legacy
        # plaintext row never verifies (no silent legacy acceptance after the
        # cutover). Off-thread: Argon2 is CPU-bound.
        if not client_secret or not await anyio.to_thread.run_sync(
            verify_client_secret, client.client_secret, client_secret
        ):
            self._emit_client_validated(client.client_id, success=False)
            raise OAuthError("invalid_client", "invalid client secret")
        self._emit_client_validated(client.client_id, success=True)
        return client

    async def _authenticate_jwt(
        self, client: Client, request_form: dict, *, extra_audiences: Sequence[str] = ()
    ) -> None:
        """RFC 7523 §3 client authentication for a client registered with
        `client_secret_jwt` or `private_key_jwt`.

        No `client_validated` event is emitted here: Rust raises that event
        only from the secret-comparison path (`client_actor.rs`
        `ValidateClient`), and `_emit_client_validated`'s contract is
        deliberately scoped to that same outcome.
        """
        if self._issuer is None or self._jti_guard is None:
            raise OAuthError("invalid_client", "Client is not configured for JWT authentication")

        assertion_type = request_form.get("client_assertion_type")
        if not assertion_type:
            raise OAuthError("invalid_client", "Missing client_assertion_type")
        if assertion_type != JWT_BEARER_ASSERTION_TYPE:
            raise OAuthError("invalid_client", "Unsupported client_assertion_type")

        assertion = request_form.get("client_assertion")
        if not assertion:
            raise OAuthError("invalid_client", "Missing client_assertion")

        jwks = await resolve_client_jwks(client, self._jwks_cache)
        issuer_base = self._issuer.rstrip("/")
        audiences = list(extra_audiences)
        if self._mtls_base is not None:
            # RFC 8705 §5: discovery advertises the mTLS token endpoint alias,
            # so a JWT assertion may name it as its audience too.
            audiences.append(f"{self._mtls_base}/oauth/token")
        validate_client_assertion(
            client,
            assertion,
            # Every route accepts the issuer and token endpoint. Only
            # the PAR route passes its own URL as an additional audience.
            issuer_base + "/oauth/token",
            jwks=jwks,
            guard=self._jti_guard,
            issuer=issuer_base,
            extra_audiences=tuple(audiences),
        )

    async def _authenticate_self_signed_tls(self, client: Client, thumbprint: str | None) -> None:
        """RFC 8705 §2.2 `self_signed_tls_client_auth`.

        **Divergence 48.** Rust accepts any certificate the proxy vouched
        for once the client is registered with this method — it checks that
        a thumbprint is present and nothing more, so every self-signed
        client shares one credential: "the proxy said a certificate was
        used". Here the thumbprint must additionally match the `x5t#S256`
        member of one of the client's REGISTERED JWKs (inline `jwks` or the
        cached `jwks_uri` document), which is what RFC 8705 §2.2 actually
        binds. Registration and the admin API both refuse to store this
        method without key material, so the only rows that can reach the
        no-JWKS path are legacy ones; they collapse into the same fixed
        "does not match" message rather than a distinguishable one.
        """
        if thumbprint is None:
            raise OAuthError("invalid_client", _SELF_SIGNED_NO_CERT_MESSAGE)

        if not (client.jwks or "").strip() and not (client.jwks_uri or "").strip():
            raise OAuthError("invalid_client", _SELF_SIGNED_NO_MATCH_MESSAGE)

        jwks = await resolve_client_jwks(
            client, self._jwks_cache, methods=(SELF_SIGNED_TLS_CLIENT_AUTH,)
        )
        for key in (jwks or {}).get("keys") or []:
            registered = key.get("x5t#S256") if isinstance(key, dict) else None
            # Constant-time, and over every key rather than short-circuiting
            # on the first mismatch, so the comparison leaks neither the
            # matching prefix length nor which key matched.
            if isinstance(registered, str) and _secrets_equal(registered, thumbprint):
                return
        raise OAuthError("invalid_client", _SELF_SIGNED_NO_MATCH_MESSAGE)


def _authenticate_tls_client_auth(
    client: Client, thumbprint: str | None, subject_dn: str | None
) -> None:
    """RFC 8705 §2.1 `tls_client_auth` — PKI-issued certificate, identified
    by its Subject DN.

    **Divergence (deliberate).** Rust accepts a client registered with an
    EMPTY `tls_client_certificate_subject_dn` on the mere presence of a
    certificate. Here a client without a registered DN never authenticates:
    the presented Subject DN must equal a non-empty registered one. The DN
    comparison is byte-exact (no DN normalization, no case folding) —
    deliberately strict, since a lenient parser here would be a
    client-impersonation surface.
    """
    if thumbprint is None:
        raise OAuthError("invalid_client", _TLS_NO_CERT_MESSAGE)

    # NOT trimmed, and an empty value is a failure, never a wildcard. Rows
    # that predate the registration-time rule fail with the same fixed
    # message as a mismatch.
    configured_dn = client.tls_client_certificate_subject_dn or ""
    if not configured_dn:
        raise OAuthError("invalid_client", _TLS_DN_MISMATCH_MESSAGE)
    if subject_dn is None:
        raise OAuthError("invalid_client", _TLS_NO_DN_HEADER_MESSAGE)
    if subject_dn != configured_dn:
        raise OAuthError("invalid_client", _TLS_DN_MISMATCH_MESSAGE)


def _parse_basic_auth(authorization_header: str | None) -> tuple[str, str] | None:
    if not authorization_header or not authorization_header.lower().startswith("basic "):
        return None
    encoded = authorization_header[len("Basic ") :].strip()
    try:
        decoded = base64.b64decode(encoded).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise OAuthError("invalid_client", "malformed Basic auth header") from exc
    if ":" not in decoded:
        raise OAuthError("invalid_client", "malformed Basic auth header")
    raw_client_id, raw_client_secret = decoded.split(":", 1)
    # RFC 6749 §2.3.1: both components are application/x-www-form-urlencoded.
    return unquote_plus(raw_client_id), unquote_plus(raw_client_secret)
