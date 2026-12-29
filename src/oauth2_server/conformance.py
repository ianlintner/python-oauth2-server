"""Conformance test mode: the SUT (system under test) interface of the
`ianlintner/oauth2-conformance` contract (v0.1, `contract/sut-interface.md`).

The mode is **off by default**. It is switched on only by
`OAUTH2_CONFORMANCE_MODE=1` together with `OAUTH2_CONFORMANCE_SEED=<file>`,
and every failure while it is on aborts startup (fail closed): an invalid
seed, an unsupported signing algorithm, or a configuration that looks like
production. There is no partial seed and no warn-and-continue path.

What the mode does:

* loads and validates the seed file (YAML or JSON; mirrors
  `schemas/seed.schema.json` including `additionalProperties: false`),
* checks the process is not in a production profile (`check_not_production`),
* seeds clients and users into the (process-local, in-memory) store, so the
  ordinary `/auth/login` form + `/oauth/authorize` drive the flow
  non-interactively,
* provisions the seeded signing key IDs, and
* lets `/ready` report that the seed was applied.

Nothing here changes protocol behavior: redirect validation, PKCE, `iss`,
and error handling are the normal code paths. The one thing the seed changes
is the consent step: a seeded user's `auto_approve_clients` are consented
implicitly (`routes/authorize.py::_consent_is_implicit`); any other client
still gets the consent page.

Mirrors `rust-oauth2-server/crates/oauth2-server/src/conformance.rs`.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Hashable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from cryptography import x509
from sqlalchemy.engine import make_url

from oauth2_server.config import Config
from oauth2_server.keys import KeySet, SigningKey, generate_signing_key
from oauth2_server.models import Client, User
from oauth2_server.services.clients import (
    is_valid_backchannel_logout_uri,
    is_valid_redirect_uri,
    validate_subject_dn,
)
from oauth2_server.services.credential_storage import derive_seal_key, seal, secret_verifier
from oauth2_server.security import hash_password_async
from oauth2_server.storage.base import Storage

MODE_ENV = "OAUTH2_CONFORMANCE_MODE"
SEED_ENV = "OAUTH2_CONFORMANCE_SEED"

# Environment-name variables inspected by the production guard.
PROFILE_ENV_VARS = (
    "OAUTH2_ENV",
    "OAUTH2_ENVIRONMENT",
    "OAUTH2_PROFILE",
    "APP_ENV",
    "ENVIRONMENT",
    "RUST_ENV",
    "NODE_ENV",
    "FLASK_ENV",
    "RAILS_ENV",
    "DEPLOY_ENV",
    "ASPNETCORE_ENVIRONMENT",
)

# Environment names under which conformance mode may run. Any other value of
# a profile variable (production, staging, a typo, ...) aborts startup: the
# guard is an allowlist so an unknown name fails closed.
NON_PRODUCTION_ENV_NAMES = (
    "test",
    "testing",
    "conformance",
    "dev",
    "development",
    "local",
    "ci",
)

DEFAULT_CLIENT_SCOPE = "openid read"
DEFAULT_GRANT_TYPES = ("authorization_code",)
GRANT_TYPES = (
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
)
AUTH_METHODS = (
    "none",
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "tls_client_auth",
)
DEFAULT_RS256_KID = "seed-rs256"
# Seed v1 regexes from oauth2-conformance/schemas/seed.schema.json.
_RESOURCE_URI_RE = re.compile(r"^https?://[^/?#\s]+/[^/?#\s][^#\s]*$")
# Algorithms this server can provision. Other well-formed schema values
# (ES256, PS256, ...) are refused rather than silently skipped.
SUPPORTED_SEED_ALGS = ("HS256", "RS256")


class ConformanceError(Exception):
    """Abort-worthy conformance-mode failure (fail closed).

    A startup error, never an HTTP response body, so deliberately outside the
    OAuth error hierarchy.
    """


# ── Seed model (schemas/seed.schema.json) ────────────────────────────────────


@dataclass
class SeedSigningKey:
    kid: str
    alg: str
    use: str = "sig"


@dataclass
class SeedMtls:
    client_ca: str


@dataclass(frozen=True)
class SeedProtectedResource:
    resource: str
    scopes: list[str]
    allowed_clients: list[str]


@dataclass
class SeedClient:
    client_id: str
    redirect_uris: list[str]
    name: str | None = None
    client_secret: str | None = None
    token_endpoint_auth_method: str | None = None
    public: bool | None = None
    scopes: list[str] | None = None
    grant_types: list[str] | None = None
    # Public-only JWK set (contract section 2a); required for private_key_jwt.
    jwks: dict | None = None
    tls_client_auth_subject_dn: str | None = None
    tls_client_certificate_bound_access_tokens: bool | None = None
    backchannel_logout_uri: str = ""
    backchannel_logout_session_required: bool = False
    frontchannel_logout_uri: str = ""
    frontchannel_logout_session_required: bool = False
    post_logout_redirect_uris: list[str] = field(default_factory=list)
    id_token_signed_response_alg: str | None = None
    introspection_signed_response_alg: str | None = None

    def is_public(self) -> bool:
        return self.public is True or self.token_endpoint_auth_method == "none"


@dataclass
class SeedUser:
    username: str
    password: str
    email: str | None = None
    # Accepted for schema compatibility; not enforced by the v0.1 contract.
    scopes: list[str] | None = None
    auto_approve_clients: list[str] | None = None
    acr_levels: list[str] | None = None


@dataclass
class Seed:
    issuer: str
    clients: list[SeedClient]
    users: list[SeedUser]
    signing_keys: list[SeedSigningKey] = field(default_factory=list)
    seed_version: int | None = None
    mtls: SeedMtls | None = None
    protected_resources: list[SeedProtectedResource] = field(default_factory=list)

    def __repr__(self) -> str:
        # Lands in tracebacks: never leak seeded credentials.
        return (
            f"Seed(issuer={self.issuer!r}, "
            f"clients={[c.client_id for c in self.clients]!r}, "
            f"users={[u.username for u in self.users]!r}, "
            f"signing_keys={[k.kid for k in self.signing_keys]!r})"
        )

    @classmethod
    def load(cls, path: Path) -> Seed:
        """Read and parse the seed at `path`. Any failure is an error; there
        is no default seed."""
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ConformanceError(f"cannot read seed file {path}: {exc}") from exc
        try:
            return cls.parse(text)
        except ConformanceError as exc:
            raise ConformanceError(f"{path}: {exc}") from exc

    @classmethod
    def parse(cls, text: str) -> Seed:
        """Parse and validate seed text (JSON first, then YAML)."""
        raw = _load_document(text)
        if not isinstance(raw, dict):
            raise ConformanceError("seed is not a mapping")
        seed = _build_seed(raw)
        _validate_seed(seed)
        return seed


# ── Parsing ───────────────────────────────────────────────────────────────────


class _StrictYamlLoader(yaml.SafeLoader):
    """`safe_load` that refuses what the seed schema cannot express:
    duplicate mapping keys (silent last-wins would make a seed ambiguous) and
    anchors/aliases."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ConformanceError("YAML aliases are not supported in a seed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen: set[Hashable] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if isinstance(key, Hashable):
                if key in seen:
                    raise ConformanceError(f"duplicate key {key!r}")
                seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ConformanceError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _load_document(text: str) -> object:
    if not text.strip():
        raise ConformanceError("seed file is empty")
    try:
        return json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError:
        pass
    try:
        doc = yaml.load(text, Loader=_StrictYamlLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        raise ConformanceError(f"seed is neither valid JSON nor YAML: {exc}") from exc
    if doc is None:
        raise ConformanceError("seed file is empty")
    return doc


def _mapping(obj: object, where: str) -> dict:
    if not isinstance(obj, dict):
        raise ConformanceError(f"{where}: expected a mapping, got {type(obj).__name__}")
    return obj


def _check_keys(obj: dict, allowed: set[str], required: set[str], where: str) -> None:
    unknown = sorted(str(k) for k in obj if k not in allowed)
    if unknown:
        raise ConformanceError(f"{where}: unknown field(s) {', '.join(unknown)}")
    for key in sorted(required):
        if key not in obj:
            raise ConformanceError(f"{where}: missing required key {key!r}")


def _string(obj: dict, key: str, where: str) -> str | None:
    value = obj.get(key)
    if value is not None and not isinstance(value, str):
        raise ConformanceError(f"{where}: {key} must be a string")
    return value


def _string_list(obj: dict, key: str, where: str) -> list[str] | None:
    value = obj.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConformanceError(f"{where}: {key} must be a list of strings")
    return value


def _list_of_mappings(obj: dict, key: str) -> list[dict]:
    value = obj.get(key)
    if not isinstance(value, list):
        raise ConformanceError(f"seed: {key} must be a list")
    return [_mapping(item, f"{key}[]") for item in value]


def _build_seed(obj: dict) -> Seed:
    _check_keys(
        obj,
        {
            "issuer",
            "signingKeys",
            "clients",
            "users",
            "seed_version",
            "mtls",
            "protected_resources",
        },
        {"issuer", "clients", "users"},
        "seed",
    )
    if "seed_version" in obj:
        version = obj["seed_version"]
        if isinstance(version, bool) or not isinstance(version, int) or version != 1:
            raise ConformanceError("seed: seed_version must be the integer 1")
    else:
        version = None
    issuer = _string(obj, "issuer", "seed")
    assert issuer is not None  # required key, checked above
    keys = _list_of_mappings(obj, "signingKeys") if obj.get("signingKeys") is not None else []
    return Seed(
        issuer=issuer,
        seed_version=version,
        signing_keys=[_build_signing_key(k) for k in keys],
        clients=[_build_client(c) for c in _list_of_mappings(obj, "clients")],
        users=[_build_user(u) for u in _list_of_mappings(obj, "users")],
        mtls=_build_mtls(obj.get("mtls")),
        protected_resources=[
            _build_protected_resource(entry)
            for entry in _list_of_mappings(obj, "protected_resources")
        ]
        if obj.get("protected_resources") is not None
        else [],
    )


def _build_mtls(raw: object) -> SeedMtls | None:
    if raw is None:
        return None
    obj = _mapping(raw, "seed.mtls")
    _check_keys(obj, {"client_ca"}, {"client_ca"}, "seed.mtls")
    ca = _string(obj, "client_ca", "seed.mtls")
    if not ca:
        raise ConformanceError("seed.mtls: client_ca must be a non-empty string")
    if not ca.startswith("-----BEGIN CERTIFICATE-----"):
        raise ConformanceError("seed.mtls: client_ca must start with a CERTIFICATE header")
    if "PRIVATE KEY" in ca:
        raise ConformanceError("seed.mtls: client_ca must not contain private key material")
    for label in re.findall(r"-----BEGIN ([^-]+)-----", ca):
        if label != "CERTIFICATE":
            raise ConformanceError(
                f"seed.mtls: client_ca contains a non-certificate PEM block ({label})"
            )
    try:
        certs = x509.load_pem_x509_certificates(ca.encode("utf-8"))
    except ValueError as exc:
        raise ConformanceError(f"seed.mtls: client_ca is not valid PEM: {exc}") from exc
    if not certs:
        raise ConformanceError("seed.mtls: client_ca contains no certificates")
    return SeedMtls(client_ca=ca)


def _build_protected_resource(obj: dict) -> SeedProtectedResource:
    where = "seed.protected_resources[]"
    _check_keys(
        obj,
        {"resource", "scopes", "allowed_clients"},
        {"resource", "scopes", "allowed_clients"},
        where,
    )
    resource = _string(obj, "resource", where) or ""
    scopes = _string_list(obj, "scopes", where) or []
    allowed_clients = _string_list(obj, "allowed_clients", where) or []
    if not _RESOURCE_URI_RE.fullmatch(resource):
        raise ConformanceError(f"{where}: resource {resource!r} is not an absolute http(s) URI")
    for scope in scopes:
        if not scope.strip():
            raise ConformanceError(f"{where}: scopes entries must be non-empty strings")
    for client_id in allowed_clients:
        if not client_id:
            raise ConformanceError(f"{where}: allowed_clients entries must be non-empty strings")
    return SeedProtectedResource(resource=resource, scopes=scopes, allowed_clients=allowed_clients)


def _build_signing_key(obj: dict) -> SeedSigningKey:
    where = "signingKeys[]"
    _check_keys(obj, {"kid", "alg", "use"}, {"kid", "alg"}, where)
    return SeedSigningKey(
        kid=_string(obj, "kid", where) or "",
        alg=_string(obj, "alg", where) or "",
        use=_string(obj, "use", where) or "sig",
    )


def _build_client(obj: dict) -> SeedClient:
    where = "clients[]"
    _check_keys(
        obj,
        {
            "client_id",
            "name",
            "client_secret",
            "token_endpoint_auth_method",
            "public",
            "redirect_uris",
            "scopes",
            "grant_types",
            "jwks",
            "tls_client_auth_subject_dn",
            "tls_client_certificate_bound_access_tokens",
            "backchannel_logout_uri",
            "backchannel_logout_session_required",
            "frontchannel_logout_uri",
            "frontchannel_logout_session_required",
            "post_logout_redirect_uris",
            "id_token_signed_response_alg",
            "introspection_signed_response_alg",
        },
        {"client_id", "redirect_uris"},
        where,
    )
    public = obj.get("public")
    if public is not None and not isinstance(public, bool):
        raise ConformanceError(f"{where}: public must be a boolean")
    for flag in (
        "backchannel_logout_session_required",
        "frontchannel_logout_session_required",
        "tls_client_certificate_bound_access_tokens",
    ):
        if flag in obj and not isinstance(obj[flag], bool):
            raise ConformanceError(f"{where}: {flag} must be a boolean")
    return SeedClient(
        client_id=_string(obj, "client_id", where) or "",
        redirect_uris=_string_list(obj, "redirect_uris", where) or [],
        name=_string(obj, "name", where),
        client_secret=_string(obj, "client_secret", where),
        token_endpoint_auth_method=_string(obj, "token_endpoint_auth_method", where),
        public=public,
        scopes=_string_list(obj, "scopes", where),
        grant_types=_string_list(obj, "grant_types", where),
        jwks=_build_jwks(obj.get("jwks"), where),
        tls_client_auth_subject_dn=_string(obj, "tls_client_auth_subject_dn", where),
        tls_client_certificate_bound_access_tokens=obj.get(
            "tls_client_certificate_bound_access_tokens"
        ),
        backchannel_logout_uri=_string(obj, "backchannel_logout_uri", where) or "",
        backchannel_logout_session_required=obj.get("backchannel_logout_session_required", False),
        frontchannel_logout_uri=_string(obj, "frontchannel_logout_uri", where) or "",
        frontchannel_logout_session_required=obj.get("frontchannel_logout_session_required", False),
        post_logout_redirect_uris=_string_list(obj, "post_logout_redirect_uris", where) or [],
        id_token_signed_response_alg=_string(obj, "id_token_signed_response_alg", where),
        introspection_signed_response_alg=_string(obj, "introspection_signed_response_alg", where),
    )


def _build_jwks(raw: object, where: str) -> dict | None:
    """Shape-check a seeded `jwks` (schema: `keys` minItems 1, each key an
    object with a non-empty `kty`; optional non-empty `kid`/`alg`)."""
    if raw is None:
        return None
    jwks = _mapping(raw, f"{where} jwks")
    _check_keys(jwks, {"keys"}, {"keys"}, f"{where} jwks")
    keys = jwks["keys"]
    if not isinstance(keys, list) or not keys:
        raise ConformanceError(f"{where}: jwks.keys must be a non-empty list")
    for key in keys:
        key = _mapping(key, f"{where} jwks.keys[]")
        if "kty" not in key:
            raise ConformanceError(f"{where}: jwks key is missing required kty")
        for name in ("kty", "kid", "alg"):
            value = key.get(name)
            if name in key and (not isinstance(value, str) or not value):
                raise ConformanceError(f"{where}: jwks key {name} must be a non-empty string")
    return jwks


def _build_user(obj: dict) -> SeedUser:
    where = "users[]"
    _check_keys(
        obj,
        {"username", "password", "email", "scopes", "auto_approve_clients", "acr_levels"},
        {"username", "password"},
        where,
    )
    return SeedUser(
        username=_string(obj, "username", where) or "",
        password=_string(obj, "password", where) or "",
        email=_string(obj, "email", where),
        scopes=_string_list(obj, "scopes", where),
        auto_approve_clients=_string_list(obj, "auto_approve_clients", where),
        acr_levels=_string_list(obj, "acr_levels", where),
    )


# ── Validation (the parts of the schema beyond shape) ─────────────────────────


def _nonempty(what: str, value: str) -> None:
    if not value:
        raise ConformanceError(f"{what} must not be empty")


def _well_formed_alg(alg: str) -> bool:
    return (
        len(alg) == 5
        and alg[:2] in ("RS", "ES", "PS", "HS")
        and alg[2:].isascii()
        and alg[2:].isdigit()
    )


def _validate_seed(seed: Seed) -> None:
    split = urlsplit(seed.issuer)
    if split.scheme not in ("http", "https"):
        raise ConformanceError(f"issuer {seed.issuer!r} must be an http(s) URL")
    if not split.netloc:
        raise ConformanceError(f"issuer {seed.issuer!r} must have a host")
    if seed.issuer.endswith("/"):
        # The server normalizes a trailing slash away; the contract forbids
        # that normalization, so an issuer it cannot honor verbatim is refused.
        raise ConformanceError("issuer must not end with '/'")
    if not seed.clients:
        raise ConformanceError("clients must contain at least one client")
    if not seed.users:
        raise ConformanceError("users must contain at least one user")

    seen_resources: set[str] = set()
    for entry in seed.protected_resources:
        if entry.resource in seen_resources:
            raise ConformanceError(f"duplicate protected resource {entry.resource!r}")
        seen_resources.add(entry.resource)

    kids: set[str] = set()
    for spec in seed.signing_keys:
        _nonempty("signingKeys[].kid", spec.kid)
        if spec.kid in kids:
            raise ConformanceError(f"duplicate signing key kid {spec.kid!r}")
        kids.add(spec.kid)
        if spec.use != "sig":
            raise ConformanceError(f'signing key {spec.kid!r}: use must be "sig"')
        if not _well_formed_alg(spec.alg):
            raise ConformanceError(
                f"signing key {spec.kid!r}: alg {spec.alg!r} is not RS/ES/PS/HS + 3 digits"
            )
        if spec.alg not in SUPPORTED_SEED_ALGS:
            raise ConformanceError(
                f"signing key {spec.kid!r}: alg {spec.alg} is not supported by this server "
                f"({', '.join(SUPPORTED_SEED_ALGS)})"
            )
        # `DEFAULT_RS256_KID` is reserved for the auto-provisioned RS256 key
        # appended when the seed has no RS256 key. A non-RS256 signing key
        # that claims the same kid would collide with it after append (kids
        # are not namespaced by algorithm, so both `current_for_alg` and
        # `find` become ambiguous). Refuse it rather than silently collide.
        reserved_kid_collision = spec.kid == DEFAULT_RS256_KID and spec.alg != "RS256"
        if reserved_kid_collision:
            raise ConformanceError(
                f"signing key {spec.kid!r}: kid is reserved for the RS256 default and "
                "must not be used by a non-RS256 key"
            )

    client_ids: set[str] = set()
    for client in seed.clients:
        _nonempty("clients[].client_id", client.client_id)
        if client.client_id in client_ids:
            raise ConformanceError(f"duplicate client_id {client.client_id!r}")
        client_ids.add(client.client_id)
        _validate_client(client)

    usernames: set[str] = set()
    for user in seed.users:
        _nonempty("users[].username", user.username)
        _nonempty(f"user {user.username!r} password", user.password)
        if user.username in usernames:
            raise ConformanceError(f"duplicate username {user.username!r}")
        usernames.add(user.username)
        if user.email is not None and len(user.email) < 3:
            raise ConformanceError(f"user {user.username!r}: email is too short")
        for level in user.acr_levels or []:
            if not level or not level.strip():
                raise ConformanceError(
                    f"user {user.username!r}: acr_levels entries must be non-empty"
                )
        # The list drives implicit consent (see the module docstring); a
        # dangling reference means the seed is wrong: refuse it.
        for approved in user.auto_approve_clients or []:
            if approved not in client_ids:
                raise ConformanceError(
                    f"user {user.username!r}: auto_approve_clients names unknown client {approved!r}"
                )


def _validate_redirect_uri(cid: str, uri: str) -> None:
    split = urlsplit(uri)
    # http(s), or an RFC 8252 private-use scheme such as `com.example.app:/cb`.
    # RFC 8252 §7.1: the private-use scheme is a reverse domain name, so it
    # must contain a dot (this rejects `javascript:`, `data:`, ...).
    private_use = "." in split.scheme and split.scheme not in ("http", "https") and bool(split.path)
    web = split.scheme in ("http", "https") and bool(split.netloc)
    if not (web or private_use):
        raise ConformanceError(f"client {cid!r}: redirect_uri {uri!r} is invalid")
    if split.fragment:
        raise ConformanceError(f"client {cid!r}: redirect_uri {uri!r} has a fragment")


# JWK members that carry private key material (RFC 7517/7518). The seed is
# public-only: refuse any of them rather than store or ignore them.
_PRIVATE_JWK_MEMBERS = ("d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv")


def _validate_client_jwks(client: SeedClient) -> None:
    cid = client.client_id
    if client.token_endpoint_auth_method == "private_key_jwt":
        if client.jwks is None:
            raise ConformanceError(f"client {cid!r}: private_key_jwt requires jwks")
    elif client.jwks is not None:
        raise ConformanceError(
            f"client {cid!r}: jwks is only meaningful with token_endpoint_auth_method "
            "private_key_jwt"
        )
    for key in (client.jwks or {}).get("keys", []):
        leaked = [m for m in _PRIVATE_JWK_MEMBERS if m in key]
        if leaked:
            raise ConformanceError(
                f"client {cid!r}: jwks must be public-only; private member(s) "
                f"{', '.join(leaked)} are not accepted"
            )


def _validate_client(client: SeedClient) -> None:
    cid = client.client_id
    if client.name == "":
        raise ConformanceError(f"client {cid!r}: name must not be empty")
    method = client.token_endpoint_auth_method
    if method is not None and method not in AUTH_METHODS:
        raise ConformanceError(
            f"client {cid!r}: token_endpoint_auth_method {method!r} is not supported"
        )
    if client.client_secret == "":
        raise ConformanceError(f"client {cid!r}: client_secret must not be empty")
    if method == "tls_client_auth":
        if not client.tls_client_auth_subject_dn:
            raise ConformanceError(
                f"client {cid!r}: tls_client_auth requires tls_client_auth_subject_dn"
            )
        if client.client_secret is not None:
            raise ConformanceError(
                f"client {cid!r}: tls_client_auth must not carry a client_secret"
            )
    elif client.tls_client_auth_subject_dn == "":
        raise ConformanceError(f"client {cid!r}: tls_client_auth_subject_dn must not be empty")
    # The Subject DN is the value compared byte-exactly against the proxy's
    # `X-SSL-Client-S-DN` header at auth time, so it gets the same shared
    # shape check (max length, no control characters) as RFC 7591 and the
    # admin API rather than a local non-empty-only test.
    dn_error = validate_subject_dn(method or "", client.tls_client_auth_subject_dn)
    if dn_error is not None:
        raise ConformanceError(f"client {cid!r}: {dn_error}")
    for field_name, value in (
        ("id_token_signed_response_alg", client.id_token_signed_response_alg),
        ("introspection_signed_response_alg", client.introspection_signed_response_alg),
    ):
        # The contract marks these two as advisory (validate-only): the value
        # must be RS256 when present but is not persisted — the Client model
        # has no column for them.
        if value is not None and value != "RS256":
            raise ConformanceError(f"client {cid!r}: {field_name} {value!r} is not RS256")
    # Logout targets follow the same intake rules as sibling paths, not the
    # lax `^https?://...$` shape regex: the server POSTs the RS256-signed
    # logout_token to `backchannel_logout_uri` itself, so it must be https
    # with a public host (SSRF-class guard), while the redirect-style URIs
    # must be http(s) without a fragment. Conformance seed loading is the one
    # place the loopback `http://` exception applies (D4) — the contract's
    # logout receiver is `http://127.0.0.1:<port>/...` — and the outbound POST
    # guard is relaxed for that same shape only while conformance mode is on.
    if client.backchannel_logout_uri and not is_valid_backchannel_logout_uri(
        client.backchannel_logout_uri, allow_insecure_loopback=True
    ):
        raise ConformanceError(
            f"client {cid!r}: invalid logout URI {client.backchannel_logout_uri!r}"
        )
    if client.frontchannel_logout_uri and not is_valid_redirect_uri(client.frontchannel_logout_uri):
        raise ConformanceError(
            f"client {cid!r}: invalid logout URI {client.frontchannel_logout_uri!r}"
        )
    for uri in client.post_logout_redirect_uris:
        if not is_valid_redirect_uri(uri):
            raise ConformanceError(f"client {cid!r}: invalid logout URI {uri!r}")

    _validate_client_jwks(client)

    if client.is_public():
        if client.client_secret is not None:
            raise ConformanceError(f"client {cid!r}: a public client must not carry a secret")
        if method is not None and method != "none":
            raise ConformanceError(f"client {cid!r}: a public client must use method none")
    elif method == "private_key_jwt":
        if client.client_secret is not None:
            raise ConformanceError(
                f"client {cid!r}: a private_key_jwt client must not carry a client_secret"
            )
    elif method == "tls_client_auth":
        pass  # Authentication is by client certificate, not a shared secret.
    elif client.client_secret is None:
        raise ConformanceError(
            f"client {cid!r}: a confidential client needs client_secret (or set public: true)"
        )

    if not client.redirect_uris:
        raise ConformanceError(f"client {cid!r}: redirect_uris must not be empty")
    for uri in client.redirect_uris:
        _validate_redirect_uri(cid, uri)
    for scope in client.scopes or []:
        if not scope or any(ch.isspace() for ch in scope):
            raise ConformanceError(f"client {cid!r}: invalid scope {scope!r}")
    for grant in client.grant_types or []:
        if grant not in GRANT_TYPES:
            raise ConformanceError(f"client {cid!r}: unsupported grant type {grant!r}")


# ── Mode switch and production guard ──────────────────────────────────────────


def mode_from_env(env: Mapping[str, str]) -> Path | None:
    """Decide whether conformance mode is on.

    Returns the seed path when on. An ambiguous `OAUTH2_CONFORMANCE_MODE`
    value or a missing seed path is an error (fail closed). A seed path
    without the mode switch is ignored: with the mode off nothing is exposed.
    """
    mode = env.get(MODE_ENV, "").strip().lower()
    if mode in ("", "0", "false"):
        return None
    if mode not in ("1", "true"):
        raise ConformanceError(
            f"{MODE_ENV}={mode!r} is not a recognized value; use 1 to enable or unset it"
        )
    path = env.get(SEED_ENV, "").strip()
    if not path:
        raise ConformanceError(f"{MODE_ENV}=1 requires {SEED_ENV} to point at a seed file")
    return Path(path)


def _is_in_memory_sqlite(database_url: str) -> bool:
    try:
        url = make_url(database_url)
    except Exception:
        return False
    # Only the plain private `:memory:` database; file URIs (even `mode=memory`
    # shared-cache ones) are refused rather than reasoned about.
    return url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:")


def check_not_production(env: Mapping[str, str], config: Config) -> None:
    """Refuse to run conformance mode under a production-like configuration.

    Aborts when a profile variable (`OAUTH2_ENV`, `APP_ENV`, ...) names
    anything other than a known non-production environment, when the database
    is not process-local in-memory SQLite (seed data must never reach a shared
    or production store), or when a real signing key is configured.
    """
    for var in PROFILE_ENV_VARS:
        value = env.get(var)
        if value is None:
            continue
        name = value.strip().lower()
        if name and name not in NON_PRODUCTION_ENV_NAMES:
            raise ConformanceError(
                f"conformance mode refused: {var}={value!r} is not a known non-production "
                f"environment (allowed: {', '.join(NON_PRODUCTION_ENV_NAMES)})"
            )
    if not _is_in_memory_sqlite(config.database_url):
        raise ConformanceError(
            "conformance mode refused: it requires an in-memory database "
            "(OAUTH2_DATABASE_URL=sqlite+aiosqlite://) so seeded test credentials are "
            "never persisted to a shared or production store"
        )
    if config.id_token_private_key_pem:
        raise ConformanceError(
            "conformance mode refused: a real signing key is configured; the mode "
            "generates its own throwaway keys under the seeded kid"
        )


def seed_from_env(env: Mapping[str, str], config: Config) -> Seed | None:
    """The one entry point used at startup: `None` when the mode is off,
    otherwise the validated seed. Every failure is a `ConformanceError`."""
    path = mode_from_env(env)
    if path is None:
        return None
    check_not_production(env, config)
    return Seed.load(path)


# ── Applying the seed ─────────────────────────────────────────────────────────


@dataclass
class Applied:
    clients: int
    users: int
    signing_keys: list[SigningKey]

    def readiness(self, keyset: KeySet) -> dict:
        """Public readiness detail: counts and the *active* signing key ids,
        never credentials or key material.

        The ids come from `keyset.active_keys()`, not `self.signing_keys`:
        the contract's example seed carries no `signingKeys`, so the server's
        active key (seeded at startup, e.g. `hs256-initial`) is what is actually
        signing tokens. Reporting only seed-provisioned ids would yield `[]`
        there (OPS-3.2-ready-conformance-detail). Ids only — no key bytes.
        """
        return {
            "seed_applied": True,
            "clients": self.clients,
            "users": self.users,
            "signing_key_ids": [k.kid for k in keyset.active_keys()],
        }


async def apply_seed(
    seed: Seed, storage: Storage, keyset: KeySet, *, seal_master: str | None = None
) -> Applied:
    """Apply `seed` to `storage` and provision its signing keys into `keyset`.

    The first failure raises `ConformanceError` (the caller must not start
    serving). Key material is generated here and never read from the seed.
    A client or user that already exists is a conflict, never a silent merge.
    """
    now = datetime.now(UTC)
    signing_keys = [generate_signing_key(spec.alg, spec.kid) for spec in seed.signing_keys]
    if not any(k.algorithm == "RS256" for k in signing_keys):
        signing_keys.append(generate_signing_key("RS256", DEFAULT_RS256_KID))

    for seeded in seed.clients:
        public = seeded.is_public()
        if await storage.get_client(seeded.client_id) is not None:
            raise ConformanceError(f"seeding client {seeded.client_id!r} failed: already exists")
        # Seeded secrets are stored like any other: a verifier, plus sealed
        # HMAC key material when the caller supplies the server key.
        secret_verifier_value = (
            secret_verifier(seeded.client_secret) if seeded.client_secret else ""
        )
        sealed_secret_key = (
            seal(seeded.client_secret, derive_seal_key(seal_master), seeded.client_id)
            if seeded.client_secret and seal_master
            else ""
        )
        client = Client(
            id=uuid.uuid4().hex,
            client_id=seeded.client_id,
            client_secret=secret_verifier_value,
            client_secret_key=sealed_secret_key,
            redirect_uris=json.dumps(seeded.redirect_uris),
            grant_types=json.dumps(seeded.grant_types or list(DEFAULT_GRANT_TYPES)),
            scope=" ".join(seeded.scopes) if seeded.scopes else DEFAULT_CLIENT_SCOPE,
            name=seeded.name or seeded.client_id,
            created_at=now,
            updated_at=now,
            token_endpoint_auth_method=(
                "none" if public else seeded.token_endpoint_auth_method or "client_secret_basic"
            ),
            jwks=json.dumps(seeded.jwks) if seeded.jwks is not None else "",
            tls_client_certificate_subject_dn=seeded.tls_client_auth_subject_dn or "",
            backchannel_logout_uri=seeded.backchannel_logout_uri,
            backchannel_logout_session_required=seeded.backchannel_logout_session_required,
            frontchannel_logout_uri=seeded.frontchannel_logout_uri,
            frontchannel_logout_session_required=seeded.frontchannel_logout_session_required,
            post_logout_redirect_uris=(
                json.dumps(seeded.post_logout_redirect_uris)
                if seeded.post_logout_redirect_uris
                else ""
            ),
        )
        await storage.save_client(client)

    for seeded_user in seed.users:
        if await storage.get_user_by_username(seeded_user.username) is not None:
            raise ConformanceError(f"seeding user {seeded_user.username!r} failed: already exists")
        await storage.save_user(
            User(
                id=uuid.uuid4().hex,
                username=seeded_user.username,
                password_hash=await hash_password_async(seeded_user.password),
                email=seeded_user.email or f"{seeded_user.username}@conformance.invalid",
            )
        )

    # Each seeded key becomes the current key for its algorithm; the previous
    # current key stops being active immediately so the seeded kid is what is
    # published and used.
    for key in signing_keys:
        keyset.rotate(key, grace_secs=0)

    return Applied(clients=len(seed.clients), users=len(seed.users), signing_keys=signing_keys)
