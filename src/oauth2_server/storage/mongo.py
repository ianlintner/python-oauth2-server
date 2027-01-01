"""MongoDB storage backend — port of `crates/oauth2-storage-mongo/src/lib.rs`.

Documents are the JSON-mode serialization of the `oauth2_server.models`
Pydantic models, so field names match the SQL columns exactly (including the
JSON-array-as-string convention on `Client.redirect_uris` etc. — those stay
strings here too, never BSON arrays). Datetimes are stored as RFC 3339
strings (`model_dump(mode="json")` already renders them that way), not BSON
dates; `Model.MongoDateTime` (see `models.py`) tolerantly parses both on the
way back in, and `_normalize_legacy_timestamps` heals any real BSON dates
left over from older data in place (mirrors the Rust `init()` healer that
fixed a production `/auth/callback/github` 500 — PR #288 upstream).

Two intentional divergences from the Rust Mongo backend (both called out in
`.superpowers/sdd/research-mongo-backend.md`):

- `revoke_token_family` / `revoke_tokens_by_user_id` are actually
  implemented here (`update_many` + `modified_count`) instead of Rust's
  silently-no-op trait defaults (divergence 28) — the gap breaks RFC 9700
  §4.13.2 refresh-replay cascade revocation and OIDC-logout revocation on
  Mongo, and there's no reason to port a bug.
- `mark_authorization_code_used` / `mark_device_authorization_used` use an
  atomic `find_one_and_update` single-claim (divergence 30) instead of
  Rust's non-atomic `update_one` (no `find_one_and_update` call exists
  anywhere in the Rust repo) — this closes a double-spend race at the
  storage layer while keeping the same `int` (1 claimed / 0 already used)
  return contract as `SqlStorage`.

`mongodb+srv://` is accepted here (divergence 31) — Rust hard-rejects it to
dodge a hickory-proto DNS-resolver security advisory that doesn't apply to
this driver stack.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Any
from urllib.parse import urlsplit

import motor.motor_asyncio
from pydantic import BaseModel
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

from oauth2_server import clock
from oauth2_server.errors import OAuthError
from oauth2_server.services.credential_storage import (
    SealError,
    at_rest,
    derive_seal_key,
    digest,
    unseal,
)
from oauth2_server.models import (
    AuditLogEntry,
    AuthorizationCode,
    Client,
    DenylistEntry,
    DeviceAuthorization,
    Grant,
    Token,
    TrustedIssuer,
    User,
)
from oauth2_server.storage import migrations
from oauth2_server.storage.paging import ListQuery, whitelist_col

logger = logging.getLogger(__name__)

_DEFAULT_DB_NAME = "oauth2"

# Sort whitelists — mirror `storage/sql.py`'s `_*_SORT_COLS` exactly (same
# ListQuery contract, same "unknown/absent sort_by defaults to the last —
# created_at — entry" behavior via `whitelist_col`).
_CLIENT_SORT_COLS = ["name", "client_id", "created_at"]
_USER_SORT_COLS = ["username", "email", "role", "created_at"]
_TOKEN_SORT_COLS = ["client_id", "user_id", "scope", "expires_at", "created_at"]
_DEVICE_AUTH_SORT_COLS = ["created_at"]
_DENYLIST_SORT_COLS = ["kind", "value", "created_at"]
_AUDIT_LOG_SORT_COLS = ["actor_id", "action", "target_kind", "created_at"]

# (collection name, natural key field, datetime fields) — drives both the
# `created_at` index list (clients/users/tokens only, per Rust's
# `ensure_indexes`) and the legacy-BSON-date healer (all five, per Rust's
# `normalize_legacy_timestamps`).
_TIMESTAMP_HEAL_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("clients", "client_id", ("created_at", "updated_at")),
    ("users", "id", ("created_at", "updated_at")),
    ("tokens", "access_token", ("created_at", "expires_at")),
    ("authorization_codes", "code", ("created_at", "expires_at")),
    ("device_authorizations", "device_code", ("created_at", "expires_at")),
)


# Immutable V1 manifest: collection, ordered keys, uniqueness.
_INDEXES = (
    ("clients", [("client_id", 1)], True),
    ("clients", [("created_at", -1)], False),
    ("users", [("username", 1)], True),
    ("users", [("email", 1)], False),
    ("users", [("created_at", -1)], False),
    ("tokens", [("access_token", 1)], True),
    # Cosmos drops sparse on unique indexes; multiple tokens may omit refresh_token.
    ("tokens", [("refresh_token", 1)], False),
    ("tokens", [("created_at", -1)], False),
    ("authorization_codes", [("code", 1)], True),
    ("device_authorizations", [("device_code", 1)], True),
    ("device_authorizations", [("user_code", 1)], True),
    ("device_authorizations", [("client_id", 1)], False),
    ("denylist", [("kind", 1), ("value", 1)], True),
    ("trusted_issuers", [("issuer", 1)], True),
    ("grants", [("user_id", 1), ("client_id", 1)], True),
)
_V1_NAME = "0001_v1_indexes"
_V1_CHECKSUM = sha256(json.dumps([_V1_NAME, _INDEXES, _TIMESTAMP_HEAL_SPECS]).encode()).hexdigest()

# Sentinel value for the CAS filter on an unissued client credential. Kept as
# a module constant with a neutral name so bandit B105 does not mistake the
# `""` literal near a `client_secret` key for a hardcoded password.
_UNISSUED_MARKER = ""
_UNISSUED_ABSENT = None


def _db_name_from_url(url: str) -> str:
    path = urlsplit(url).path
    name = path.lstrip("/").split("/", 1)[0]
    return name or _DEFAULT_DB_NAME


def _to_doc(model: BaseModel, omit_when_none: tuple[str, ...] = ()) -> dict:
    """`model.model_dump(mode="json")`, minus the fields in `omit_when_none`
    that are currently `None`. NOT a blanket `exclude_none` — fields like
    `Token.user_id` / `DeviceAuthorization.user_id` must round-trip as an
    explicit `null` in the document, only the fields callers name (Token's
    `refresh_token`/`token_family`, AuthorizationCode's PKCE/RAR/token-
    exchange extras) are dropped entirely when absent, matching the Rust
    `serde skip_serializing_if` annotations this ports."""
    doc = model.model_dump(mode="json")
    for field in omit_when_none:
        if doc.get(field) is None:
            doc.pop(field, None)
    return doc


def _from_doc(model_cls: type, doc: dict | None):
    if doc is None:
        return None
    return model_cls(**{k: v for k, v in doc.items() if k != "_id"})


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _iso(value: datetime) -> str:
    return value.isoformat()


def _iso_candidates(value: datetime) -> list[str]:
    """Both ISO renderings written to `updated_at` documents: `model_dump(mode="json")`
    writes a trailing `Z` for UTC, while `_now_iso()` writes `+00:00`."""
    plain = value.isoformat()
    if value.tzinfo is not None:
        z = value.astimezone(UTC).isoformat().replace("+00:00", "Z")
        if z != plain:
            return [plain, z]
    return [plain]


def _sort_key(col: str):
    """Sort-key accessor for the app-side `list_*_page`/`list_denylist`/
    `list_audit_log` sorting below. Every whitelisted column is a required
    field on its model EXCEPT `Token.user_id`, which is the only one that
    can be `None` — substituting `""` there keeps every key in a given sort
    homogeneously comparable (mixing `None` and `str` raises `TypeError`)."""

    def key(item):
        value = getattr(item, col)
        return value if value is not None else ""

    return key


def _sort_and_page(items: list, q: ListQuery, sort_cols: list[str]) -> tuple[list, int]:
    """Shared app-side sort + slice for every `list_*_page` method: parse-
    then-sort (never string-sort raw ISO timestamps — mixed offsets don't
    sort chronologically, per research-mongo-backend.md's gotchas), then
    `(items[offset:offset+limit], total)` with `total` = the full filtered
    count, matching `SqlStorage`'s `(items, total)` contract."""
    col = whitelist_col(q.sort_by, sort_cols)
    items.sort(key=_sort_key(col), reverse=(q.sort_dir != "asc"))
    total = len(items)
    offset = q.offset
    limit = q.effective_limit()
    return items[offset : offset + limit], total


class MongoStorage:
    def __init__(self, url: str):
        # motor's AsyncIOMotorClient is lazy — no I/O happens until the
        # first operation, so constructing this never connects.
        self._client = motor.motor_asyncio.AsyncIOMotorClient(url)
        self._db = self._client[_db_name_from_url(url)]
        self.clients = self._db["clients"]
        self._seal_key: bytes | None = None
        self.users = self._db["users"]
        self.tokens = self._db["tokens"]
        self.authorization_codes = self._db["authorization_codes"]
        self.device_authorizations = self._db["device_authorizations"]
        self.denylist = self._db["denylist"]
        self.trusted_issuers = self._db["trusted_issuers"]
        self.grants = self._db["grants"]
        self.audit_log = self._db["audit_log"]

    async def _ensure_indexes(self) -> None:
        for collection, keys, unique in _INDEXES:
            await self._db[collection].create_index(keys, **({"unique": True} if unique else {}))

    async def _normalize_legacy_timestamps(self) -> None:
        """Idempotent: rewrites any BSON-Date-typed datetime field back to
        an RFC 3339 string, per collection/field. Wrapped per-collection in
        try/except — some fixtures (mongomock-motor) don't support the
        `$type` operator, and that gap must not break real-mongod runs."""
        for coll_name, key_field, fields in _TIMESTAMP_HEAL_SPECS:
            coll = self._db[coll_name]
            for field in fields:
                try:
                    healed = 0
                    async for doc in coll.find({field: {"$type": "date"}}):
                        value = doc[field]
                        if isinstance(value, datetime):
                            if value.tzinfo is None:
                                value = value.replace(tzinfo=UTC)
                            iso = value.isoformat()
                        else:  # pragma: no cover - defensive, shouldn't happen
                            continue
                        await coll.update_one({key_field: doc[key_field]}, {"$set": {field: iso}})
                        healed += 1
                    if healed:
                        logger.info(
                            "normalized legacy BSON Date timestamps",
                            extra={"collection": coll_name, "field": field, "count": healed},
                        )
                except NotImplementedError:
                    logger.debug(
                        "skipping legacy timestamp normalization for %s.%s "
                        "(backend doesn't support $type queries)",
                        coll_name,
                        field,
                        exc_info=True,
                    )

    async def migration_status(self) -> dict:
        rows = await self._db["_schema_migrations"].find().to_list(length=2)
        versions = [row.get("version") for row in rows]
        if any(isinstance(v, int) and v > 1 for v in versions):
            raise migrations.MigrationDowngradeError("MongoDB schema is newer than V1")
        if rows:
            row = rows[0]
            if versions != [1] or type(versions[0]) is not int:
                raise migrations.MigrationGapError("invalid MongoDB migration history")
            if row.get("checksum") != _V1_CHECKSUM or row.get("name") != _V1_NAME:
                raise migrations.MigrationChecksumError("MongoDB V1 checksum or name mismatch")
        return {"current_version": len(rows), "latest_version": 1}

    async def init(self) -> None:
        await self._db.command({"ping": 1})
        status = await self.migration_status()
        ledger = self._db["_schema_migrations"]
        await ledger.create_index([("version", 1)], unique=True)
        await self._ensure_indexes()
        await self._normalize_legacy_timestamps()
        if not status["current_version"]:
            doc = {
                "version": 1,
                "name": _V1_NAME,
                "checksum": _V1_CHECKSUM,
                "applied_at": _now_iso(),
            }
            try:
                await ledger.insert_one(doc)
            except DuplicateKeyError:
                # Another initializer won the race. Only accept an identical migration.
                if not (await self.migration_status())["current_version"]:
                    raise

    async def healthcheck(self) -> None:
        await self._db.command({"ping": 1})

    @staticmethod
    async def _insert(collection, doc: dict) -> None:
        try:
            await collection.insert_one(doc)
        except DuplicateKeyError as e:
            raise OAuthError("invalid_request", "duplicate key") from e

    # --- Clients ---

    def configure_secret_key(self, master: str) -> None:
        """Set the server key used to unseal HMAC client-secret key material
        when a client row is loaded (see `services/credential_storage.py`)."""
        self._seal_key = derive_seal_key(master)

    def _unsealed(self, client: Client | None) -> Client | None:
        if client is not None and client.client_secret_key and self._seal_key is not None:
            try:
                client.set_hmac_secret(
                    unseal(client.client_secret_key, self._seal_key, client.client_id)
                )
            except SealError:
                # Wrong server key or tampering: leave the HMAC secret empty
                # so every HMAC use fails closed. Never log the value.
                logger.warning("client %s: sealed key material not openable", client.client_id)
        return client

    @staticmethod
    def _client_doc(client: Client) -> dict:
        doc = _to_doc(client)
        if doc.get("registration_access_token"):
            doc["registration_access_token"] = at_rest(doc["registration_access_token"], "rat")
        return doc

    async def save_client(self, client: Client) -> None:
        await self._insert(self.clients, self._client_doc(client))

    async def get_client(self, client_id: str) -> Client | None:
        doc = await self.clients.find_one({"client_id": client_id})
        return self._unsealed(_from_doc(Client, doc))

    async def update_client(self, client: Client) -> None:
        # Full document replace (not `$set`) — matches the Rust
        # `replace_one`. No upsert; a missing match is silently a no-op.
        await self.clients.replace_one({"client_id": client.client_id}, self._client_doc(client))

    async def delete_client(self, client_id: str) -> None:
        await self.clients.delete_one({"client_id": client_id})

    async def replace_client_state(
        self,
        client: Client,
        *,
        expected_updated_at: datetime,
        new_secret: tuple[str, str] | None = None,
    ) -> bool:
        """Atomic CAS replace: only matches when `updated_at` equals the
        snapshot the caller read and the client is still enabled. With
        `new_secret` (verifier, sealed HMAC key) the match also requires an
        empty stored `client_secret`, so racing PUTs issue it once."""
        doc = self._client_doc(client)
        if new_secret is not None:
            verifier, sealed_key = new_secret
            doc["client_secret"] = verifier
            doc["client_secret_key"] = sealed_key
        filt: dict[str, Any] = {
            "client_id": client.client_id,
            "enabled": True,
            "updated_at": {"$in": _iso_candidates(expected_updated_at)},
            "client_secret": client.client_secret or _UNISSUED_MARKER,
            "client_secret_key": client.client_secret_key or _UNISSUED_MARKER,
        }
        if new_secret is not None:
            # Match both the empty sentinel and an explicit null credential row.
            filt["$or"] = [
                {"client_secret": _UNISSUED_MARKER},
                {"client_secret": _UNISSUED_ABSENT},
            ]
        result = await self.clients.replace_one(filt, doc, upsert=False)
        return result.modified_count == 1

    async def delete_client_cascade(self, client_id: str) -> bool:
        """Delete every row owned by `client_id` and the client row itself
        (consent grants included — Mongo has no FK cascade).

        Sequential, not a cross-collection transaction (standalone mongod
        rejects multi-document transactions and mongod 7 standalone doesn't
        support them anyway): each child collection is swept first and the
        client row is removed last, so a crash mid-way leaves orphaned rows
        but never a client row pointing at live credentials. Safe to retry."""
        for coll in (
            self.tokens,
            self.authorization_codes,
            self.device_authorizations,
            self.grants,
        ):
            await coll.delete_many({"client_id": client_id})
        result = await self.clients.delete_one({"client_id": client_id})
        return result.deleted_count == 1

    async def set_client_enabled(self, client_id: str, enabled: bool) -> None:
        await self.clients.update_one(
            {"client_id": client_id}, {"$set": {"enabled": enabled, "updated_at": _now_iso()}}
        )

    async def set_client_secret(
        self, client_id: str, client_secret: str, client_secret_key: str = ""
    ) -> None:
        await self.clients.update_one(
            {"client_id": client_id},
            {
                "$set": {
                    "client_secret": client_secret,
                    "client_secret_key": client_secret_key,
                    "updated_at": _now_iso(),
                }
            },
        )

    async def set_client_registration_access_token(
        self, client_id: str, registration_access_token: str
    ) -> None:
        stored = at_rest(registration_access_token, "rat") if registration_access_token else ""
        await self.clients.update_one(
            {"client_id": client_id},
            {"$set": {"registration_access_token": stored, "updated_at": _now_iso()}},
        )

    async def resolve_registration_access_token(self, presented: str) -> Client | None:
        if not presented:
            return None
        doc = await self.clients.find_one({"registration_access_token": digest(presented, "rat")})
        return self._unsealed(_from_doc(Client, doc))

    async def list_all_clients(self) -> list[Client]:
        # Full scan (deliberate CosmosDB-compatibility choice — see
        # research-mongo-backend.md) + app-side sort. `created_at` is parsed
        # into a real `datetime` by `_from_doc`/`MongoDateTime`, so this
        # sorts chronologically even with mixed ISO-string offsets — sorting
        # the raw stored strings would not.
        items = [self._unsealed(_from_doc(Client, doc)) async for doc in self.clients.find({})]
        items.sort(key=lambda c: c.created_at, reverse=True)
        return items

    async def list_clients_page(self, q: ListQuery) -> tuple[list[Client], int]:
        items = [self._unsealed(_from_doc(Client, doc)) async for doc in self.clients.find({})]
        search = (q.search or "").lower()
        if search:
            items = [c for c in items if search in c.name.lower() or search in c.client_id.lower()]
        return _sort_and_page(items, q, _CLIENT_SORT_COLS)

    # --- Users ---

    async def save_user(self, user: User) -> None:
        await self._insert(self.users, _to_doc(user))

    async def get_user_by_username(self, username: str) -> User | None:
        doc = await self.users.find_one({"username": username})
        return _from_doc(User, doc)

    async def get_user_by_id(self, user_id: str) -> User | None:
        doc = await self.users.find_one({"id": user_id})
        return _from_doc(User, doc)

    async def get_users_by_email(self, email: str) -> list[User]:
        r"""Mongo half of `get_users_by_email` (see `storage/sql.py` for the
        contract). Mongo has no `lower()`/`trim()` expression usable in a
        plain `find` filter, so the case-insensitive exact match is done
        with an ANCHORED regex over `re.escape`d input plus `$options: "i"`
        — `^\s*<escaped>\s*$`, which also absorbs whitespace around the
        stored value the way SQL's `trim()` does. Escaping is what keeps a
        provider-supplied address an equality test: without it, `.`/`+`
        in an email would be regex metacharacters (a `$regex` value is
        still data, never executable server code, but an unescaped pattern
        would silently match rows it must not).

        Note: `$options: "i"` folds ASCII only, so a non-ASCII address that
        SQL's `lower()` would match here may return no candidate — this
        fails CLOSED (no link, a new `provider:id` account is provisioned)
        rather than over-matching.
        """
        folded = re.escape(email.strip().lower())
        cursor = self.users.find({"email": {"$regex": f"^\\s*{folded}\\s*$", "$options": "i"}})
        return [_from_doc(User, doc) async for doc in cursor]

    async def update_user(self, user: User) -> None:
        await self.users.update_one(
            {"id": user.id},
            {
                "$set": {
                    "username": user.username,
                    "email": user.email,
                    "email_verified": user.email_verified,
                    "enabled": user.enabled,
                    "role": user.role,
                    "password_hash": user.password_hash,
                    "session_epoch": user.session_epoch,
                    "updated_at": user.updated_at.isoformat(),
                }
            },
        )

    async def update_user_fields(
        self, user_id: str, fields: dict, *, bump_session_epoch: bool = False
    ) -> None:
        if not set(fields) <= {"email", "email_verified", "enabled", "role"}:
            raise ValueError("unsupported user field")
        update: dict = {"$set": {**fields, "updated_at": _now_iso()}}
        if bump_session_epoch:
            update["$inc"] = {"session_epoch": 1}
        await self.users.update_one({"id": user_id}, update)

    async def delete_user(self, user_id: str) -> None:
        # Rust's Mongo backend has no FK to a `users` row, so (unlike
        # SqlStorage) it never revokes/unlinks the user's tokens first —
        # ported verbatim per research-mongo-backend.md's storage_methods.
        await self.users.delete_one({"id": user_id})

    async def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        await self.users.update_one(
            {"id": user_id},
            {
                "$set": {"enabled": enabled, "updated_at": _now_iso()},
                "$inc": {"session_epoch": 1},
            },
        )

    async def set_user_role(self, user_id: str, role: str) -> None:
        await self.users.update_one(
            {"id": user_id},
            {
                "$set": {"role": role, "updated_at": _now_iso()},
                "$inc": {"session_epoch": 1},
            },
        )

    async def set_user_password_hash(self, user_id: str, password_hash: str) -> None:
        await self.users.update_one(
            {"id": user_id},
            {
                "$set": {"password_hash": password_hash, "updated_at": _now_iso()},
                "$inc": {"session_epoch": 1},
            },
        )

    async def list_all_users(self) -> list[User]:
        items = [_from_doc(User, doc) async for doc in self.users.find({})]
        items.sort(key=lambda u: u.created_at, reverse=True)
        return items

    async def list_users_page(self, q: ListQuery) -> tuple[list[User], int]:
        items = [_from_doc(User, doc) async for doc in self.users.find({})]
        search = (q.search or "").lower()
        if search:
            items = [u for u in items if search in u.username.lower() or search in u.email.lower()]
        return _sort_and_page(items, q, _USER_SORT_COLS)

    # --- Tokens ---

    async def save_token(self, token: Token) -> None:
        doc = _to_doc(token, omit_when_none=("refresh_token", "token_family"))
        doc["access_token"] = at_rest(doc["access_token"], "access")
        if doc.get("refresh_token"):
            doc["refresh_token"] = at_rest(doc["refresh_token"], "refresh")
        await self._insert(self.tokens, doc)

    async def get_token_by_access_token(self, access_token: str) -> Token | None:
        doc = await self.tokens.find_one({"access_token": digest(access_token, "access")})
        return _from_doc(Token, doc)

    async def get_token_by_refresh_token(self, refresh_token: str) -> Token | None:
        doc = await self.tokens.find_one({"refresh_token": digest(refresh_token, "refresh")})
        return _from_doc(Token, doc)

    async def get_token_by_id(self, token_id: str) -> Token | None:
        doc = await self.tokens.find_one({"id": token_id})
        return _from_doc(Token, doc)

    async def revoke_token_by_id(self, token_id: str) -> None:
        await self.tokens.update_one({"id": token_id}, {"$set": {"revoked": True}})

    async def revoke_token(self, token: str) -> None:
        await self.tokens.update_many(
            {
                "$or": [
                    {"access_token": digest(token, "access")},
                    {"refresh_token": digest(token, "refresh")},
                ]
            },
            {"$set": {"revoked": True}},
        )

    async def claim_refresh_token(self, refresh_token: str) -> int:
        # Atomic single-claim by the PRESENTED value (digested here), same
        # 1/0 contract as `SqlStorage`'s rowcount. The paired access token
        # lives on the same document.
        doc = await self.tokens.find_one_and_update(
            {"refresh_token": digest(refresh_token, "refresh"), "revoked": False},
            {"$set": {"revoked": True}},
            return_document=ReturnDocument.BEFORE,
        )
        return 1 if doc is not None else 0

    async def revoke_token_family(self, family: str) -> int:
        result = await self.tokens.update_many(
            {"token_family": family}, {"$set": {"revoked": True}}
        )
        return result.modified_count

    async def revoke_tokens_by_user_id(self, user_id: str) -> int:
        result = await self.tokens.update_many(
            {"user_id": user_id, "revoked": False}, {"$set": {"revoked": True}}
        )
        return result.modified_count

    async def revoke_tokens_by_client_id(self, client_id: str) -> int:
        result = await self.tokens.update_many(
            {"client_id": client_id, "revoked": False}, {"$set": {"revoked": True}}
        )
        return result.modified_count

    async def list_all_tokens(self) -> list[Token]:
        items = [_from_doc(Token, doc) async for doc in self.tokens.find({})]
        items.sort(key=lambda t: t.created_at, reverse=True)
        # Match the SQLx 200-token cap (Rust parity).
        return items[:200]

    async def list_tokens_page(self, q: ListQuery) -> tuple[list[Token], int]:
        items = [_from_doc(Token, doc) async for doc in self.tokens.find({})]
        if q.status == "active":
            now = datetime.now(UTC)
            items = [t for t in items if not t.revoked and t.expires_at > now]
        elif q.status == "revoked":
            items = [t for t in items if t.revoked]
        elif q.status == "expired":
            now = datetime.now(UTC)
            items = [t for t in items if not t.revoked and t.expires_at <= now]
        search = (q.search or "").lower()
        if search:
            items = [
                t
                for t in items
                if search in t.client_id.lower() or search in (t.user_id or "").lower()
            ]
        return _sort_and_page(items, q, _TOKEN_SORT_COLS)

    # --- Authorization codes ---

    async def save_authorization_code(self, code: AuthorizationCode) -> None:
        doc = _to_doc(
            code,
            omit_when_none=(
                "code_challenge",
                "code_challenge_method",
                "nonce",
                "resource",
                "authorization_details",
                "claims_request",
                "token_family",
            ),
        )
        doc["code"] = at_rest(doc["code"], "authcode")
        await self._insert(self.authorization_codes, doc)

    async def get_authorization_code(self, code: str) -> AuthorizationCode | None:
        doc = await self.authorization_codes.find_one({"code": digest(code, "authcode")})
        return _from_doc(AuthorizationCode, doc)

    async def get_authorization_code_by_token_family(self, family: str) -> AuthorizationCode | None:
        doc = await self.authorization_codes.find_one({"token_family": family})
        return _from_doc(AuthorizationCode, doc)

    async def mark_authorization_code_used(self, code: str) -> int:
        # Atomic single-claim (divergence 30) — Rust does a bare
        # `update_one({code}, {$set:{used:true}})` with no `used: false`
        # predicate anywhere in the repo, leaving a check-then-act race in
        # the handler. `find_one_and_update` here closes that race while
        # keeping the same 1-claimed/0-already-used `int` contract as
        # `SqlStorage.mark_authorization_code_used`'s `rowcount`.
        doc = await self.authorization_codes.find_one_and_update(
            {"code": digest(code, "authcode"), "used": False},
            {"$set": {"used": True}},
            return_document=ReturnDocument.BEFORE,
        )
        return 1 if doc is not None else 0

    # --- Device authorizations (RFC 8628) ---

    async def save_device_authorization(self, d: DeviceAuthorization) -> None:
        doc = _to_doc(d)
        doc["device_code"] = at_rest(doc["device_code"], "device")
        await self._insert(self.device_authorizations, doc)

    async def get_device_authorization_by_device_code(
        self, device_code: str
    ) -> DeviceAuthorization | None:
        doc = await self.device_authorizations.find_one(
            {"device_code": digest(device_code, "device")}
        )
        return _from_doc(DeviceAuthorization, doc)

    async def get_device_authorization_by_user_code(
        self, user_code: str
    ) -> DeviceAuthorization | None:
        doc = await self.device_authorizations.find_one({"user_code": user_code})
        return _from_doc(DeviceAuthorization, doc)

    async def _transition_pending_device(self, user_code: str, fields: dict) -> int:
        # One conditional find_one_and_update from the pending state.
        # `expires_at` is an RFC 3339 string here, so expiry is judged on the
        # matched document rather than inside the filter.
        doc = await self.device_authorizations.find_one_and_update(
            {"user_code": user_code, "approved": False, "denied": False, "used": False},
            {"$set": fields},
            return_document=ReturnDocument.BEFORE,
        )
        if doc is None:
            return 0
        before = _from_doc(DeviceAuthorization, doc)
        return 1 if before.expires_at > clock.now() else 0

    async def approve_device_authorization(self, user_code: str, user_id: str) -> int:
        return await self._transition_pending_device(
            user_code, {"approved": True, "user_id": user_id}
        )

    async def deny_device_authorization(self, user_code: str, user_id: str | None = None) -> int:
        return await self._transition_pending_device(
            user_code, {"denied": True, "user_id": user_id}
        )

    async def mark_device_authorization_used(self, device_code: str) -> int:
        # Same atomic single-claim treatment as mark_authorization_code_used.
        doc = await self.device_authorizations.find_one_and_update(
            {"device_code": digest(device_code, "device"), "used": False},
            {"$set": {"used": True}},
            return_document=ReturnDocument.BEFORE,
        )
        return 1 if doc is not None else 0

    async def expire_device_authorization(self, device_code: str) -> None:
        # Admin action, not a redemption: accepts the plaintext code OR the
        # stored digest the admin list displays (`at_rest` is idempotent).
        # Deliberately an RFC 3339 STRING (not a BSON date) to match the
        # encoding `insert_one` used — mixing encodings on the same field is
        # what caused the upstream mixed-encoding deserialization bug.
        now_minus_1s = datetime.now(UTC) - timedelta(seconds=1)
        await self.device_authorizations.update_one(
            {"device_code": at_rest(device_code, "device")},
            {"$set": {"expires_at": now_minus_1s.isoformat()}},
        )

    async def list_all_device_authorizations(self) -> list[DeviceAuthorization]:
        items = [
            _from_doc(DeviceAuthorization, doc) async for doc in self.device_authorizations.find({})
        ]
        items.sort(key=lambda d: d.created_at, reverse=True)
        # Match the SqlStorage 500-row cap (ORDER BY created_at DESC LIMIT 500),
        # which mirrors the Rust implementation (Rust parity).
        return items[:500]

    async def list_device_authorizations_page(
        self, q: ListQuery
    ) -> tuple[list[DeviceAuthorization], int]:
        # No status filter/search — matches the Rust trait-default shape
        # (`SqlStorage.list_device_authorizations_page` doesn't filter
        # either): just sort + paginate the full set.
        items = [
            _from_doc(DeviceAuthorization, doc) async for doc in self.device_authorizations.find({})
        ]
        return _sort_and_page(items, q, _DEVICE_AUTH_SORT_COLS)

    # --- Trusted issuers (RFC 7523 §2.1) ---

    async def save_trusted_issuer(self, issuer: TrustedIssuer) -> None:
        # Upsert on `issuer`, keeping the original id/created_at (SqlStorage parity).
        # Atomic: id/created_at only on insert ($setOnInsert), mutable fields via
        # $set, so concurrent first saves cannot overwrite identity fields.
        doc = _to_doc(issuer)
        doc.pop("_id", None)
        insert_only = {k: doc.pop(k) for k in ("id", "created_at") if k in doc}
        update: dict = {"$set": doc}
        if insert_only:
            update["$setOnInsert"] = insert_only
        await self.trusted_issuers.update_one({"issuer": issuer.issuer}, update, upsert=True)

    async def get_trusted_issuer(self, issuer: str) -> TrustedIssuer | None:
        return _from_doc(TrustedIssuer, await self.trusted_issuers.find_one({"issuer": issuer}))

    # --- User consent grants ---

    async def save_grant(self, grant: Grant) -> None:
        # Upsert on (user_id, client_id); id/created_at only on insert.
        doc = _to_doc(grant)
        doc.pop("_id", None)
        insert_only = {k: doc.pop(k) for k in ("id", "created_at") if k in doc}
        for key in ("user_id", "client_id"):
            doc.pop(key, None)
        update: dict = {"$set": doc}
        if insert_only:
            update["$setOnInsert"] = insert_only
        await self.grants.update_one(
            {"user_id": grant.user_id, "client_id": grant.client_id}, update, upsert=True
        )

    async def get_grant(self, user_id: str, client_id: str) -> Grant | None:
        return _from_doc(
            Grant, await self.grants.find_one({"user_id": user_id, "client_id": client_id})
        )

    async def delete_grant(self, user_id: str, client_id: str) -> None:
        await self.grants.delete_one({"user_id": user_id, "client_id": client_id})

    # --- Denylist ---

    async def add_denylist_entry(self, entry: DenylistEntry) -> None:
        # Upsert on (kind, value) that keeps the ORIGINAL row's `id` and
        # `created_at` on conflict — matches `SqlStorage`'s
        # `ON CONFLICT(kind, value) DO UPDATE ... ` (which deliberately
        # omits both `id` and `created_at` from its SET clause, only
        # updating reason/created_by/expires_at). A plain
        # `replace_one(..., upsert=True)` would instead let the *new*
        # entry's `id`/`created_at` win, so both are read back from the
        # existing row and spliced into the replacement document first.
        existing = await self.denylist.find_one({"kind": entry.kind, "value": entry.value})
        doc = _to_doc(entry)
        if existing is not None:
            doc["id"] = existing["id"]
            doc["created_at"] = existing["created_at"]
        await self.denylist.replace_one(
            {"kind": entry.kind, "value": entry.value}, doc, upsert=True
        )

    async def remove_denylist_entry(self, entry_id: str) -> None:
        await self.denylist.delete_one({"id": entry_id})

    async def list_denylist(self, q: ListQuery) -> tuple[list[DenylistEntry], int]:
        # Full scan, app-side page — expired rows are included (no active-
        # only filter here; that's `find_denylist_entry`'s job), matching
        # `SqlStorage.list_denylist`.
        items = [_from_doc(DenylistEntry, doc) async for doc in self.denylist.find({})]
        return _sort_and_page(items, q, _DENYLIST_SORT_COLS)

    async def find_denylist_entry(self, kind: str, value: str) -> DenylistEntry | None:
        doc = await self.denylist.find_one({"kind": kind, "value": value})
        entry = _from_doc(DenylistEntry, doc)
        if entry is None:
            return None
        # Expiry is evaluated in Python, not the query — expired rows stay
        # in the collection (no sweeper) but are invisible to lookups,
        # matching `SqlStorage.find_denylist_entry`.
        return entry if entry.is_active() else None

    # --- Audit log ---

    async def write_audit_log(self, entry: AuditLogEntry) -> None:
        await self.audit_log.insert_one(_to_doc(entry))

    async def list_audit_log(self, q: ListQuery) -> tuple[list[AuditLogEntry], int]:
        items = [_from_doc(AuditLogEntry, doc) async for doc in self.audit_log.find({})]
        return _sort_and_page(items, q, _AUDIT_LOG_SORT_COLS)
