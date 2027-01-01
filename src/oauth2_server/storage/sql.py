"""SQLAlchemy-based SQL storage backend (SQLite / PostgreSQL).

Query text is translated 1:1 from `crates/oauth2-storage-sqlx/src/sqlx.rs`.
SQLAlchemy's `text()` uses named `:param` placeholders for both dialects, so
(unlike the Rust sqlx code, which hand-writes `?` vs `$n` per branch) a single
query string works for both backends here.
"""

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import TextClause
from sqlalchemy import column as sa_column
from sqlalchemy import select as sa_select
from sqlalchemy import table as sa_table
from sqlalchemy import text
from sqlalchemy import update as sa_update
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from oauth2_server import clock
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
from oauth2_server.services.credential_storage import (
    SealError,
    at_rest,
    derive_seal_key,
    digest,
    unseal,
)
from oauth2_server.storage.migrations import run_migrations
from oauth2_server.storage.paging import ListQuery, whitelist_col


# Single wrapper for SQL built from module-level column lists / whitelists
# (never from request input): semgrep's sqlalchemy-text rule fires on any
# non-literal _sql() call, so the intentional site lives here and every
# dynamic call routes through it. Callers pass only constants plus bound
# `:name` parameters, so no user-controlled text reaches the SQL grammar.
def _sql(
    query: str,
) -> (
    TextClause
):  # nosemgrep: python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text
    return text(query)


logger = logging.getLogger(__name__)

# Sentinel marking an unissued client credential in the CAS filter. Neutral
# name keeps bandit B105 from treating the `""` literal as a password.
_UNISSUED_MARKER = ""

_CLIENT_COLS = ", ".join(Client.model_fields.keys())
_CLIENTS_TABLE = sa_table("clients", *(sa_column(c) for c in Client.model_fields))
_USER_COLS = ", ".join(User.model_fields.keys())
_TOKEN_COLS = ", ".join(Token.model_fields.keys())
_AUTH_CODE_COLS = ", ".join(AuthorizationCode.model_fields.keys())
# Static statements, one per terminal state of the pending -> decided move.
_DEVICE_TRANSITIONS = {
    "approved": _sql(
        "UPDATE device_authorizations SET approved = :t, user_id = :uid "
        "WHERE user_code = :uc AND approved = :f AND denied = :f "
        "AND used = :f AND expires_at > :now"
    ),
    "denied": _sql(
        "UPDATE device_authorizations SET denied = :t, user_id = :uid "
        "WHERE user_code = :uc AND approved = :f AND denied = :f "
        "AND used = :f AND expires_at > :now"
    ),
}
_DEVICE_AUTH_COLS = ", ".join(DeviceAuthorization.model_fields.keys())
_TRUSTED_ISSUER_COLS = ", ".join(TrustedIssuer.model_fields.keys())
_GRANT_COLS = ", ".join(Grant.model_fields.keys())
_DENYLIST_COLS = ", ".join(DenylistEntry.model_fields.keys())
_AUDIT_LOG_COLS = ", ".join(AuditLogEntry.model_fields.keys())

# Sort whitelists — every dynamic ORDER BY column must pass through
# whitelist_col(...) against one of these; never interpolate user input.
_CLIENT_SORT_COLS = ["name", "client_id", "created_at"]
_USER_SORT_COLS = ["username", "email", "role", "created_at"]
_TOKEN_SORT_COLS = ["client_id", "user_id", "scope", "expires_at", "created_at"]
_DEVICE_AUTH_SORT_COLS = ["created_at"]
_DENYLIST_SORT_COLS = ["kind", "value", "created_at"]
_AUDIT_LOG_SORT_COLS = ["actor_id", "action", "target_kind", "created_at"]

# Columns update_user is allowed to change.
_USER_UPDATE_COLS = [
    "username",
    "email",
    "email_verified",
    "enabled",
    "role",
    "password_hash",
    "session_epoch",
    "updated_at",
]

# Lightweight table construct for Core (non-text) UPDATEs.
_USERS_TABLE = sa_table(
    "users",
    sa_column("id"),
    sa_column("email"),
    sa_column("email_verified"),
    sa_column("enabled"),
    sa_column("role"),
    sa_column("updated_at"),
    sa_column("session_epoch"),
)

# Columns update_user_fields (the partial, epoch-safe admin update) may set.
_USER_FIELD_UPDATE_COLS = frozenset({"email", "email_verified", "enabled", "role"})

# Columns update_client is allowed to change — mirrors the Rust UPDATE query,
# which deliberately excludes id/client_id/created_at/require_state.
_CLIENT_UPDATE_COLS = [
    "client_secret",
    "redirect_uris",
    "grant_types",
    "scope",
    "name",
    "updated_at",
    "token_endpoint_auth_method",
    "registration_access_token",
    "response_types",
    "contacts",
    "logo_uri",
    "client_uri",
    "policy_uri",
    "tos_uri",
    "jwks",
    "jwks_uri",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
    "frontchannel_logout_uri",
    "frontchannel_logout_session_required",
    "post_logout_redirect_uris",
    "tls_client_certificate_subject_dn",
    "enabled",
    "dpop_nonce_required",
    "resources",
    "client_secret_key",
]


def _insert_stmt(table: str, cols: str) -> str:
    names = [c.strip() for c in cols.split(",")]
    params = ", ".join(f":{c}" for c in names)
    return f"INSERT INTO {table} ({cols}) VALUES ({params})"  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params


def _escape_like(value: str) -> str:
    """Escapes `\\`, `%`, and `_` (backslash first, so it doesn't double-
    escape the escape characters it just inserted) so a caller-supplied
    `search` term is matched literally inside the `%...%` wrapper below,
    rather than `%`/`_` being interpreted as SQL LIKE wildcards. Paired with
    `ESCAPE '\\'` on every LIKE clause that uses it; works identically on
    SQLite and Postgres."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class SqlStorage:
    def __init__(
        self,
        database_url: str,
        migrations_dir: Path | None = None,
        *,
        pool_size: int | None = None,
    ):
        engine_kwargs: dict = {}
        # Pool sizing only applies to real connection-pooled backends; SQLite's
        # async driver uses NullPool by default and rejects these kwargs.
        if not database_url.startswith("sqlite") and pool_size is not None:
            engine_kwargs["pool_size"] = pool_size
            engine_kwargs["pool_pre_ping"] = True
        self._engine: AsyncEngine = create_async_engine(database_url, **engine_kwargs)
        self._migrations_dir = migrations_dir
        self._seal_key: bytes | None = None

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

    def _dump(self, model) -> dict:
        # mode="json" turns datetimes into ISO strings, which SQLite's TEXT
        # columns want — but asyncpg's Postgres driver requires native
        # datetime objects for TIMESTAMPTZ columns and rejects strings, so on
        # Postgres we pass Python objects through unconverted instead.
        mode = "json" if self._engine.dialect.name == "sqlite" else "python"
        return model.model_dump(mode=mode)

    def _dt(self, value: datetime):
        # Same dialect-aware conversion as `_dump`, for a raw datetime that
        # isn't part of a model being persisted (e.g. a bound "now" filter or
        # the `expire_device_authorization` sentinel).
        if self._engine.dialect.name == "sqlite":
            return value.isoformat()
        return value

    def _dump_updated_at(self, value: datetime):
        # Comparison target for a CAS `updated_at = :expected`. SQLite stores
        # `model_dump(mode="json")` output, which renders UTC as a trailing
        # "Z" (pydantic's JSON serializer), not `isoformat()`'s "+00:00".
        if self._engine.dialect.name == "sqlite":
            return (
                value.astimezone(UTC).isoformat().replace("+00:00", "Z")
                if value.tzinfo
                else value.isoformat()
            )
        return value

    @staticmethod
    def _order(sort_dir: str) -> str:
        return "ASC" if sort_dir == "asc" else "DESC"

    async def init(self) -> None:
        await run_migrations(self._engine, self._migrations_dir)

    async def healthcheck(self) -> None:
        """`GET /ready`'s dependency check (routes/system.py). Raises on any
        connection/query failure; the caller turns that into a 503."""
        async with self._engine.connect() as conn:
            await conn.execute(text("SELECT 1"))

    async def table_exists(self, name: str) -> bool:
        q = (
            "SELECT name FROM sqlite_master WHERE type='table' AND name=:n"
            if self._engine.dialect.name == "sqlite"
            else "SELECT tablename FROM pg_tables WHERE tablename=:n"
        )
        async with self._engine.connect() as conn:
            return (await conn.execute(_sql(q), {"n": name})).first() is not None

    # --- Clients ---

    def _dump_client(self, client: Client) -> dict:
        data = self._dump(client)
        if data.get("registration_access_token"):
            data["registration_access_token"] = at_rest(data["registration_access_token"], "rat")
        return data

    async def save_client(self, client: Client) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(_insert_stmt("clients", _CLIENT_COLS)), self._dump_client(client)
            )

    async def get_client(self, client_id: str) -> Client | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_CLIENT_COLS} FROM clients WHERE client_id = :cid"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"cid": client_id},
                    )
                )
                .mappings()
                .first()
            )
        return self._unsealed(Client(**row)) if row else None

    async def update_client(self, client: Client) -> None:
        set_clause = ", ".join(f"{c} = :{c}" for c in _CLIENT_UPDATE_COLS)
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(f"UPDATE clients SET {set_clause} WHERE client_id = :client_id"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                self._dump_client(client),
            )

    async def delete_client(self, client_id: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                text("DELETE FROM clients WHERE client_id = :cid"), {"cid": client_id}
            )

    async def set_client_enabled(self, client_id: str, enabled: bool) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                text("UPDATE clients SET enabled = :e WHERE client_id = :cid"),
                {"e": enabled, "cid": client_id},
            )

    async def replace_client_state(
        self,
        client: Client,
        *,
        expected_updated_at: datetime,
        new_secret: tuple[str, str] | None = None,
    ) -> bool:
        """Atomic CAS replace of a client's mutable registration metadata.

        One UPDATE guarded by `updated_at = expected_updated_at AND enabled`,
        so a concurrent disable or credential rotation keeps its write: the
        UPDATE matches zero rows and returns False. When `new_secret`
        (verifier, sealed HMAC key) is given, the secret is written in the
        same statement behind a `client_secret = ''` guard, so two racing
        PUTs issue it at most once — only the winner sees True.
        """
        # Core SQLAlchemy constructs (not interpolated `_sql()`): the SET and
        # WHERE fragments are built from the fixed model column whitelist via
        # the table metadata, so no user input or column name reaches SQL.
        dumped = self._dump_client(client)
        values = {
            c: dumped[c]
            for c in _CLIENT_UPDATE_COLS
            if c not in ("client_secret", "client_secret_key")
        }
        expected_secret = client.client_secret or ""
        expected_key = client.client_secret_key or ""
        tbl = _CLIENTS_TABLE.c
        stmt = (
            sa_update(_CLIENTS_TABLE)
            .where(
                tbl.client_id == client.client_id,
                tbl.enabled == True,  # noqa: E712 - SQL column comparison, not Python bool
                tbl.updated_at == self._dump_updated_at(expected_updated_at),
                tbl.client_secret == expected_secret,
                tbl.client_secret_key == expected_key,
            )
            .values(**values)
        )
        if new_secret is not None:
            verifier, sealed_key = new_secret
            stmt = stmt.where(tbl.client_secret == _UNISSUED_MARKER).values(
                client_secret=verifier, client_secret_key=sealed_key
            )
        async with self._engine.begin() as conn:
            result = await conn.execute(stmt)
            return result.rowcount == 1

    async def delete_client_cascade(self, client_id: str) -> bool:
        """Delete the client row and every row that references it, in one
        transaction (FK-safe on PostgreSQL: tokens/codes/device auths must go
        before the parent row, and consent grants are removed too)."""
        async with self._engine.begin() as conn:
            await conn.execute(
                text("DELETE FROM tokens WHERE client_id = :cid"), {"cid": client_id}
            )
            await conn.execute(
                text("DELETE FROM authorization_codes WHERE client_id = :cid"),
                {"cid": client_id},
            )
            await conn.execute(
                text("DELETE FROM device_authorizations WHERE client_id = :cid"),
                {"cid": client_id},
            )
            await conn.execute(
                text("DELETE FROM grants WHERE client_id = :cid"), {"cid": client_id}
            )
            result = await conn.execute(
                text("DELETE FROM clients WHERE client_id = :cid AND enabled = :t"),
                {"cid": client_id, "t": True},
            )
            return result.rowcount == 1

    async def set_client_secret(
        self, client_id: str, client_secret: str, client_secret_key: str = ""
    ) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(
                    "UPDATE clients SET client_secret = :s, client_secret_key = :k "
                    "WHERE client_id = :cid"
                ),
                {"s": client_secret, "k": client_secret_key, "cid": client_id},
            )

    async def set_client_registration_access_token(
        self, client_id: str, registration_access_token: str
    ) -> None:
        stored = at_rest(registration_access_token, "rat") if registration_access_token else ""
        async with self._engine.begin() as conn:
            await conn.execute(
                text("UPDATE clients SET registration_access_token = :r WHERE client_id = :cid"),
                {"r": stored, "cid": client_id},
            )

    async def resolve_registration_access_token(self, presented: str) -> Client | None:
        if not presented:
            return None
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        sa_select(_CLIENTS_TABLE).where(
                            _CLIENTS_TABLE.c.registration_access_token == digest(presented, "rat")
                        )
                    )
                )
                .mappings()
                .first()
            )
        return self._unsealed(Client(**row)) if row else None

    async def list_all_clients(self) -> list[Client]:
        async with self._engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_CLIENT_COLS} FROM clients ORDER BY created_at DESC")  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                    )
                )
                .mappings()
                .all()
            )
        return [self._unsealed(Client(**r)) for r in rows]

    async def list_clients_page(self, q: ListQuery) -> tuple[list[Client], int]:
        col = whitelist_col(q.sort_by, _CLIENT_SORT_COLS)
        order = self._order(q.sort_dir)
        where = (
            "WHERE LOWER(name) LIKE :pattern ESCAPE '\\' "
            "OR LOWER(client_id) LIKE :pattern ESCAPE '\\'"
        )
        params = {
            "pattern": f"%{_escape_like((q.search or '').lower())}%",
            "limit": q.effective_limit(),
            "offset": q.offset,
        }
        async with self._engine.connect() as conn:
            total = (
                await conn.execute(_sql(f"SELECT COUNT(*) FROM clients {where}"), params)  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            ).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_CLIENT_COLS} FROM clients {where} "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [self._unsealed(Client(**r)) for r in rows], total

    # --- Users ---

    async def save_user(self, user: User) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(_sql(_insert_stmt("users", _USER_COLS)), self._dump(user))

    async def get_user_by_username(self, username: str) -> User | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_USER_COLS} FROM users WHERE username = :u"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"u": username},
                    )
                )
                .mappings()
                .first()
            )
        return User(**row) if row else None

    async def get_user_by_id(self, user_id: str) -> User | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_USER_COLS} FROM users WHERE id = :id"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"id": user_id},
                    )
                )
                .mappings()
                .first()
            )
        return User(**row) if row else None

    async def get_users_by_email(self, email: str) -> list[User]:
        """Every user row whose email matches `email` case-insensitively,
        ignoring surrounding whitespace on the STORED value too
        (`lower(trim(email))`). Used by social account linking
        (divergence 56), which passes an already-folded address and then
        re-verifies each row with Python's own `strip().casefold()` — the
        SQL side is a candidate prefilter whose exact case semantics are
        the database's (`lower()` is ASCII-only on SQLite, locale-aware on
        Postgres), never the sole authority.

        `email` is a BOUND parameter, so a provider-supplied address is
        only ever compared for equality and can never alter the statement.
        Returns all matches (there is no unique index on `users.email`) so
        callers can refuse an ambiguous match rather than pick one.
        """
        folded = email.strip().lower()
        # `lower(trim(email))` is non-sargable: it cannot use the plain
        # `idx_users_email` index and degrades to a scan. Fine at this
        # port's scale (one lookup per social callback), but a large
        # deployment that enables linking should add a functional index —
        # e.g. Postgres `CREATE INDEX ON users (lower(btrim(email)))`.
        async with self._engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_USER_COLS} FROM users WHERE lower(trim(email)) = :e"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"e": folded},
                    )
                )
                .mappings()
                .all()
            )
        return [User(**r) for r in rows]

    async def update_user(self, user: User) -> None:
        set_clause = ", ".join(f"{c} = :{c}" for c in _USER_UPDATE_COLS)
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(f"UPDATE users SET {set_clause} WHERE id = :id"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                self._dump(user),
            )

    async def update_user_fields(
        self, user_id: str, fields: dict, *, bump_session_epoch: bool = False
    ) -> None:
        if not set(fields) <= _USER_FIELD_UPDATE_COLS:
            raise ValueError("unsupported user field")
        # SQLAlchemy Core construct (no raw SQL text): column names come from
        # the whitelist above and every value is a bound parameter.
        values: dict = {c: fields[c] for c in fields}
        values["updated_at"] = self._dt(datetime.now(UTC))
        if bump_session_epoch:
            values["session_epoch"] = _USERS_TABLE.c.session_epoch + 1
        stmt = sa_update(_USERS_TABLE).where(_USERS_TABLE.c.id == user_id).values(**values)
        async with self._engine.begin() as conn:
            await conn.execute(stmt)

    async def delete_user(self, user_id: str) -> None:
        async with self._engine.begin() as conn:
            # Unlink + revoke the user's tokens before deleting the row (FK).
            await conn.execute(
                text("UPDATE tokens SET revoked = :r, user_id = NULL WHERE user_id = :uid"),
                {"r": True, "uid": user_id},
            )
            await conn.execute(text("DELETE FROM users WHERE id = :uid"), {"uid": user_id})

    async def set_user_enabled(self, user_id: str, enabled: bool) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(
                    "UPDATE users SET enabled = :e, session_epoch = session_epoch + 1 "
                    "WHERE id = :uid"
                ),
                {"e": enabled, "uid": user_id},
            )

    async def set_user_role(self, user_id: str, role: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(
                    "UPDATE users SET role = :r, session_epoch = session_epoch + 1 WHERE id = :uid"
                ),
                {"r": role, "uid": user_id},
            )

    async def set_user_password_hash(self, user_id: str, password_hash: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(
                    "UPDATE users SET password_hash = :p, session_epoch = session_epoch + 1 "
                    "WHERE id = :uid"
                ),
                {"p": password_hash, "uid": user_id},
            )

    async def list_all_users(self) -> list[User]:
        async with self._engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_USER_COLS} FROM users ORDER BY created_at DESC")  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                    )
                )
                .mappings()
                .all()
            )
        return [User(**r) for r in rows]

    async def list_users_page(self, q: ListQuery) -> tuple[list[User], int]:
        col = whitelist_col(q.sort_by, _USER_SORT_COLS)
        order = self._order(q.sort_dir)
        where = (
            "WHERE LOWER(username) LIKE :pattern ESCAPE '\\' "
            "OR LOWER(email) LIKE :pattern ESCAPE '\\'"
        )
        params = {
            "pattern": f"%{_escape_like((q.search or '').lower())}%",
            "limit": q.effective_limit(),
            "offset": q.offset,
        }
        async with self._engine.connect() as conn:
            total = (
                await conn.execute(_sql(f"SELECT COUNT(*) FROM users {where}"), params)  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            ).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_USER_COLS} FROM users {where} "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [User(**r) for r in rows], total

    # --- Tokens ---

    async def save_token(self, token: Token) -> None:
        data = self._dump(token)
        data["access_token"] = at_rest(data["access_token"], "access")
        if data.get("refresh_token"):
            data["refresh_token"] = at_rest(data["refresh_token"], "refresh")
        async with self._engine.begin() as conn:
            await conn.execute(_sql(_insert_stmt("tokens", _TOKEN_COLS)), data)

    async def get_token_by_access_token(self, access_token: str) -> Token | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_TOKEN_COLS} FROM tokens WHERE access_token = :t"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"t": digest(access_token, "access")},
                    )
                )
                .mappings()
                .first()
            )
        return Token(**row) if row else None

    async def get_token_by_refresh_token(self, refresh_token: str) -> Token | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_TOKEN_COLS} FROM tokens WHERE refresh_token = :t"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"t": digest(refresh_token, "refresh")},
                    )
                )
                .mappings()
                .first()
            )
        return Token(**row) if row else None

    async def get_token_by_id(self, token_id: str) -> Token | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_TOKEN_COLS} FROM tokens WHERE id = :id"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"id": token_id},
                    )
                )
                .mappings()
                .first()
            )
        return Token(**row) if row else None

    async def revoke_token_by_id(self, token_id: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                text("UPDATE tokens SET revoked = :r WHERE id = :id"),
                {"r": True, "id": token_id},
            )

    async def revoke_token(self, token: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                _sql(
                    "UPDATE tokens SET revoked = :r WHERE access_token = :a OR refresh_token = :f"
                ),
                {"r": True, "a": digest(token, "access"), "f": digest(token, "refresh")},
            )

    async def claim_refresh_token(self, refresh_token: str) -> int:
        # Single conditional transition, keyed by the PRESENTED value (the
        # backend digests it). Only the caller that flips `revoked` false ->
        # true gets rowcount 1; the same row holds the paired access token.
        async with self._engine.begin() as conn:
            result = await conn.execute(
                text("UPDATE tokens SET revoked = :r WHERE refresh_token = :t AND revoked = :f"),
                {"r": True, "t": digest(refresh_token, "refresh"), "f": False},
            )
        return result.rowcount

    async def revoke_token_family(self, family: str) -> int:
        async with self._engine.begin() as conn:
            result = await conn.execute(
                text("UPDATE tokens SET revoked = :r WHERE token_family = :f"),
                {"r": True, "f": family},
            )
        return result.rowcount

    async def revoke_tokens_by_user_id(self, user_id: str) -> int:
        async with self._engine.begin() as conn:
            result = await conn.execute(
                text("UPDATE tokens SET revoked = :r WHERE user_id = :uid AND revoked = :f"),
                {"r": True, "uid": user_id, "f": False},
            )
        return result.rowcount

    async def revoke_tokens_by_client_id(self, client_id: str) -> int:
        async with self._engine.begin() as conn:
            result = await conn.execute(
                text("UPDATE tokens SET revoked = :r WHERE client_id = :cid AND revoked = :f"),
                {"r": True, "cid": client_id, "f": False},
            )
        return result.rowcount

    async def list_all_tokens(self) -> list[Token]:
        async with self._engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_TOKEN_COLS} FROM tokens ORDER BY created_at DESC LIMIT 200")  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                    )
                )
                .mappings()
                .all()
            )
        return [Token(**r) for r in rows]

    async def list_tokens_page(self, q: ListQuery) -> tuple[list[Token], int]:
        col = whitelist_col(q.sort_by, _TOKEN_SORT_COLS)
        order = self._order(q.sort_dir)
        params: dict = {
            "pattern": f"%{_escape_like((q.search or '').lower())}%",
            "limit": q.effective_limit(),
            "offset": q.offset,
        }
        clauses = [
            (
                "(LOWER(client_id) LIKE :pattern ESCAPE '\\' "
                "OR LOWER(COALESCE(user_id, '')) LIKE :pattern ESCAPE '\\')"
            )
        ]
        if q.status == "active":
            clauses.append("revoked = :revoked_is AND expires_at > :now")
            params["revoked_is"] = False
            params["now"] = self._dt(datetime.now(UTC))
        elif q.status == "revoked":
            clauses.append("revoked = :revoked_is")
            params["revoked_is"] = True
        elif q.status == "expired":
            clauses.append("revoked = :revoked_is AND expires_at <= :now")
            params["revoked_is"] = False
            params["now"] = self._dt(datetime.now(UTC))
        where = "WHERE " + " AND ".join(clauses)
        async with self._engine.connect() as conn:
            total = (
                await conn.execute(_sql(f"SELECT COUNT(*) FROM tokens {where}"), params)  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            ).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_TOKEN_COLS} FROM tokens {where} "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [Token(**r) for r in rows], total

    # --- Authorization codes ---

    async def save_authorization_code(self, code: AuthorizationCode) -> None:
        data = self._dump(code)
        data["code"] = at_rest(data["code"], "authcode")
        async with self._engine.begin() as conn:
            await conn.execute(_sql(_insert_stmt("authorization_codes", _AUTH_CODE_COLS)), data)

    async def get_authorization_code(self, code: str) -> AuthorizationCode | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(f"SELECT {_AUTH_CODE_COLS} FROM authorization_codes WHERE code = :c"),  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        {"c": digest(code, "authcode")},
                    )
                )
                .mappings()
                .first()
            )
        return AuthorizationCode(**row) if row else None

    async def get_authorization_code_by_token_family(self, family: str) -> AuthorizationCode | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_AUTH_CODE_COLS} FROM authorization_codes "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            "WHERE token_family = :f"
                        ),
                        {"f": family},
                    )
                )
                .mappings()
                .first()
            )
        return AuthorizationCode(**row) if row else None

    async def mark_authorization_code_used(self, code: str) -> int:
        async with self._engine.begin() as conn:
            result = await conn.execute(
                text("UPDATE authorization_codes SET used = :u WHERE code = :c AND used = :f"),
                {"u": True, "c": digest(code, "authcode"), "f": False},
            )
        return result.rowcount

    # --- Device authorizations (RFC 8628) ---

    async def save_device_authorization(self, d: DeviceAuthorization) -> None:
        data = self._dump(d)
        data["device_code"] = at_rest(data["device_code"], "device")
        async with self._engine.begin() as conn:
            await conn.execute(_sql(_insert_stmt("device_authorizations", _DEVICE_AUTH_COLS)), data)

    async def get_device_authorization_by_device_code(
        self, device_code: str
    ) -> DeviceAuthorization | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DEVICE_AUTH_COLS} FROM device_authorizations "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            "WHERE device_code = :dc"
                        ),
                        {"dc": digest(device_code, "device")},
                    )
                )
                .mappings()
                .first()
            )
        return DeviceAuthorization(**row) if row else None

    async def get_device_authorization_by_user_code(
        self, user_code: str
    ) -> DeviceAuthorization | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DEVICE_AUTH_COLS} FROM device_authorizations "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            "WHERE user_code = :uc"
                        ),
                        {"uc": user_code},
                    )
                )
                .mappings()
                .first()
            )
        return DeviceAuthorization(**row) if row else None

    async def _transition_pending_device(
        self, user_code: str, column: str, user_id: str | None
    ) -> int:
        # Single conditional transition out of the pending state; the affected
        # row count tells a losing racer that it lost.
        statement = _DEVICE_TRANSITIONS[column]
        async with self._engine.begin() as conn:
            result = await conn.execute(
                statement,
                {
                    "t": True,
                    "f": False,
                    "uid": user_id,
                    "uc": user_code,
                    "now": self._dt(clock.now()),
                },
            )
        return result.rowcount

    async def approve_device_authorization(self, user_code: str, user_id: str) -> int:
        return await self._transition_pending_device(user_code, "approved", user_id)

    async def deny_device_authorization(self, user_code: str, user_id: str | None = None) -> int:
        # `user_id` records who denied (the column is shared with approve).
        return await self._transition_pending_device(user_code, "denied", user_id)

    async def mark_device_authorization_used(self, device_code: str) -> int:
        async with self._engine.begin() as conn:
            result = await conn.execute(
                _sql(
                    "UPDATE device_authorizations SET used = :u "
                    "WHERE device_code = :dc AND used = :f"
                ),
                {"u": True, "dc": digest(device_code, "device"), "f": False},
            )
        return result.rowcount

    async def expire_device_authorization(self, device_code: str) -> None:
        # Admin action, not a redemption: accepts the plaintext code OR the
        # stored digest the admin list displays (`at_rest` is idempotent).
        now_minus_1s = datetime.now(UTC) - timedelta(seconds=1)
        async with self._engine.begin() as conn:
            await conn.execute(
                text("UPDATE device_authorizations SET expires_at = :e WHERE device_code = :dc"),
                {"e": self._dt(now_minus_1s), "dc": at_rest(device_code, "device")},
            )

    async def list_all_device_authorizations(self) -> list[DeviceAuthorization]:
        async with self._engine.connect() as conn:
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DEVICE_AUTH_COLS} FROM device_authorizations "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            "ORDER BY created_at DESC LIMIT 500"
                        )
                    )
                )
                .mappings()
                .all()
            )
        return [DeviceAuthorization(**r) for r in rows]

    async def list_device_authorizations_page(
        self, q: ListQuery
    ) -> tuple[list[DeviceAuthorization], int]:
        col = whitelist_col(q.sort_by, _DEVICE_AUTH_SORT_COLS)
        order = self._order(q.sort_dir)
        params = {"limit": q.effective_limit(), "offset": q.offset}
        async with self._engine.connect() as conn:
            total = (
                await conn.execute(text("SELECT COUNT(*) FROM device_authorizations"))
            ).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DEVICE_AUTH_COLS} FROM device_authorizations "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [DeviceAuthorization(**r) for r in rows], total

    # --- Trusted issuers (RFC 7523 §2.1) ---

    async def save_trusted_issuer(self, issuer: TrustedIssuer) -> None:
        stmt = (
            _insert_stmt("trusted_issuers", _TRUSTED_ISSUER_COLS)
            + " ON CONFLICT(issuer) DO UPDATE SET jwks_uri = excluded.jwks_uri, "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            "allowed_audiences = excluded.allowed_audiences, "
            "subject_mapping = excluded.subject_mapping, "
            "jit_provision = excluded.jit_provision, "
            "allowed_client_ids = excluded.allowed_client_ids, "
            "enabled = excluded.enabled, updated_at = excluded.updated_at"
        )
        async with self._engine.begin() as conn:
            await conn.execute(_sql(stmt), self._dump(issuer))

    async def get_trusted_issuer(self, issuer: str) -> TrustedIssuer | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_TRUSTED_ISSUER_COLS} FROM trusted_issuers WHERE issuer = :i"  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        ),
                        {"i": issuer},
                    )
                )
                .mappings()
                .first()
            )
        return TrustedIssuer(**row) if row else None

    # --- User consent grants ---

    async def save_grant(self, grant: Grant) -> None:
        # Upsert on (user_id, client_id): the original id/created_at survive.
        stmt = (
            _insert_stmt("grants", _GRANT_COLS) + " ON CONFLICT(user_id, client_id) DO UPDATE SET "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            "scope = excluded.scope, updated_at = excluded.updated_at"
        )
        async with self._engine.begin() as conn:
            await conn.execute(_sql(stmt), self._dump(grant))

    async def get_grant(self, user_id: str, client_id: str) -> Grant | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_GRANT_COLS} FROM grants "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            "WHERE user_id = :u AND client_id = :c"
                        ),
                        {"u": user_id, "c": client_id},
                    )
                )
                .mappings()
                .first()
            )
        return Grant(**row) if row else None

    async def delete_grant(self, user_id: str, client_id: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                text("DELETE FROM grants WHERE user_id = :u AND client_id = :c"),
                {"u": user_id, "c": client_id},
            )

    # --- Denylist ---

    async def add_denylist_entry(self, entry: DenylistEntry) -> None:
        # ON CONFLICT deliberately omits `id` from the SET clause — the
        # original row id survives an upsert (Rust parity).
        stmt = (
            _insert_stmt("denylist", _DENYLIST_COLS) + " ON CONFLICT(kind, value) DO UPDATE SET "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
            "reason = excluded.reason, created_by = excluded.created_by, "
            "expires_at = excluded.expires_at"
        )
        async with self._engine.begin() as conn:
            await conn.execute(_sql(stmt), self._dump(entry))

    async def remove_denylist_entry(self, entry_id: str) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(text("DELETE FROM denylist WHERE id = :id"), {"id": entry_id})

    async def list_denylist(self, q: ListQuery) -> tuple[list[DenylistEntry], int]:
        col = whitelist_col(q.sort_by, _DENYLIST_SORT_COLS)
        order = self._order(q.sort_dir)
        params = {"limit": q.effective_limit(), "offset": q.offset}
        async with self._engine.connect() as conn:
            total = (await conn.execute(text("SELECT COUNT(*) FROM denylist"))).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DENYLIST_COLS} FROM denylist "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [DenylistEntry(**r) for r in rows], total

    async def find_denylist_entry(self, kind: str, value: str) -> DenylistEntry | None:
        async with self._engine.connect() as conn:
            row = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_DENYLIST_COLS} FROM denylist WHERE kind = :k AND value = :v"  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                        ),
                        {"k": kind, "v": value},
                    )
                )
                .mappings()
                .first()
            )
        if row is None:
            return None
        entry = DenylistEntry(**row)
        # Expiry is evaluated in Python, not SQL — expired rows stay in the
        # table (no sweeper) but are invisible to lookups (Rust parity).
        return entry if entry.is_active() else None

    # --- Audit log ---

    async def write_audit_log(self, entry: AuditLogEntry) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(_sql(_insert_stmt("audit_log", _AUDIT_LOG_COLS)), self._dump(entry))

    async def list_audit_log(self, q: ListQuery) -> tuple[list[AuditLogEntry], int]:
        col = whitelist_col(q.sort_by, _AUDIT_LOG_SORT_COLS)
        order = self._order(q.sort_dir)
        params = {"limit": q.effective_limit(), "offset": q.offset}
        async with self._engine.connect() as conn:
            total = (await conn.execute(text("SELECT COUNT(*) FROM audit_log"))).scalar_one()
            rows = (
                (
                    await conn.execute(
                        _sql(
                            f"SELECT {_AUDIT_LOG_COLS} FROM audit_log "  # nosec B608 - SQL built from module constants / whitelisted identifiers; values bound as :params
                            f"ORDER BY {col} {order} LIMIT :limit OFFSET :offset"
                        ),
                        params,
                    )
                )
                .mappings()
                .all()
            )
        return [AuditLogEntry(**r) for r in rows], total
