"""Forward-only migrations. Hash the packaged SQL, before dialect translation."""

import re
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from oauth2_server.storage import load_migration_files

SQLITE_REWRITES = [
    ("TIMESTAMPTZ", "TEXT"),
    ("BYTEA", "BLOB"),
    ("NOW()", "CURRENT_TIMESTAMP"),
    ("ADD COLUMN IF NOT EXISTS", "ADD COLUMN"),
]

# V6: SQLite cannot DROP NOT NULL. Rebuild the V3 table with nullable user_id.
_V6_SQLITE_OVERRIDE = [
    """CREATE TABLE tokens_new (
        id TEXT PRIMARY KEY,
        access_token TEXT NOT NULL UNIQUE,
        refresh_token TEXT,
        token_type TEXT NOT NULL,
        expires_in INTEGER NOT NULL,
        scope TEXT NOT NULL,
        client_id TEXT NOT NULL,
        user_id TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked BOOLEAN NOT NULL DEFAULT FALSE,
        FOREIGN KEY (client_id) REFERENCES clients(client_id),
        FOREIGN KEY (user_id) REFERENCES users(id)
    )""",
    "INSERT INTO tokens_new SELECT * FROM tokens",
    "DROP TABLE tokens",
    "ALTER TABLE tokens_new RENAME TO tokens",
    "CREATE INDEX idx_tokens_access_token ON tokens(access_token)",
    "CREATE INDEX idx_tokens_refresh_token ON tokens(refresh_token)",
    "CREATE INDEX idx_tokens_client_id ON tokens(client_id)",
    "CREATE INDEX idx_tokens_user_id ON tokens(user_id)",
]

_COLUMNS = {
    "name": "TEXT NOT NULL DEFAULT ''",
    "checksum": "TEXT",
    "applied_at": "TEXT NOT NULL DEFAULT ''",
}
_TABLES = {
    "clients": 1,
    "users": 2,
    "tokens": 3,
    "authorization_codes": 4,
    "signing_keys": 8,
    "device_authorizations": 11,
    "denylist": 17,
    "audit_log": 17,
    "trusted_issuers": 23,
    "grants": 24,
}


class MigrationError(RuntimeError):
    """Unsafe migration state; operator intervention required."""


class MigrationChecksumError(MigrationError):
    pass


class MigrationDowngradeError(MigrationError):
    pass


class MigrationGapError(MigrationError):
    pass


class LegacySchemaAdoptionRequired(MigrationError):
    pass


# Consume whole literals, comments and PL/pgSQL blocks before matching separators.
_TOKEN = re.compile(
    r"""--[^\n]*|/\*.*?\*/|'(?:''|[^'])*'|"(?:""|[^"])*"|(\$(?:[a-zA-Z_]\w*)?\$).*?\1|;""",
    re.S,
)


def _split_sql_statements(sql: str) -> list[str]:
    statements = []
    start = 0
    for token in _TOKEN.finditer(sql):
        if token[0] == ";":
            if statement := sql[start : token.start()].strip():
                statements.append(statement)
            start = token.end()
    if trailing := sql[start:].strip():
        statements.append(trailing)
    return statements


def _files(source):
    files = load_migration_files(source)
    if [v for v, _, _ in files] != list(range(1, len(files) + 1)):
        raise MigrationGapError("missing or duplicate SQL migration version")
    return [(v, name, sql, sha256(sql.encode()).hexdigest()) for v, name, sql in files]


@asynccontextmanager
async def _locked(engine: AsyncEngine):
    if engine.dialect.name == "sqlite":
        async with engine.connect() as conn:
            await conn.exec_driver_sql("BEGIN IMMEDIATE")
            try:
                yield conn
                await conn.commit()
            except BaseException:
                await conn.rollback()
                raise
    else:
        async with engine.begin() as conn:
            await conn.exec_driver_sql("SELECT pg_advisory_xact_lock(961748927)")
            yield conn


async def _exists(conn: AsyncConnection, table: str) -> bool:
    if conn.dialect.name == "sqlite":
        query = text("SELECT 1 FROM sqlite_master WHERE type='table' AND name=:name COLLATE NOCASE")
        return bool(await conn.scalar(query, {"name": table}))
    # A view or index can also resolve via to_regclass; adoption needs a real table.
    query = text("SELECT 1 FROM pg_class WHERE oid=to_regclass(:name) AND relkind IN ('r','p')")
    return bool(await conn.scalar(query, {"name": f"public.{table}"}))


async def _ledger(conn: AsyncConnection, files, *, write: bool = False) -> dict:
    if conn.dialect.name == "sqlite":
        info = await conn.exec_driver_sql("PRAGMA table_info(py_schema_version)")
        columns = {row[1] for row in info}
    else:
        if await conn.scalar(text("SELECT current_schema()")) != "public":
            raise MigrationError("PostgreSQL migrations require the public schema")
        info = await conn.exec_driver_sql(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema='public' AND table_name='py_schema_version'"
        )
        columns = {row[0] for row in info}
    if write:
        if not columns:
            await conn.exec_driver_sql(
                "CREATE TABLE py_schema_version (version INTEGER PRIMARY KEY)"
            )
        for key, definition in _COLUMNS.items():
            if key not in columns:
                await conn.exec_driver_sql(
                    f"ALTER TABLE py_schema_version ADD COLUMN {key} {definition}"
                )
        columns.update(_COLUMNS)
    if not columns:
        return {}
    rows = await conn.exec_driver_sql(
        "SELECT version, checksum FROM py_schema_version ORDER BY version"
        if "checksum" in columns
        else "SELECT version, NULL FROM py_schema_version ORDER BY version"
    )
    applied = {v: digest for v, digest in rows}
    if max(applied, default=0) > len(files):
        raise MigrationDowngradeError("database is newer than the available SQL migrations")
    if list(applied) != list(range(1, len(applied) + 1)):
        raise MigrationGapError("missing intermediate SQL migration")
    for version, checksum in applied.items():
        if checksum is not None and checksum != files[version - 1][3]:
            raise MigrationChecksumError(f"checksum mismatch for V{version}")
    return applied


async def _check_legacy(conn, applied):
    if not applied and await _exists(conn, "clients"):
        raise LegacySchemaAdoptionRequired("unversioned clients table; adopt explicitly")


async def migration_status(engine: AsyncEngine) -> dict:
    files = _files(None)
    async with engine.connect() as conn:
        applied = await _ledger(conn, files)
        await _check_legacy(conn, applied)
        return {
            "current_version": len(applied),
            "latest_version": len(files),
            "checksum_backfill_needed": any(value is None for value in applied.values()),
        }


async def _record(conn, version, name, checksum, *, backfill=False):
    statement = (
        "UPDATE py_schema_version SET name=:name, checksum=:checksum, applied_at=:time WHERE version=:v"
        if backfill
        else "INSERT INTO py_schema_version (version, name, checksum, applied_at) VALUES (:v, :name, :checksum, :time)"
    )
    await conn.execute(
        text(statement),
        {"v": version, "name": name, "checksum": checksum, "time": datetime.now(UTC).isoformat()},
    )


async def adopt_legacy_schema(engine: AsyncEngine, *, through_version: int) -> None:
    files = _files(None)
    if not 1 <= through_version <= len(files):
        raise MigrationError(f"through-version must be between 1 and {len(files)}")
    async with _locked(engine) as conn:
        if await _ledger(conn, files, write=True):
            raise MigrationError("cannot adopt a versioned database")
        for table, introduced in _TABLES.items():
            if introduced <= through_version and not await _exists(conn, table):
                raise MigrationError(f"cannot adopt: missing table {table}")
        for version, name, _, checksum in files[:through_version]:
            await _record(conn, version, name, checksum)


async def run_migrations(engine: AsyncEngine, migrations_dir: Path | None = None) -> None:
    files = _files(migrations_dir)
    sqlite = engine.dialect.name == "sqlite"
    async with _locked(engine) as conn:
        applied = await _ledger(conn, files, write=True)
        await _check_legacy(conn, applied)
        for version, name, sql, checksum in files:
            if version in applied:
                if applied[version] is None:
                    await _record(conn, version, name, checksum, backfill=True)
                continue
            if sqlite and version == 6:
                statements = _V6_SQLITE_OVERRIDE
            else:
                if sqlite:
                    for old, new in SQLITE_REWRITES:
                        sql = sql.replace(old, new)
                statements = _split_sql_statements(sql)
            for statement in statements:
                await conn.exec_driver_sql(statement)
            await _record(conn, version, name, checksum)
