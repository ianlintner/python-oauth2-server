"""Packaged SQL, upgrades and operator-facing migration gates."""

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from oauth2_server import storage
from oauth2_server.storage import migrations as m


def test_packaged_sql():
    assert storage.MIGRATIONS_DIR == Path(storage.__file__).resolve().parent / "sql_migrations"
    rows = storage.load_migration_files()
    assert [v for v, _, _ in rows] == list(range(1, 30))
    assert rows == storage.load_migration_files(storage.MIGRATIONS_DIR)


async def test_empty_source_refused(tmp_path):
    engine = create_async_engine("sqlite+aiosqlite://")
    try:
        with pytest.raises(RuntimeError, match="no SQL migration files found"):
            await m.run_migrations(engine, tmp_path)
    finally:
        await engine.dispose()


@pytest.fixture
async def engine(tmp_path):
    db = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'db'}")
    try:
        yield db
    finally:
        await db.dispose()


def test_splitter():
    sql = storage.load_migration_files()[5][2]
    assert len(m._split_sql_statements(sql)) == 1
    parts = m._split_sql_statements("-- don't; split\nDO $tag$ BEGIN; END $tag$; SELECT 'a'';b';")
    assert len(parts) == 2
    assert parts[-1] == "SELECT 'a'';b'"


async def ledger(engine):
    async with engine.connect() as conn:
        return (
            await conn.exec_driver_sql("SELECT * FROM py_schema_version ORDER BY version")
        ).all()


async def test_concurrent_start_and_upgrade(engine):
    await asyncio.gather(m.run_migrations(engine), m.run_migrations(engine))
    before = await ledger(engine)
    assert len(before) == 29
    for row, (v, name, sql) in zip(before, storage.load_migration_files(), strict=True):
        assert (row.version, row.name) == (v, name)
        assert row.checksum == hashlib.sha256(sql.encode()).hexdigest()
        assert datetime.fromisoformat(row.applied_at).tzinfo
    await m.run_migrations(engine)
    assert await ledger(engine) == before
    async with engine.begin() as conn:
        await conn.exec_driver_sql("DROP TABLE py_schema_version")
        await conn.exec_driver_sql("CREATE TABLE py_schema_version(version INTEGER PRIMARY KEY)")
        await conn.exec_driver_sql(
            "INSERT INTO py_schema_version VALUES (?)", [(i,) for i in range(1, 30)]
        )
    assert (await m.migration_status(engine))["checksum_backfill_needed"]
    assert len((await ledger(engine))[0]) == 1
    await m.run_migrations(engine)
    assert [row[:3] for row in await ledger(engine)] == [row[:3] for row in before]
    assert not (await m.migration_status(engine))["checksum_backfill_needed"]


@pytest.mark.parametrize(
    "sql, error",
    [
        ("DELETE FROM py_schema_version WHERE version=5", "MigrationGapError"),
        ("UPDATE py_schema_version SET checksum='' WHERE version=1", "MigrationChecksumError"),
        ("INSERT INTO py_schema_version (version) VALUES (30)", "MigrationDowngradeError"),
    ],
)
async def test_refusal_is_atomic(engine, sql, error):
    await m.run_migrations(engine)
    async with engine.begin() as conn:
        await conn.exec_driver_sql("UPDATE py_schema_version SET checksum=NULL WHERE version=2")
        await conn.exec_driver_sql(sql)
    before = await ledger(engine)
    for operation in (m.run_migrations, m.migration_status):
        with pytest.raises(getattr(m, error)):
            await operation(engine)
    assert await ledger(engine) == before


async def test_bad_file_sequence(engine, tmp_path):
    (tmp_path / "V2__gap.sql").write_text("SELECT 1;")
    with pytest.raises(m.MigrationGapError):
        await m.run_migrations(engine, tmp_path)


async def test_legacy_requires_explicit_validated_prefix(engine, tmp_path):
    one = next(storage.MIGRATIONS_DIR.glob("V1__*.sql"))
    (tmp_path / one.name).write_bytes(one.read_bytes())
    await m.run_migrations(engine, tmp_path)
    async with engine.begin() as conn:
        await conn.exec_driver_sql("DELETE FROM py_schema_version")
    with pytest.raises(m.LegacySchemaAdoptionRequired):
        await m.run_migrations(engine)
    for n in (0, 2, 30):
        with pytest.raises(m.MigrationError):
            await m.adopt_legacy_schema(engine, through_version=n)
        assert not await ledger(engine)
    await m.adopt_legacy_schema(engine, through_version=1)
    assert (await ledger(engine))[0].checksum == hashlib.sha256(one.read_bytes()).hexdigest()
    with pytest.raises(m.MigrationError):
        await m.adopt_legacy_schema(engine, through_version=1)
    await m.run_migrations(engine)
    assert len(await ledger(engine)) == 29


async def test_rollback_failed_ddl(engine, tmp_path):
    from sqlalchemy.exc import SQLAlchemyError

    (tmp_path / "V1__broken.sql").write_text("CREATE TABLE clients(id TEXT); BROKEN;")
    with pytest.raises(SQLAlchemyError):
        await m.run_migrations(engine, tmp_path)
    async with engine.connect() as conn:
        assert not (await conn.exec_driver_sql("SELECT name FROM sqlite_master")).all()


def cli(url, *args, code=0):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OAUTH2_")}
    env["OAUTH2_DATABASE_URL"] = url
    result = subprocess.run(
        [sys.executable, "-m", "oauth2_server.migrate_cli", *args, "--json"],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == code, result.stderr
    return json.loads(result.stdout) if not code else result.stderr


def test_cli_no_secret_read_only_status(tmp_path):
    path = tmp_path / "new db"
    url = f"sqlite+aiosqlite:///{path}"
    assert cli(url, "status")["current_version"] == 0
    assert not path.exists()
    assert cli("invalid", "--database-url", url, "apply")["current_version"] == 29
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE py_schema_version")
        db.execute("CREATE TABLE py_schema_version (version INTEGER PRIMARY KEY)")
        db.executemany("INSERT INTO py_schema_version VALUES (?)", [(i,) for i in range(1, 30)])
    before = path.read_bytes()
    assert cli(url, "status")["checksum_backfill_needed"]
    assert path.read_bytes() == before
    assert not cli(url, "apply")["checksum_backfill_needed"]
    with sqlite3.connect(path) as db:
        db.execute("UPDATE py_schema_version SET checksum='bad' WHERE version=2")
    assert "checksum" in cli(url, "status", code=3).lower()


def test_cli_adoption_and_errors(tmp_path):
    path = tmp_path / "legacy.db"
    url = f"sqlite+aiosqlite:///{path}"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE clients (id TEXT)")
    cli(url, "apply", code=3)
    cli(url, "adopt", code=2)
    cli(url, "adopt", "--through-version", "2", code=3)
    assert cli(url, "adopt", "--through-version", "1")["current_version"] == 1
    assert "password" not in cli("broken://user:password@host", "status", code=1)


async def test_v29_adds_sid_to_codes_and_tokens(engine):
    """V29 creates `authorization_codes.sid`/`auth_time` and `tokens.sid`
    (refresh keeps the `sid`), all nullable on pre-existing rows."""
    await m.run_migrations(engine)
    async with engine.begin() as conn:
        cols = {
            row[1]: row
            for row in (
                await conn.exec_driver_sql("PRAGMA table_info(authorization_codes)")
            ).fetchall()
        }
        assert "sid" in cols and cols["sid"][3] == 0
        assert "auth_time" in cols and cols["auth_time"][3] == 0
        token_cols = {
            row[1] for row in (await conn.exec_driver_sql("PRAGMA table_info(tokens)")).fetchall()
        }
        assert "sid" in token_cols
