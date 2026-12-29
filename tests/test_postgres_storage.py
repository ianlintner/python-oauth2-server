"""Live PostgreSQL tests. The configured user must be allowed to create test DBs."""

import asyncio
import os
from uuid import uuid4

import pytest
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

from oauth2_server.storage import migrations as m
from oauth2_server.storage.sql import SqlStorage

URL = os.environ.get("OAUTH2_TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="set OAUTH2_TEST_POSTGRES_URL for live PostgreSQL")


@pytest.fixture
async def database():
    # Never run migrations or destructive test setup on the supplied database itself.
    name = f"test_migrations_{uuid4().hex}"
    admin = create_async_engine(URL, isolation_level="AUTOCOMMIT")
    try:
        async with admin.connect() as conn:
            await conn.exec_driver_sql(f"CREATE DATABASE {name}")
            try:
                yield make_url(URL).set(database=name).render_as_string(hide_password=False)
            finally:
                await conn.exec_driver_sql(f"DROP DATABASE {name} WITH (FORCE)")
    finally:
        await admin.dispose()


@pytest.fixture
async def engine(database):
    db = create_async_engine(database)
    try:
        yield db
    finally:
        await db.dispose()


async def test_fresh_postgres(database):
    store = SqlStorage(database)
    try:
        await store.init()
        await store.init()
        assert await store.list_all_clients()
        async with store._engine.connect() as conn:
            assert (
                await conn.exec_driver_sql("SELECT count(*) FROM py_schema_version")
            ).scalar() == 29
            nullable = await conn.exec_driver_sql(
                "SELECT is_nullable FROM information_schema.columns WHERE table_schema='public' "
                "AND table_name='tokens' AND column_name='user_id'"
            )
            assert nullable.scalar_one() == "YES"
            token_sid = await conn.exec_driver_sql(
                "SELECT data_type, is_nullable FROM information_schema.columns "
                "WHERE table_schema='public' AND table_name='tokens' AND column_name='sid'"
            )
            assert tuple(token_sid.one()) == ("text", "YES")
    finally:
        await store._engine.dispose()


async def test_concurrent_upgrade(engine, tmp_path):
    from oauth2_server.storage import MIGRATIONS_DIR

    first = next(MIGRATIONS_DIR.glob("V1__*.sql"))
    (tmp_path / first.name).write_bytes(first.read_bytes())
    await m.run_migrations(engine, tmp_path)
    async with engine.begin() as conn:
        await conn.exec_driver_sql("DROP TABLE py_schema_version")
        await conn.exec_driver_sql("CREATE TABLE py_schema_version (version INTEGER PRIMARY KEY)")
        await conn.exec_driver_sql("INSERT INTO py_schema_version VALUES (1)")
    assert (await m.migration_status(engine))["checksum_backfill_needed"]
    await asyncio.gather(m.run_migrations(engine), m.run_migrations(engine))
    async with engine.connect() as conn:
        rows = await conn.exec_driver_sql("SELECT checksum FROM py_schema_version")
        assert [len(row.checksum) for row in rows] == [64] * 29


async def test_view_is_not_a_legacy_table(engine):
    async with engine.begin() as conn:
        await conn.exec_driver_sql("CREATE VIEW clients AS SELECT 1 AS id")
    with pytest.raises(m.MigrationError, match="missing table clients"):
        await m.adopt_legacy_schema(engine, through_version=1)


async def test_legacy_adoption(engine):
    await m.run_migrations(engine)
    async with engine.begin() as conn:
        await conn.exec_driver_sql("DROP TABLE py_schema_version")
    with pytest.raises(m.LegacySchemaAdoptionRequired):
        await m.run_migrations(engine)
    await m.adopt_legacy_schema(engine, through_version=29)
    await m.run_migrations(engine)


@pytest.mark.parametrize(
    "statement, error",
    [
        ("DELETE FROM py_schema_version WHERE version=7", "MigrationGapError"),
        ("UPDATE py_schema_version SET checksum='' WHERE version=4", "MigrationChecksumError"),
        ("INSERT INTO py_schema_version (version) VALUES (30)", "MigrationDowngradeError"),
    ],
)
async def test_refusal(engine, statement, error):
    await m.run_migrations(engine)
    async with engine.begin() as conn:
        await conn.exec_driver_sql(statement)
    with pytest.raises(getattr(m, error)):
        await m.run_migrations(engine)
