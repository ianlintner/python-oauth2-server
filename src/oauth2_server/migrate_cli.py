"""Inspect or upgrade a database without loading server settings or JWT keys."""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import create_async_engine

from oauth2_server.storage import migrations


def _read_only_sqlite(url: URL) -> URL:
    """Enforce read-only at open time, not just via the absence of DDL."""
    db = url.database
    if not db or db == ":memory:":
        return url
    if url.query.get("uri", "").lower() == "true" and db.startswith("file:"):
        # Do not forward arbitrary URI options (especially mode=rwc).
        if url.query.get("mode") == "memory" or db == "file::memory:":
            return make_url("sqlite+aiosqlite://")
        uri = db
    else:
        path = Path(db)
        if not path.exists():
            # Inspect the empty schema without creating the requested file.
            return make_url("sqlite+aiosqlite://")
        uri = path.absolute().as_uri()
    return url.set(database=uri, query={"mode": "ro", "uri": "true"})


async def _run(args: argparse.Namespace) -> dict:
    raw = args.database_url
    if raw.startswith(("mongodb://", "mongodb+srv://")):
        from oauth2_server.storage.mongo import MongoStorage

        store = MongoStorage(raw)
        try:
            if args.command == "apply":
                await store.init()
            return await store.migration_status()
        finally:
            store._client.close()

    url = make_url(raw)
    if args.command == "status" and url.get_backend_name() == "sqlite":
        url = _read_only_sqlite(url)
    engine = create_async_engine(url)
    try:
        if args.command == "adopt":
            await migrations.adopt_legacy_schema(engine, through_version=args.through_version)
        elif args.command == "apply":
            await migrations.run_migrations(engine)
        return await migrations.migration_status(engine)
    finally:
        await engine.dispose()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database-url", default=os.environ.get("OAUTH2_DATABASE_URL", "sqlite+aiosqlite://")
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("status", "apply", "adopt"):
        sub = commands.add_parser(name)
        sub.add_argument("--database-url", default=argparse.SUPPRESS)
        sub.add_argument("--json", action="store_true")
        if name == "adopt":
            sub.add_argument("--through-version", required=True, type=int)
    args = parser.parse_args(argv)
    if args.command == "adopt" and args.database_url.startswith(("mongodb://", "mongodb+srv://")):
        parser.error("adopt is only supported for SQL databases")
    try:
        result = asyncio.run(_run(args))
    except migrations.MigrationError as exc:
        print(f"{type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    except Exception as exc:
        # Driver errors may include credentials, DSNs or SQL parameters.
        print(f"Migration command failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result) if args.json else "\n".join(f"{k}: {v}" for k, v in result.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
