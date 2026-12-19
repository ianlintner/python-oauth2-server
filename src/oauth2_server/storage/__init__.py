"""Storage backends and packaged SQL resources."""

import re
from importlib import resources
from importlib.resources.abc import Traversable
from pathlib import Path

MIGRATIONS_PACKAGE = "oauth2_server.storage.sql_migrations"
MIGRATIONS_DIR: Path = Path(__file__).resolve().parent / "sql_migrations"


def load_migration_files(source: Path | Traversable | None = None) -> list[tuple[int, str, str]]:
    """Return numeric version, filename and unmodified UTF-8 SQL in application order."""
    root = resources.files(MIGRATIONS_PACKAGE) if source is None else source
    rows = []
    for item in root.iterdir() if root.is_dir() else ():
        if not item.name.endswith(".sql"):
            continue
        match = re.fullmatch(r"V([0-9]+)__.+\.sql", item.name)
        if not match:
            raise RuntimeError(f"unversioned migration file: {item.name}")
        rows.append((int(match[1]), item.name, item.read_bytes().decode("utf-8")))
    if not rows:
        raise RuntimeError("no SQL migration files found")
    return sorted(rows)
