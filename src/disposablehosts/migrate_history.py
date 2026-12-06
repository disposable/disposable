"""One-time migration of the domain history database to DuckDB 2 storage.

DuckDB 2 can read and write DuckDB 1.x files without upgrading them, so the
storage migration has to be explicit. Attaching with ``STORAGE_VERSION
'latest'`` and performing a write causes DuckDB to serialize the file in the
current format. This module uses a write barrier table as that write, validates
that the logical schema and row counts are unchanged, and restores a temporary
backup if the migration or validation fails.

The production ``history.duckdb`` lives on the automation host, so
``update.sh`` invokes this module before each generator run; once the file is
migrated the invocation is a fast no-op.
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import tempfile
from pathlib import Path

import duckdb

log = logging.getLogger("migrate_history")

MIGRATION_ALIAS = "history_migration"
WRITE_BARRIER_TABLE = "_duckdb2_migration_write_barrier"


def _sql_string(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _sql_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _snapshot(conn: duckdb.DuckDBPyConnection) -> dict:
    """Return row counts and column shapes for user tables in the main schema."""
    tables = [
        row[0]
        for row in conn.execute("""
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'main'
            ORDER BY table_name
        """).fetchall()
    ]
    snapshot = {}
    for table in tables:
        count_row = conn.execute(f"SELECT count(*) FROM main.{_sql_identifier(table)}").fetchone()  # nosec B608 - table names come from information_schema and are escaped by _sql_identifier
        count = count_row[0] if count_row is not None else 0
        columns = tuple(
            conn.execute(
                """
                SELECT column_name, data_type
                FROM information_schema.columns
                WHERE table_schema = 'main' AND table_name = ?
                ORDER BY ordinal_position
                """,
                [table],
            ).fetchall()
        )
        snapshot[table] = (count, columns)
    return snapshot


def read_storage_state(db_path: Path) -> tuple[str, dict]:
    """Return the storage version and logical table snapshot for a database."""
    conn = duckdb.connect(str(db_path), read_only=True)
    try:
        rows = conn.execute("SELECT database_name, tags FROM duckdb_databases() WHERE NOT internal").fetchall()
        if len(rows) != 1:
            raise RuntimeError(f"Expected exactly one user database in {db_path}, got {len(rows)}")
        version = rows[0][1].get("storage_version", "unknown")
        return version, _snapshot(conn)
    finally:
        conn.close()


def migrate_history_storage(db_path: Path) -> bool:
    """Migrate ``db_path`` to the current DuckDB storage format.

    Returns True when a migration was performed and False when the file already
    used DuckDB 2 storage. A temporary backup is restored automatically on
    failure; it is deleted after successful validation.
    """
    if not db_path.exists():
        raise FileNotFoundError(db_path)

    old_version, old_snapshot = read_storage_state(db_path)
    if old_version.startswith("v2."):
        return False

    fd, backup_name = tempfile.mkstemp(prefix=db_path.name + ".", suffix=".duckdb2-backup", dir=db_path.parent)
    os.close(fd)
    backup_path = Path(backup_name)
    shutil.copy2(db_path, backup_path)

    try:
        conn = duckdb.connect()
        try:
            conn.execute(f"ATTACH {_sql_string(str(db_path))} AS {MIGRATION_ALIAS} (STORAGE_VERSION 'latest')")
            conn.execute(f"CREATE TABLE {MIGRATION_ALIAS}.{WRITE_BARRIER_TABLE} (value INTEGER)")
            conn.execute(f"DROP TABLE {MIGRATION_ALIAS}.{WRITE_BARRIER_TABLE}")
            conn.execute(f"CHECKPOINT {MIGRATION_ALIAS}")
            conn.execute(f"DETACH {MIGRATION_ALIAS}")
        finally:
            conn.close()

        new_version, new_snapshot = read_storage_state(db_path)
        if new_snapshot != old_snapshot:
            raise RuntimeError("logical schema or row counts changed during storage migration")
        if not new_version.startswith("v2."):
            raise RuntimeError(f"database is still not using DuckDB 2 storage after migration: {new_version}")
    except Exception as exc:
        try:
            shutil.copy2(backup_path, db_path)
        except Exception as restore_exc:
            raise RuntimeError(f"migration failed and backup restoration also failed; backup preserved at {backup_path}") from restore_exc
        backup_path.unlink(missing_ok=True)
        raise exc
    backup_path.unlink(missing_ok=True)

    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Migrate history.duckdb to DuckDB 2 storage format")
    parser.add_argument("db", nargs="?", default="history.duckdb", help="path to history database")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    db_path = Path(args.db)
    try:
        before, _ = read_storage_state(db_path)
        changed = migrate_history_storage(db_path)
        after, _ = read_storage_state(db_path)
    except Exception as exc:
        log.error("DuckDB storage migration failed: %s", exc)
        return 1

    if changed:
        log.info("migrated %s from %s to %s", db_path, before, after)
    else:
        log.info("%s already uses DuckDB 2 storage (%s)", db_path, after)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
