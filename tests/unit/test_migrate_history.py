"""Tests for the DuckDB 2 storage migration of the domain history database."""

from pathlib import Path

import duckdb

from disposablehosts import migrate_history


def _make_legacy_db(db_path: Path) -> None:
    conn = duckdb.connect(str(db_path), config={"storage_compatibility_version": "v1.0.0"})
    conn.execute("CREATE TABLE sample (value INTEGER, label VARCHAR)")
    conn.execute("INSERT INTO sample VALUES (1, 'one'), (2, 'two')")
    conn.close()


def test_new_history_db_uses_duckdb2_storage(tmp_path: Path) -> None:
    """Freshly created databases already use the current storage format."""
    conn = duckdb.connect(str(tmp_path / "history.duckdb"))
    conn.execute("CREATE TABLE t (i INTEGER)")
    tags = conn.execute("SELECT tags FROM duckdb_databases() WHERE NOT internal").fetchone()[0]
    conn.close()
    assert tags["storage_version"] == "v2.0.0+"


def test_migrate_history_storage_upgrades_legacy_db_without_logical_changes(tmp_path: Path) -> None:
    """Explicit migration converts storage format while preserving schema and rows."""
    db_path = tmp_path / "history.duckdb"
    _make_legacy_db(db_path)

    before_version, before_snapshot = migrate_history.read_storage_state(db_path)
    assert before_version == "v1.0.0+"
    assert migrate_history.migrate_history_storage(db_path) is True

    after_version, after_snapshot = migrate_history.read_storage_state(db_path)
    assert after_version == "v2.0.0+"
    assert after_snapshot == before_snapshot

    conn = duckdb.connect(str(db_path), read_only=True)
    assert conn.execute("SELECT value, label FROM sample ORDER BY value").fetchall() == [(1, "one"), (2, "two")]
    conn.close()

    # Re-running is a no-op and must not alter the file logically.
    assert migrate_history.migrate_history_storage(db_path) is False
    assert migrate_history.read_storage_state(db_path)[1] == before_snapshot


def test_migrate_history_storage_missing_file(tmp_path: Path) -> None:
    import pytest

    with pytest.raises(FileNotFoundError):
        migrate_history.migrate_history_storage(tmp_path / "missing.duckdb")


def test_migrate_history_storage_leaves_no_backup_files(tmp_path: Path) -> None:
    db_path = tmp_path / "history.duckdb"
    _make_legacy_db(db_path)
    migrate_history.migrate_history_storage(db_path)
    assert not list(tmp_path.glob("*.duckdb2-backup"))


def test_main_cli_migrates_and_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    db_path = tmp_path / "history.duckdb"
    _make_legacy_db(db_path)

    monkeypatch.setattr("sys.argv", ["migrate_history", str(db_path)])
    assert migrate_history.main() == 0
    assert migrate_history.read_storage_state(db_path)[0] == "v2.0.0+"

    monkeypatch.setattr("sys.argv", ["migrate_history", str(db_path)])
    assert migrate_history.main() == 0

    monkeypatch.setattr("sys.argv", ["migrate_history", str(tmp_path / "missing.duckdb")])
    assert migrate_history.main() == 1
