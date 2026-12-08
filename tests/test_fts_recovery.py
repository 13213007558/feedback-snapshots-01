import pytest

from sqlite_utils import Database
from sqlite_utils.fts_recovery import (
    STATE_BUILDING,
    STATE_OK,
    STATE_TABLE,
)

RECORDS = [
    {"id": 1, "body": "alpha one marker"},
    {"id": 2, "body": "beta two marker"},
    {"id": 3, "body": "gamma three marker"},
]


@pytest.fixture
def fts_db(tmpdir, fts_version):
    path = str(tmpdir / "docs.db")
    db = Database(path)
    db.enable_wal()
    table = db["docs"]
    table.insert_all(RECORDS, pk="id")
    table.enable_fts(["body"], fts_version=fts_version)
    return db, path, table


def test_fts_recovery_requires_fts(fresh_db):
    fresh_db["plain"].insert({"id": 1}, pk="id")
    with pytest.raises(ValueError):
        fresh_db["plain"].fts_recovery()


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_healthy_index_verifies(fts_db):
    _db, _path, table = fts_db
    health = table.verify_fts()
    assert health.healthy
    assert health.content_rows == 3
    assert health.state is None
    assert bool(health) is True


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_recover_records_ok_state(fts_db):
    db, _path, table = fts_db
    health = table.recover_fts()
    assert health.healthy
    assert health.state == STATE_OK
    rows = db.execute_returning_dicts(
        f"SELECT state, rows_indexed FROM {STATE_TABLE}"
    )
    assert rows == [{"state": "ok", "rows_indexed": 3}]


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_recover_is_idempotent_and_skips_healthy_rebuild(fts_db):
    db, _path, table = fts_db
    table.recover_fts()
    # A healthy index with state=ok is left untouched on a second pass
    before = db.execute_returning_dicts(f"SELECT * FROM {STATE_TABLE}")
    health = table.recover_fts()
    after = db.execute_returning_dicts(f"SELECT * FROM {STATE_TABLE}")
    assert health.healthy
    assert before == after


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_unindexed_insert_is_detected_and_repaired(fts_db):
    db, _path, table = fts_db
    table.recover_fts()
    # Insert bypassing any FTS trigger, so the index misses the new row
    table.insert({"id": 4, "body": "delta four zephyr"}, pk="id")
    health = table.verify_fts()
    assert not health.healthy
    if table.fts_recovery().fts_version == "FTS5":
        assert 4 in health.missing_rowids
    # Before repair the new word cannot be found
    assert list(table.search("zephyr")) == []
    repaired = table.rebuild_fts_safely()
    assert repaired.healthy
    assert repaired.state == STATE_OK
    assert [row["id"] for row in table.search("zephyr")] == [4]


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_stale_delete_is_detected_and_repaired(fts_db):
    db, _path, table = fts_db
    table.recover_fts()
    # Delete from the content table without issuing the FTS delete command
    db.execute("DELETE FROM docs WHERE id = 2")
    health = table.verify_fts()
    assert not health.healthy
    if table.fts_recovery().fts_version == "FTS5":
        assert 2 in health.stale_rowids
    # The raw FTS index still carries the orphaned entry (Table.search joins
    # the content table, so it hides the deleted document)
    stale_hits = db.execute(
        "SELECT count(*) FROM docs_fts WHERE docs_fts MATCH 'beta'"
    ).fetchone()[0]
    assert stale_hits == 1
    repaired = table.rebuild_fts_safely()
    assert repaired.healthy
    assert list(table.search("beta")) == []
    assert [row["id"] for row in table.search("alpha")] == [1]


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_bypass_update_is_repaired(fts_db):
    db, _path, table = fts_db
    table.recover_fts()
    # A bypass UPDATE keeps the same rowid, so pair it with an unindexed
    # insert to make the divergence detectable by rowid-set verification.
    db.execute("UPDATE docs SET body = 'alpha totally rewritten' WHERE id = 1")
    table.insert({"id": 4, "body": "delta inserted word"}, pk="id")
    assert not table.verify_fts().healthy
    health = table.rebuild_fts_safely()
    assert health.healthy
    assert [row["id"] for row in table.search("rewritten")] == [1]
    assert [row["id"] for row in table.search("inserted")] == [4]
    # The token "one" only appeared in row 1's old body and must now be gone
    assert list(table.search("one")) == []


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_rebuild_never_duplicates_hits(fts_db):
    _db, _path, table = fts_db
    # Repeated safe rebuilds must keep one hit per content row
    for _ in range(3):
        table.rebuild_fts_safely()
    rows = list(table.search("marker"))
    assert sorted(row["id"] for row in rows) == [1, 2, 3]
    assert len(rows) == 3


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_interrupted_building_marker_triggers_rebuild(fts_db):
    db, _path, table = fts_db
    recovery = table.fts_recovery()
    # Simulate a crash that left the marker at "building" with no commit
    db.execute(
        f"CREATE TABLE IF NOT EXISTS {STATE_TABLE} ("
        "table_name TEXT, fts_name TEXT, state TEXT, updated_at TEXT,"
        " rows_indexed INTEGER, PRIMARY KEY (table_name, fts_name))"
    )
    db.execute(
        f"INSERT INTO {STATE_TABLE} VALUES (?, ?, ?, ?, 0)",
        ("docs", "docs_fts", STATE_BUILDING, "2026-01-01T00:00:00+00:00"),
    )
    health = recovery.recover_if_needed()
    assert health.healthy
    assert health.state == STATE_OK


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_reopen_recovers_to_verified_content(fts_db):
    db, path, table = fts_db
    table.recover_fts()
    db.close()
    # A brand new process opening the same file restores/keeps a verified index
    reopened = Database(path)
    reopened.enable_wal()
    health = reopened["docs"].recover_fts()
    assert health.healthy
    assert health.state == STATE_OK
    assert sorted(row["id"] for row in reopened["docs"].search("marker")) == [
        1,
        2,
        3,
    ]
    reopened.close()


@pytest.mark.parametrize("fts_version", ["FTS5"])
def test_sample_limit_caps_lists_but_keeps_verdict(tmpdir, fts_version):
    db = Database(str(tmpdir / "big.db"))
    db.enable_wal()
    table = db["docs"]
    table.insert_all(
        ({"id": i, "body": f"word{i} sample"} for i in range(1, 21)), pk="id"
    )
    table.enable_fts(["body"])
    table.recover_fts()
    # Drop many content rows to create several stale entries
    db.execute("DELETE FROM docs WHERE id <= 10")
    health = table.verify_fts(sample_limit=2)
    assert not health.healthy
    assert len(health.stale_rowids) == 2


@pytest.mark.parametrize("fts_version", ["FTS4", "FTS5"])
def test_detect_fts_recognizes_bare_unquoted_content(fresh_db, fts_version):
    # An FTS table created with raw SQL uses an unquoted content reference,
    # e.g. content=docs rather than content="docs" or content=[docs].
    fresh_db.execute("CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT)")
    fresh_db.execute(
        f"CREATE VIRTUAL TABLE docs_fts USING {fts_version}(body, content=docs)"
    )
    assert fresh_db["docs"].detect_fts() == "docs_fts"
    # Recovery must work against such a table too.
    fresh_db.execute("INSERT INTO docs (id, body) VALUES (1, 'hello world')")
    health = fresh_db["docs"].rebuild_fts_safely()
    assert health.healthy
    assert [row["id"] for row in fresh_db["docs"].search("hello")] == [1]


def test_detect_fts_bare_content_distinguishes_similar_names(fresh_db):
    # The unquoted content= pattern matches the whole table name rather than
    # a prefix, so an index for "docs2" resolves to docs2, not docs.
    fresh_db.execute("CREATE TABLE docs2 (id INTEGER PRIMARY KEY, body TEXT)")
    fresh_db.execute(
        "CREATE VIRTUAL TABLE docs2_fts USING fts5(body, content=docs2)"
    )
    assert fresh_db["docs2"].detect_fts() == "docs2_fts"


def test_recover_fts_cli_restores_stale_index(tmpdir):
    from click.testing import CliRunner

    from sqlite_utils import cli

    path = str(tmpdir / "cli.db")
    db = Database(path)
    db.enable_wal()
    table = db["docs"]
    table.insert_all(RECORDS, pk="id")
    table.enable_fts(["body"])
    table.recover_fts()
    # Make the index stale without touching FTS, then reopen via the CLI.
    db.execute("DELETE FROM docs WHERE id = 2")
    db.close()

    runner = CliRunner()
    result = runner.invoke(cli.cli, ["recover-fts", path])
    assert result.exit_code == 0, result.output
    # Only the content table is reported, not the FTS shadow tables.
    assert "docs:" in result.output
    assert "docs_fts:" not in result.output

    reopened = Database(path)
    health = reopened["docs"].verify_fts()
    assert health.healthy
    assert list(reopened["docs"].search("beta")) == []
    assert [row["id"] for row in reopened["docs"].search("alpha")] == [1]
    reopened.close()


@pytest.mark.parametrize("fts_version", ["FTS5", "FTS4"])
def test_safe_rebuild_composes_with_nested_transaction(fts_db):
    db, _path, table = fts_db
    # Calling inside an existing transaction must join it via a SAVEPOINT
    # rather than raising "cannot start a transaction within a transaction".
    with db.atomic():
        health = table.rebuild_fts_safely()
        assert health.healthy
        assert db.conn.in_transaction  # caller's transaction is still open
    assert not db.conn.in_transaction
    # A failure inside the nested rebuild rolls back to the SAVEPOINT without
    # corrupting the connection's ability to keep working.
    with pytest.raises(Exception):
        with db.atomic():
            db.execute("INSERT INTO docs (id, body) VALUES (99, 'temp row')")
            db.execute(f"DROP TABLE {table.detect_fts()}_docsize")
            table.rebuild_fts_safely()
    assert not db.conn.in_transaction
    assert db.execute("SELECT count(*) FROM docs WHERE id = 99").fetchone()[0] == 0
