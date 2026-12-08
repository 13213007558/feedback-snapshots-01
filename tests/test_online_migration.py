"""
Tests for sqlite_utils.online_migration.OnlineMigration.

Crash/recovery scenarios run the migration in a subprocess (tests/om_worker.py)
so a kill simulates a crashed process, and verification happens in a fresh
independent process.
"""

import hashlib
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sqlite_utils import Database
from sqlite_utils.online_migration import (
    MigrationSpecMismatchError,
    OnlineMigration,
)

ROOT = Path(__file__).resolve().parent.parent

MIGRATION_KWARGS = dict(
    types={"price": float},
    add_indexes=[["price"]],
    drop_indexes=["idx_items_name"],
    batch_size=500,
)


def run_worker(*args, expect_code=0):
    result = subprocess.run(
        [sys.executable, "-m", "tests.om_worker", *[str(a) for a in args]],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=600,
    )
    if expect_code is not None:
        assert result.returncode == expect_code, (
            f"worker exited {result.returncode}\nstdout: {result.stdout}\n"
            f"stderr: {result.stderr}"
        )
    return result


def recovered_seconds(result):
    match = next(
        line for line in result.stdout.splitlines() if line.startswith("RECOVERED")
    )
    return float(match.split()[1])


def build_db(path, rows, payload_len):
    run_worker("build", path, rows, payload_len)


def hash_items(db):
    digest = hashlib.sha256()
    for row in db.conn.execute(
        "SELECT id, name, price, payload FROM items ORDER BY id"
    ):
        digest.update(repr(tuple(row)).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def populate(db, rows, payload_len=100):
    db.enable_wal()
    db["items"].insert_all(
        (
            {
                "id": i,
                "name": f"name-{i}",
                "price": f"{i}.5",
                "payload": "x" * payload_len,
            }
            for i in range(1, rows + 1)
        ),
        pk="id",
    )
    db["items"].create_index(["name"])


# -- crash at two different switch points, verified by independent processes --


def test_crash_during_copy_then_recovers(tmp_path):
    db_path = tmp_path / "crash_copy.db"
    writes_file = tmp_path / "writes.json"
    build_db(db_path, 4000, 100)

    result = run_worker(
        "migrate", db_path, 4000, "batch:2", writes_file, expect_code=42
    )
    assert "KILLED at batch 2" in result.stdout

    # The live schema is still the old generation, migration state is pending
    db = Database(db_path)
    assert "TEXT" in db["items"].schema
    assert {ix.name for ix in db["items"].indexes} == {"idx_items_name"}
    pending = OnlineMigration.pending(db)
    assert len(pending) == 1 and pending[0]["phase"] == "copy"
    db.conn.close()

    result = run_worker("recover", db_path)
    assert recovered_seconds(result) < 2.0

    result = run_worker("verify", db_path, 4000, 100, writes_file)
    assert "VERIFY OK" in result.stdout


def test_crash_before_swap_then_recovers(tmp_path):
    db_path = tmp_path / "crash_swap.db"
    writes_file = tmp_path / "writes.json"
    build_db(db_path, 4000, 100)

    result = run_worker(
        "migrate", db_path, 4000, "before_swap", writes_file, expect_code=42
    )
    assert "KILLED before swap" in result.stdout

    # Swap rolled back atomically: old generation is still fully in place
    db = Database(db_path)
    assert "TEXT" in db["items"].schema
    assert {ix.name for ix in db["items"].indexes} == {"idx_items_name"}
    pending = OnlineMigration.pending(db)
    assert len(pending) == 1 and pending[0]["phase"] == "swap"
    db.conn.close()

    result = run_worker("recover", db_path)
    assert recovered_seconds(result) < 2.0

    result = run_worker("verify", db_path, 4000, 100, writes_file)
    assert "VERIFY OK" in result.stdout


def test_clean_migration_verified_by_independent_process(tmp_path):
    db_path = tmp_path / "clean.db"
    writes_file = tmp_path / "writes.json"
    build_db(db_path, 3000, 100)
    result = run_worker("migrate", db_path, 3000, "none", writes_file)
    assert "MIGRATION DONE" in result.stdout
    result = run_worker("verify", db_path, 3000, 100, writes_file)
    assert "VERIFY OK" in result.stdout


# -- reader isolation and write durability (in-process) ----------------------


def test_reader_snapshot_hash_stable_across_migration(tmp_path):
    db_path = tmp_path / "reader.db"
    db = Database(db_path)
    populate(db, 1000)

    reader = Database(db_path)
    reader.conn.execute("BEGIN")
    hash_before = hash_items(reader)
    schema_before = reader["items"].schema
    assert "TEXT" in schema_before

    OnlineMigration(db, "items", **{**MIGRATION_KWARGS, "batch_size": 100}).run()

    # Same read transaction: identical snapshot, identical hash, old schema
    assert hash_items(reader) == hash_before
    assert reader["items"].schema == schema_before
    reader.conn.execute("ROLLBACK")

    # A fresh read sees the new generation
    assert "REAL" in reader["items"].schema
    assert hash_items(reader) != hash_before


def test_confirmed_concurrent_writes_are_not_lost(tmp_path):
    db_path = tmp_path / "writes.db"
    db = Database(db_path)
    populate(db, 2000)

    state = {"batches": 0}

    def on_batch(migration):
        state["batches"] += 1
        if state["batches"] == 1:
            writer = Database(db_path)
            writer.conn.execute("PRAGMA busy_timeout = 30000")
            writer["items"].insert(
                {"id": 9001, "name": "confirmed", "price": "1.5", "payload": "p"}
            )
            writer["items"].update(1, {"name": "updated-1"})
            writer["items"].delete(2)
            writer.conn.close()

    OnlineMigration(db, "items", on_batch=on_batch, **MIGRATION_KWARGS).run()

    rows = {row["id"]: row for row in db["items"].rows}
    assert rows[9001]["name"] == "confirmed"
    assert rows[9001]["price"] == 1.5
    assert rows[1]["name"] == "updated-1"
    assert 2 not in rows
    assert len(rows) == 2000


def test_resume_with_mismatched_parameters_fails(tmp_path):
    db_path = tmp_path / "mismatch.db"
    db = Database(db_path)
    populate(db, 500)
    migration = OnlineMigration(db, "items", **{**MIGRATION_KWARGS, "batch_size": 100})
    migration._spec = migration._build_spec()
    migration._init_phase(db.conn, migration._spec)
    with pytest.raises(MigrationSpecMismatchError):
        OnlineMigration(db, "items", types={"price": str}).run()
    # Original parameters still resume cleanly
    OnlineMigration(db, "items", **{**MIGRATION_KWARGS, "batch_size": 100}).run()
    assert OnlineMigration.pending(db) == []


def test_rerun_after_completion_is_noop(tmp_path):
    db_path = tmp_path / "noop.db"
    db = Database(db_path)
    populate(db, 500)
    OnlineMigration(db, "items", **MIGRATION_KWARGS).run()
    hash_after_first = hash_items(db)
    OnlineMigration(db, "items", **MIGRATION_KWARGS).run()
    assert hash_items(db) == hash_after_first
    assert OnlineMigration.pending(db) == []


def test_recover_all_resumes_interrupted_migration(tmp_path):
    db_path = tmp_path / "recover_all.db"
    writes_file = tmp_path / "writes.json"
    build_db(db_path, 3000, 100)
    run_worker("migrate", db_path, 3000, "batch:1", writes_file, expect_code=42)

    db = Database(db_path)
    recovered = OnlineMigration.recover_all(db)
    assert len(recovered) == 1
    assert OnlineMigration.pending(db) == []
    report = recovered[0].verify()
    assert report["ok"], report
    db.conn.close()

    result = run_worker("verify", db_path, 3000, 100, writes_file)
    assert "VERIFY OK" in result.stdout


# -- acceptance: 32 MiB database ---------------------------------------------

ROWS_32MIB = 33000
PAYLOAD_32MIB = 1000


@pytest.fixture(scope="module")
def acceptance_db(tmp_path_factory):
    directory = tmp_path_factory.mktemp("acceptance")
    db_path = directory / "source.db"
    build_db(db_path, ROWS_32MIB, PAYLOAD_32MIB)
    size = db_path.stat().st_size
    assert size >= 32 * 1024 * 1024, f"acceptance db is only {size} bytes"
    return db_path


def test_acceptance_recovery_within_two_seconds(acceptance_db, tmp_path):
    for kill_at in ("batch:3", "before_swap"):
        db_path = tmp_path / "acceptance_{}.db".format(kill_at.replace(":", "_"))
        writes_file = tmp_path / "writes_{}.json".format(kill_at.replace(":", "_"))
        shutil.copy(acceptance_db, db_path)
        run_worker("migrate", db_path, ROWS_32MIB, kill_at, writes_file, expect_code=42)
        result = run_worker("recover", db_path)
        elapsed = recovered_seconds(result)
        assert elapsed < 2.0, f"recovery after {kill_at} took {elapsed:.3f}s"
        result = run_worker("verify", db_path, ROWS_32MIB, PAYLOAD_32MIB, writes_file)
        assert "VERIFY OK" in result.stdout


def test_acceptance_read_latency_during_migration(acceptance_db, tmp_path):
    db_path = tmp_path / "acceptance_reads.db"
    shutil.copy(acceptance_db, db_path)

    stop = threading.Event()
    max_latency = []

    def reader():
        connection = Database(db_path).conn
        connection.execute("PRAGMA busy_timeout = 30000")
        worst = 0.0
        i = 0
        while not stop.is_set():
            i += 1
            start = time.perf_counter()
            connection.execute(
                "SELECT * FROM items WHERE id = ?", (i % ROWS_32MIB + 1,)
            ).fetchone()
            worst = max(worst, time.perf_counter() - start)
        max_latency.append(worst)
        connection.close()

    thread = threading.Thread(target=reader)
    thread.start()
    try:
        db = Database(db_path)
        migration = OnlineMigration(db, "items", **MIGRATION_KWARGS)
        migration.run()
        assert migration.verify()["ok"]
    finally:
        stop.set()
        thread.join(timeout=30)

    assert max_latency and max_latency[0] < 0.150, (
        f"single read stalled {max_latency[0] * 1000:.1f}ms during migration"
    )
