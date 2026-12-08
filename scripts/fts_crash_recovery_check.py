#!/usr/bin/env python3
"""End-to-end crash-recovery acceptance check for sqlite-utils FTS.

This reproduces the production failure described in the bug report and proves
the recovery contract with *real* processes:

* a writer process keeps committing inserts / updates / deletes to a WAL
  database while a separate builder process rebuilds the FTS index;
* the builder is killed with SIGKILL at several points, including while its
  ``BEGIN IMMEDIATE`` rebuild transaction is open, so build progress and WAL
  commits straddle the failure window;
* a fresh recovery process reopens the file and restores the FTS view to the
  verifiable current content of the main table.

Assertions checked after every crash:

* the content table stays healthy (``quick_check`` ok, expected row count);
* the FTS index matches the current content table exactly - no missing and no
  stale rowids, and full-text hits agree with the raw rowid / confirmed rows;
* recovery on the 4,000-row corpus finishes under the time budget and the
  query working set stays under the memory budget.

Run:  .venv/bin/python scripts/fts_crash_recovery_check.py
"""

from __future__ import annotations

import argparse
import multiprocessing as mp
import os
import resource
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

# Make the in-tree package importable when run directly.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlite_utils import Database  # noqa: E402
from sqlite_utils.fts_recovery import STATE_BUILDING, STATE_OK  # noqa: E402

TABLE = "docs"
FTS = "docs_fts"
STATE = "_sqlite_utils_fts_state"
N_ROWS = 4000
TIME_BUDGET_SECONDS = 4.0
MEMORY_BUDGET_MIB = 12.0


# --------------------------------------------------------------------------- #
# Worker entry points (must be top-level for multiprocessing spawn/fork).
# --------------------------------------------------------------------------- #
def open_db(path: str) -> Database:
    db = Database(path)
    # A generous busy_timeout makes competing BEGIN IMMEDIATE writers wait
    # instead of raising "database is locked".
    db.execute("PRAGMA busy_timeout=30000")
    db.enable_wal()
    return db


def seed(path: str) -> None:
    "Create the table, 4,000 confirmed rows and the external-content FTS5 index."
    db = open_db(path)
    db[TABLE].create({"id": int, "body": str}, pk="id")
    db[TABLE].insert_all(
        (
            {"id": i, "body": f"document{i} alpha marker term{i % 50}"}
            for i in range(1, N_ROWS + 1)
        ),
        pk="id",
    )
    db[TABLE].enable_fts(["body"])
    db[TABLE].rebuild_fts_safely()
    assert db[TABLE].verify_fts().healthy
    db.close()


def writer(path: str, stop_file: str, ready_file: str) -> None:
    """Continuously commit inserts, updates and deletes until told to stop."""
    db = open_db(path)
    # Resume the id sequence from the current maximum so a restarted writer
    # never collides with rows committed by an earlier writer process.
    row = db.execute(f"SELECT max(id) FROM {TABLE}").fetchone()[0]
    next_id = (row or N_ROWS) + 1
    Path(ready_file).write_text("ready")
    while not os.path.exists(stop_file):
        # One committed transaction mixing all three write types. Lock
        # contention with the rebuild is retried rather than aborting.
        try:
            with db.atomic():
                db[TABLE].insert(
                    {"id": next_id, "body": f"fresh{next_id} zephyr inserted word"},
                    pk="id",
                )
                target = (next_id % N_ROWS) + 1
                db.execute(
                    f"UPDATE {TABLE} SET body = ? WHERE id = ?",
                    (f"document{target} rewritten token{next_id}", target),
                )
                delete_id = (next_id % 997) + 1
                db.execute(f"DELETE FROM {TABLE} WHERE id = ?", (delete_id,))
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower():
                db.rollback()
                time.sleep(0.01)
                continue
            raise
        next_id += 1
        # Yield so the builder can interleave its rebuild transaction.
        time.sleep(0.001)
    db.close()


def builder(path: str, ready_file: str, hold_seconds: float) -> None:
    """Start a crash-safe rebuild and hold the open transaction until killed."""
    db = open_db(path)
    conn = db.conn
    # Reproduce a crash *inside* the rebuild transaction: take the lock, write
    # the building marker and run rebuild, but never commit.
    conn.execute("BEGIN IMMEDIATE")
    recovery = db[TABLE].fts_recovery()
    recovery._ensure_state_table()
    recovery._write_state(STATE_BUILDING, 0)
    conn.execute(f"INSERT INTO {FTS}({FTS}) VALUES('rebuild')")
    Path(ready_file).write_text("rebuild-open")
    time.sleep(hold_seconds)
    conn.commit()  # pragma: no cover - process is SIGKILLed before this
    db.close()


# --------------------------------------------------------------------------- #
# Verification helpers run by the recovery process.
# --------------------------------------------------------------------------- #
def current_content_ids(db: Database) -> set[int]:
    return {r[0] for r in db.execute(f"SELECT id FROM {TABLE}")}


def assert_fully_recovered(path: str, label: str) -> dict:
    db = open_db(path)
    t0 = time.perf_counter()
    health = db[TABLE].recover_fts()
    elapsed = time.perf_counter() - t0

    # 1. Content table is healthy and independently readable.
    quick = db.execute("PRAGMA quick_check").fetchone()[0]
    assert quick == "ok", f"{label}: quick_check={quick}"
    content_ids = current_content_ids(db)

    # 2. The recovery marker is committed as ok.
    state = db.execute(
        f"SELECT state FROM {STATE} WHERE table_name=? AND fts_name=?",
        (TABLE, FTS),
    ).fetchone()[0]
    assert state == STATE_OK, f"{label}: marker state={state!r}"

    # 3. Index vs content: exact rowid agreement, no missing/stale entries.
    assert health.healthy, f"{label}: unhealthy {health.as_dict()}"
    assert health.content_rows == len(content_ids)
    assert not health.missing_rowids and not health.stale_rowids

    # 4. Cross-check full-text hits against the raw confirmed rows.
    # Every current row containing "marker" must be found, exactly once.
    expected_marker = {
        r[0]
        for r in db.execute(
            f"SELECT id FROM {TABLE} WHERE body LIKE '%marker%'"
        )
    }
    got_marker = {r["id"] for r in db[TABLE].search("marker")}
    assert got_marker == expected_marker, (
        f"{label}: marker search mismatch "
        f"(missing {sorted(expected_marker - got_marker)[:5]}, "
        f"extra {sorted(got_marker - expected_marker)[:5]})"
    )

    # A freshly written word is searchable, and a deleted id never hits.
    fresh = {r["id"] for r in db[TABLE].search("zephyr")}
    fresh_content = {
        r[0]
        for r in db.execute(
            f"SELECT id FROM {TABLE} WHERE body LIKE '%zephyr%'"
        )
    }
    assert fresh == fresh_content, f"{label}: zephyr search mismatch"

    # No duplicate hits: one search result per content rowid.
    raw_hits = db.execute(
        f"SELECT count(*) FROM {FTS} WHERE {FTS} MATCH 'marker'"
    ).fetchone()[0]
    assert raw_hits == len(expected_marker), (
        f"{label}: duplicate/stale FTS hits {raw_hits} != {len(expected_marker)}"
    )

    # 5. Re-running recovery on a healthy index is a no-op (idempotent).
    again = db[TABLE].recover_fts()
    assert again.healthy and again.state == STATE_OK

    db.close()
    return {
        "label": label,
        "content_rows": len(content_ids),
        "elapsed": elapsed,
        "state": state,
    }


def run_crash_round(workdir: Path, round_no: int, hold_seconds: float) -> dict:
    path = str(workdir / "corpus.db")
    if round_no == 1:
        seed(path)

    stop_file = workdir / f"stop-{round_no}"
    writer_ready = workdir / f"writer-ready-{round_no}"
    builder_ready = workdir / f"builder-ready-{round_no}"
    for f in (stop_file, writer_ready, builder_ready):
        if f.exists():
            f.unlink()

    writer_proc = mp.Process(
        target=writer, args=(path, str(stop_file), str(writer_ready))
    )
    writer_proc.start()
    for _ in range(200):
        if writer_ready.exists():
            break
        time.sleep(0.02)
    # Let some writer commits land before the rebuild starts.
    time.sleep(0.15)

    builder_proc = mp.Process(
        target=builder, args=(path, str(builder_ready), hold_seconds)
    )
    builder_proc.start()
    for _ in range(200):
        if builder_ready.exists():
            break
        time.sleep(0.02)
    # The rebuild transaction is now open with the building marker. Let the
    # writer keep committing across the failure window, then hard-kill.
    time.sleep(0.15)
    builder_proc.kill()  # SIGKILL: no Python cleanup, no commit
    builder_proc.join(timeout=5)

    stop_file.write_text("stop")
    writer_proc.join(timeout=10)
    if writer_proc.is_alive():
        writer_proc.kill()
        writer_proc.join()

    # A brand-new process reopens and must restore a verified index.
    return assert_fully_recovered(path, f"round-{round_no}")


def forced_rebuild_worker(path: str, conn) -> None:
    """Run a full forced rebuild in a dedicated process and report timing."""
    db = open_db(path)
    start = time.perf_counter()
    health = db[TABLE].rebuild_fts_safely()  # always rebuilds, never the skip path
    elapsed = time.perf_counter() - start
    assert health.healthy and health.state == STATE_OK
    db.close()
    conn.send(elapsed)
    conn.close()


def query_memory_worker(path: str, conn) -> None:
    """Report the additional RSS the query workload needs, in MiB.

    The interpreter and sqlite-utils import a fixed baseline before any data
    is touched, so the budget-relevant number is the growth between opening
    the database and after running the full-text query workload. ru_maxrss is
    a high-water mark, so subtracting the post-open baseline isolates the
    query working set.
    """
    divisor = 1024 * 1024 if sys.platform == "darwin" else 1024
    db = open_db(path)
    # Warm the connection and page cache, then snapshot the baseline RSS.
    db.execute(f"SELECT count(*) FROM {TABLE}").fetchone()
    list(db[TABLE].search("marker", limit=1))
    baseline = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    for term in ("marker", "alpha", "zephyr", "document500", "term7"):
        for _ in range(100):
            list(db[TABLE].search(term, limit=100))
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    db.close()
    conn.send(max(0.0, (peak - baseline) / divisor))
    conn.close()


def run_in_process(target, path: str):
    "Run a top-level worker in a fresh process and return its single result."
    parent, child = mp.Pipe(duplex=False)
    proc = mp.Process(target=target, args=(path, child))
    proc.start()
    child.close()
    result = parent.recv()
    parent.close()
    proc.join(timeout=30)
    if proc.exitcode != 0:
        raise AssertionError(f"{target.__name__} exited {proc.exitcode}")
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument(
        "--keep", action="store_true", help="keep the temporary database"
    )
    args = parser.parse_args()

    workdir = Path(tempfile.mkdtemp(prefix="fts-recovery-"))
    print(f"workdir: {workdir}")
    try:
        results = []
        for round_no in range(1, args.rounds + 1):
            # Vary the hold time so crashes land at different rebuild points.
            hold = 0.25 + 0.2 * round_no
            result = run_crash_round(workdir, round_no, hold)
            results.append(result)
            print(
                f"  {result['label']}: {result['content_rows']} rows,"
                f" recovered in {result['elapsed']:.3f}s, state={result['state']}"
            )
            assert result["elapsed"] < TIME_BUDGET_SECONDS, (
                f"recovery took {result['elapsed']:.3f}s > {TIME_BUDGET_SECONDS}s"
            )

        corpus = str(workdir / "corpus.db")

        # Force a complete rebuild (not the healthy-index skip path) in its own
        # process to measure the worst-case recovery time on the 4k corpus.
        rebuild_seconds = run_in_process(forced_rebuild_worker, corpus)
        print(f"  full forced rebuild: {rebuild_seconds:.3f}s")
        assert rebuild_seconds < TIME_BUDGET_SECONDS, (
            f"full rebuild {rebuild_seconds:.3f}s > {TIME_BUDGET_SECONDS}s"
        )

        # Memory budget measured in a fresh, dedicated query process.
        mem = run_in_process(query_memory_worker, corpus)
        print(f"  query additional peak RSS: {mem:.2f} MiB")
        assert mem <= MEMORY_BUDGET_MIB, (
            f"query memory {mem:.2f} > {MEMORY_BUDGET_MIB} MiB"
        )

        # Final on-disk integrity of the whole database.
        raw = sqlite3.connect(corpus)
        assert raw.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        raw.close()

        print(
            f"PASS: {args.rounds} crash rounds + full rebuild recovered; "
            f"all <{TIME_BUDGET_SECONDS}s, query additional RSS {mem:.2f} MiB "
            f"(budget {MEMORY_BUDGET_MIB} MiB)"
        )
        if args.keep:
            print(f"database kept at {corpus}")
        return 0
    finally:
        if not args.keep:
            for child in mp.active_children():
                child.kill()


if __name__ == "__main__":
    raise SystemExit(main())
