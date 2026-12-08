"""Executable acceptance lab for :mod:`apsw.syncguard`.

This module is both a runnable CLI (``python -m apsw.sync_recovery_lab
verify``) and an importable harness for independent verification probes.  It
builds a real APSW/SQLite changeset segment, runs two writer threads and one
snapshot reader concurrently, kills the process (``os._exit``) inside the
conflict callback after partial decisions but before the batch is confirmed,
then reopens in a fresh process, performs the confirmation/status step and
re-sends the same segment.

Machine-greppable evidence lines use the ``KEY=value`` convention
(``WRITER_SETUP``, ``PARTIAL_DECISION``, ``EXIT_POINT``, ``REOPEN_ROW``,
``CONFIRM_STEP``, ``RESEND``, ``ITEM``, ``EXPLAIN``, ``IDEMPOTENT_RESEND``,
``HEALTH_PROGRESS``, ``MEMORY_RESULT``, ``ACCEPTANCE_OK``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from apsw.syncguard import (
    DECISION_APPLIED,
    DECISION_OVERWRITE_INCOMING_NEWER,
    DECISION_REJECT_LOCAL_NEWER,
    BatchOutcome,
    SyncReceiver,
    apsw,
    peak_rss_kib,
    resident_rss_kib,
)

MODULE = "apsw.sync_recovery_lab"
CRASH_EXIT_CODE = 2
BATCH_ID = "B-W19-SEG-001"
MEMORY_BATCH_ID = "B-W19-MEM-1000"
MEMORY_ITEM_COUNT = 1000
MEMORY_LIMIT_KIB = 12 * 1024

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sync_items (
    id      INTEGER PRIMARY KEY,
    title   TEXT NOT NULL,
    version INTEGER NOT NULL,
    writer  TEXT NOT NULL,
    note    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS lab_progress (
    writer        TEXT PRIMARY KEY,
    commits       INTEGER NOT NULL,
    last_key      INTEGER,
    last_version  INTEGER,
    updated_at    TEXT NOT NULL
);
"""

SEED_IDS = [1, 2, 3, 4, 5, 6, 7, 8, 10]


def _now() -> str:
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _fmt_key(key: Any) -> str:
    if isinstance(key, list):
        return ",".join(f"{name}={value!r}" for name, value in key)
    return repr(key)


def _key_fields(key_pairs: Any) -> str:
    """Human-readable + machine-parseable key evidence for log lines."""
    return f"key={_fmt_key(key_pairs)} key_json={json.dumps(key_pairs, separators=(',', ':'))}"


def _key_id_from_line(line: str) -> int | None:
    match = re.search(r"key_json=(\[\[.*?\]\])", line)
    if not match:
        return None
    try:
        pairs = json.loads(match.group(1))
    except json.JSONDecodeError:
        return None
    for name, value in pairs:
        if name == "id":
            return int(value)
    if pairs:
        return int(pairs[0][1])
    return None


def _field(line: str, name: str) -> str | None:
    match = re.search(rf"\b{re.escape(name)}=(\S+)", line)
    return match.group(1) if match else None


def _repo_root() -> str:
    module_file = getattr(apsw, "__file__", None)
    if module_file and os.path.basename(os.path.dirname(module_file)) == "apsw":
        return os.path.dirname(os.path.dirname(os.path.abspath(module_file)))
    return os.getcwd()


def _child_env() -> dict[str, str]:
    env = os.environ.copy()
    root = _repo_root()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = root + (os.pathsep + existing if existing else "")
    env["PYTHONHASHSEED"] = "1"
    return env


def _connect(db_path: str, *, readonly: bool = False) -> apsw.Connection:
    if readonly:
        uri = f"file:{Path(db_path).resolve()}?mode=ro"
        conn = apsw.Connection(uri, flags=apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI)
    else:
        conn = apsw.Connection(str(db_path))
        conn.pragma("busy_timeout", 20_000)
        conn.pragma("synchronous", "NORMAL")
        conn.pragma("journal_mode", "WAL")
    return conn


# ---------------------------------------------------------------------------
# Fixture construction
# ---------------------------------------------------------------------------

def seed_rows() -> list[tuple[Any, ...]]:
    return [
        (item_id, f"item-{item_id}-seed", 1, "seed", "common-base-seed")
        for item_id in SEED_IDS
    ]


def build_receiver_db(db_path: str | Path, *, seed: bool = True) -> None:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect(str(path))
    conn.execute(SCHEMA_SQL)
    if seed:
        conn.executemany(
            "INSERT INTO sync_items(id, title, version, writer, note) VALUES (?,?,?,?,?)",
            seed_rows(),
        )
    conn.close()


def build_scenario_segment(source_path: str | Path) -> bytes:
    """Build the 12-item conflict segment from a peer source database."""
    source = Path(source_path)
    source.parent.mkdir(parents=True, exist_ok=True)
    conn = _connect(str(source))
    conn.execute(SCHEMA_SQL)
    conn.executemany(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES (?,?,?,?,?)",
        seed_rows(),
    )
    session = apsw.Session(conn, "main")
    session.attach()
    conn.execute("BEGIN")
    for item_id in range(1, 7):  # ids 1..6: peer revision 2 based on seed v1
        conn.execute(
            "UPDATE sync_items SET title = ?, version = 2, writer = 'peer', "
            "note = 'W19-segment-peer' WHERE id = ?",
            (f"peer-{item_id}-r2", item_id),
        )
    # id 7: peer jumps to v5; a local writer concurrently reaches v2 -> incoming wins.
    conn.execute(
        "UPDATE sync_items SET title = 'peer-7-r5', version = 5, writer = 'peer', "
        "note = 'W19-peer-ahead' WHERE id = 7"
    )
    conn.execute(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES "
        "(101, 'peer-101-new', 2, 'peer', 'W19-clean-insert')"
    )
    conn.execute(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES "
        "(102, 'peer-102-new', 2, 'peer', 'W19-clean-insert')"
    )
    # Keys 200/201 are inserted by the segment; the local writers pre-insert
    # competing rows in the receiver before ingestion.
    conn.execute(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES "
        "(200, 'peer-200-ins', 2, 'peer', 'W19-insert-conflict-local-newer')"
    )
    conn.execute(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES "
        "(201, 'peer-201-ins', 4, 'peer', 'W19-insert-conflict-incoming-newer')"
    )
    conn.execute("DELETE FROM sync_items WHERE id = 10")
    conn.execute("COMMIT")
    changeset = session.changeset()
    conn.close()
    return bytes(changeset)


def build_bulk_segment(segment_path: str | Path, item_count: int = MEMORY_ITEM_COUNT) -> None:
    """Build a segment of ``item_count`` clean INSERTs for the memory probe."""
    segment = Path(segment_path)
    segment.parent.mkdir(parents=True, exist_ok=True)
    source = segment.parent / f"{segment.stem}-source.db"
    conn = _connect(str(source))
    conn.execute(
        "CREATE TABLE sync_items (id INTEGER PRIMARY KEY, title TEXT NOT NULL, "
        "version INTEGER NOT NULL, writer TEXT NOT NULL, note TEXT NOT NULL DEFAULT '')"
    )
    session = apsw.Session(conn, "main")
    session.attach()
    conn.execute("BEGIN")
    conn.executemany(
        "INSERT INTO sync_items(id, title, version, writer, note) VALUES (?,?,?,?,?)",
        [
            (item_id, f"bulk-{item_id}", 1, "bulk-peer", "memory-batch")
            for item_id in range(1, item_count + 1)
        ],
    )
    conn.execute("COMMIT")
    data = bytes(session.changeset())
    conn.close()
    segment.write_bytes(data)


def build_scenario(workdir: str | Path) -> dict[str, Any]:
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    source_path = directory / "source.db"
    segment_path = directory / "segment.bin"
    db_path = directory / "receiver.db"
    if not segment_path.exists():
        segment_path.write_bytes(build_scenario_segment(source_path))
    build_receiver_db(db_path)
    manifest = {
        "batch_id": BATCH_ID,
        "workdir": str(directory),
        "db": str(db_path),
        "segment": str(segment_path),
        "source_db": str(source_path),
        "segment_sha256": hashlib.sha256(segment_path.read_bytes()).hexdigest(),
        "item_count": 12,
        "expected_decisions": {
            DECISION_REJECT_LOCAL_NEWER: 5,
            DECISION_OVERWRITE_INCOMING_NEWER: 2,
            DECISION_APPLIED: 5,
        },
        "partial_crash_keys": [1, 2],
    }
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
    return manifest


def load_manifest(workdir: str | Path) -> dict[str, Any]:
    path = Path(workdir) / "manifest.json"
    if path.exists():
        return json.loads(path.read_text())
    return build_scenario(workdir)


# ---------------------------------------------------------------------------
# Concurrent writers and snapshot reader
# ---------------------------------------------------------------------------

# Contested local writes committed by the two writer threads before ingestion.
# w1 owns keys 1, 2 (updates to v3) and pre-inserts key 200 at v3.
# w2 owns keys 3, 4, 7 (updates to v3/v2) and pre-inserts key 201 at v1.
WRITER_PLANS: dict[str, dict[str, Any]] = {
    "w1": {
        "updates": [
            (1, 3, "local-1-w1-v3"),
            (2, 3, "local-2-w1-v3"),
        ],
        "inserts": [(200, 3, "local-200-w1-v3")],
        "health_key": 6001,
        "keys": [1, 2, 200],
        "versions": [3, 3, 3],
        "last_key": 200,
        "last_version": 3,
    },
    "w2": {
        "updates": [
            (3, 3, "local-3-w2-v3"),
            (4, 3, "local-4-w2-v3"),
            (7, 2, "local-7-w2-v2"),
        ],
        "inserts": [(201, 1, "local-201-w2-v1")],
        "health_key": 7001,
        "keys": [3, 4, 7, 201],
        "versions": [3, 3, 2, 1],
        "last_key": 201,
        "last_version": 1,
    },
}


class WriterTeam:
    """Two named writer threads with a deterministic contested setup."""

    def __init__(
        self,
        db_path: str,
        *,
        health_rounds: int | None = None,
        contested_setup: bool = True,
    ) -> None:
        self.db_path = str(db_path)
        self.health_rounds = health_rounds
        self.contested_setup = contested_setup
        self.stop = threading.Event()
        self.setup_committed: dict[str, bool] = {}
        self.setup_events = {writer: threading.Event() for writer in WRITER_PLANS}
        self.threads: list[threading.Thread] = []
        self.progress: dict[str, int] = {}

    def start(self) -> "WriterTeam":
        for writer_id in WRITER_PLANS:
            thread = threading.Thread(
                target=self._writer_main, name=f"local-writer-{writer_id}", args=(writer_id,), daemon=True
            )
            thread.start()
            self.threads.append(thread)
        return self

    def wait_setup(self, timeout: float = 20.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if all(event.is_set() for event in self.setup_events.values()):
                return True
            time.sleep(0.01)
        return all(event.is_set() for event in self.setup_events.values())

    def join_rounds(self, timeout: float = 30.0) -> None:
        for thread in self.threads:
            thread.join(timeout)

    def stop_and_join(self, timeout: float = 10.0) -> None:
        self.stop.set()
        for thread in self.threads:
            thread.join(timeout)

    def _writer_main(self, writer_id: str) -> None:
        plan = WRITER_PLANS[writer_id]
        conn = _connect(self.db_path)
        try:
            if self.contested_setup:
                conn.execute("BEGIN IMMEDIATE")
                for key, version, title in plan["updates"]:
                    conn.execute(
                        "UPDATE sync_items SET title = ?, version = ?, writer = ?, note = ? WHERE id = ?",
                        (title, version, writer_id, "concurrent-local-write", key),
                    )
                for key, version, title in plan["inserts"]:
                    conn.execute(
                        "INSERT INTO sync_items(id, title, version, writer, note) VALUES (?,?,?,?,?) "
                        "ON CONFLICT(id) DO UPDATE SET title = excluded.title, "
                        "version = excluded.version, writer = excluded.writer, note = excluded.note",
                        (key, title, version, writer_id, "pre-inserted-local"),
                    )
                conn.execute(
                    "INSERT INTO lab_progress(writer, commits, last_key, last_version, updated_at) "
                    "VALUES (?, 1, ?, ?, ?) ON CONFLICT(writer) DO UPDATE SET "
                    "commits = lab_progress.commits + 1, last_key = excluded.last_key, "
                    "last_version = excluded.last_version, updated_at = excluded.updated_at",
                    (writer_id, plan["last_key"], plan["last_version"], _now()),
                )
                conn.execute("COMMIT")
                self.setup_committed[writer_id] = True
                self.setup_events[writer_id].set()
                print(
                    f"WRITER_SETUP writer={writer_id} keys={plan['keys']} versions={plan['versions']} "
                    f"commits=1",
                    flush=True,
                )

            round_no = 0
            while not self.stop.is_set():
                round_no += 1
                health_key = plan["health_key"]
                health_version = 100 + round_no
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO sync_items(id, title, version, writer, note) VALUES (?,?,?,?,?) "
                    "ON CONFLICT(id) DO UPDATE SET title = excluded.title, "
                    "version = excluded.version, writer = excluded.writer, note = excluded.note",
                    (health_key, f"health-{writer_id}-{round_no}", health_version, writer_id,
                     "sustained-healthy-write"),
                )
                conn.execute(
                    "INSERT INTO lab_progress(writer, commits, last_key, last_version, updated_at) "
                    "VALUES (?, 1, ?, ?, ?) ON CONFLICT(writer) DO UPDATE SET "
                    "commits = lab_progress.commits + 1, last_key = excluded.last_key, "
                    "last_version = excluded.last_version, updated_at = excluded.updated_at",
                    (writer_id, health_key, health_version, _now()),
                )
                conn.execute("COMMIT")
                self.progress[writer_id] = round_no + (1 if self.contested_setup else 0)
                if self.health_rounds is not None and round_no >= self.health_rounds:
                    break
                self.stop.wait(0.005)
        finally:
            conn.close()


class SnapshotReader(threading.Thread):
    """One reader taking repeated consistent read snapshots."""

    def __init__(self, db_path: str, *, rounds: int | None = None, interval: float = 0.02) -> None:
        super().__init__(name="snapshot-reader", daemon=True)
        self.db_path = str(db_path)
        self.rounds = rounds
        self.interval = interval
        self.stop_event = threading.Event()
        self.samples: list[dict[str, Any]] = []

    def run(self) -> None:
        conn = _connect(self.db_path)
        sample_no = 0
        try:
            while not self.stop_event.is_set():
                conn.execute("BEGIN")
                item_count = conn.execute("SELECT COUNT(*) FROM sync_items").fetchone()[0]
                max_version = conn.execute("SELECT COALESCE(MAX(version), 0) FROM sync_items").fetchone()[0]
                progress = dict(
                    conn.execute("SELECT writer, commits FROM lab_progress ORDER BY writer").fetchall()
                )
                conn.execute("COMMIT")
                sample_no += 1
                self.samples.append(
                    {"n": sample_no, "items": item_count, "max_version": max_version, "progress": progress}
                )
                print(
                    f"READER_SAMPLE n={sample_no} items={item_count} "
                    f"max_version={max_version} progress={progress}",
                    flush=True,
                )
                if self.rounds is not None and sample_no >= self.rounds:
                    break
                self.stop_event.wait(self.interval)
        finally:
            conn.close()

    def stop(self) -> None:
        self.stop_event.set()


# ---------------------------------------------------------------------------
# Phase commands
# ---------------------------------------------------------------------------

def run_crash_phase(
    db_path: str,
    segment_path: str,
    batch_id: str,
    *,
    after_decisions: int = 2,
    after_observed: int | None = None,
) -> int:
    """Run writers+reader and ingest; crash with os._exit at the hook point."""
    segment = Path(segment_path).read_bytes()
    receiver = SyncReceiver(db_path)
    team = WriterTeam(db_path)
    reader = SnapshotReader(db_path)
    team.start()
    reader.start()
    if not team.wait_setup():
        raise RuntimeError("concurrent writer setup did not commit before ingestion")
    # Let the two health writers and the snapshot reader run concurrently for
    # a visible window before the batch callback reaches its crash point.
    time.sleep(0.25)
    print(
        f"CRASH_PHASE_READY batch={batch_id} after_decisions={after_decisions} "
        f"after_observed={after_observed} writers=2 reader=1 "
        f"writer_progress={team.progress}",
        flush=True,
    )

    state = {"decisions": 0, "observed": 0}

    def crash_hook(event: str, context: dict[str, Any]) -> None:
        if event == "decision":
            state["decisions"] += 1
            print(
                f"PARTIAL_DECISION batch={context['batch_id']} seq={context['seq']} "
                f"table={context['table']} {_key_fields(context['key'])} "
                f"reason={context['reason_name']} decision={context['decision']} "
                f"action={context['action']}",
                flush=True,
            )
            if after_observed is None and state["decisions"] >= after_decisions:
                print(
                    f"EXIT_POINT=after_conflict_decisions decisions={state['decisions']} "
                    f"batch_confirmed=0 crash_code={CRASH_EXIT_CODE}",
                    flush=True,
                )
                os._exit(CRASH_EXIT_CODE)
        elif event == "observed":
            state["observed"] += 1
            if after_observed is not None and state["observed"] >= after_observed:
                print(
                    f"EXIT_POINT=after_observed_items observed={state['observed']} "
                    f"batch_confirmed=0 crash_code={CRASH_EXIT_CODE}",
                    flush=True,
                )
                os._exit(CRASH_EXIT_CODE)

    outcome = receiver.submit_batch(batch_id, segment, crash_hook=crash_hook)
    # Reached only if the crash threshold never fired.
    team.stop_and_join()
    reader.stop()
    raise RuntimeError(f"crash point never reached; batch completed with {outcome.item_count} items")


def run_recover_phase(
    db_path: str,
    segment_path: str,
    batch_id: str,
    *,
    health_rounds: int = 25,
    second_resend: bool = True,
) -> dict[str, Any]:
    """Reopen after the crash, confirm/status, then re-send the segment."""
    segment = Path(segment_path).read_bytes()
    receiver = SyncReceiver(db_path)
    print(f"REOPEN_OK db={db_path} sqlite={apsw.sqlitelibversion()}", flush=True)

    watched = [1, 2, 3, 4, 5, 6, 7, 8, 10, 101, 102, 200, 201, 6001, 7001]
    placeholders = ",".join("?" for _ in watched)
    reopened_rows = receiver.db.execute(
        f"SELECT id, title, version, writer FROM sync_items WHERE id IN ({placeholders}) ORDER BY id",
        watched,
    ).fetchall()
    for row in reopened_rows:
        print(
            f"REOPEN_ROW id={row[0]} title={row[1]} version={row[2]} writer={row[3]}",
            flush=True,
        )
    progress_before = dict(
        receiver.db.execute("SELECT writer, commits FROM lab_progress ORDER BY writer").fetchall()
    )
    print(f"REOPEN_PROGRESS {json.dumps(progress_before, sort_keys=True)}", flush=True)
    batches_before = receiver.list_batches()
    print(
        f"REOPEN_BATCHES count={len(batches_before)} "
        f"ids={[batch['batch_id'] for batch in batches_before]}",
        flush=True,
    )
    already_committed = receiver.batch_status(batch_id) is not None

    # After a crash the batch has no ledger row, so the writers re-create the
    # contested local state.  On a repeated recovery of an already committed
    # (idempotent replay) batch the writers stay health-only so they do not
    # rewrite rows the committed batch already resolved.
    team = WriterTeam(db_path, health_rounds=health_rounds, contested_setup=not already_committed)
    reader = SnapshotReader(db_path, rounds=6)
    team.start()
    reader.start()
    team.join_rounds(timeout=30)
    reader.join(timeout=10)
    team.stop_and_join()
    progress_after = dict(
        receiver.db.execute("SELECT writer, commits FROM lab_progress ORDER BY writer").fetchall()
    )
    print(
        f"HEALTH_PROGRESS before={json.dumps(progress_before, sort_keys=True)} "
        f"after={json.dumps(progress_after, sort_keys=True)}",
        flush=True,
    )
    health_advanced = all(
        int(progress_after.get(writer, 0)) > int(progress_before.get(writer, 0))
        for writer in WRITER_PLANS
    )
    print(f"HEALTH_CONCURRENCY_ADVANCED={int(health_advanced)}", flush=True)

    status = receiver.batch_status(batch_id)
    confirmation = receiver.confirm_batch(batch_id)
    print(
        f"CONFIRM_STEP batch={batch_id} state={'ABSENT' if status is None else status['status']} "
        f"confirm_result={'NONE' if confirmation is None else confirmation.status}",
        flush=True,
    )

    outcome = receiver.submit_batch(batch_id, segment)
    print(
        f"RESEND batch={batch_id} replay={int(outcome.replay)} items={outcome.item_count} "
        f"confirm_range={outcome.first_confirmation_no}-{outcome.last_confirmation_no} "
        f"sha256={outcome.segment_sha256[:16]} counts={json.dumps(outcome.decision_counts(), sort_keys=True)}",
        flush=True,
    )
    for receipt in outcome.receipts:
        print(
            f"ITEM seq={receipt.item_seq} confirm={receipt.confirmation_no} "
            f"table={receipt.table_name} op={receipt.op} {_key_fields(receipt.row_key)} "
            f"reason={receipt.conflict_name or '-'} decision={receipt.decision} "
            f"action={receipt.action if receipt.action is not None else 'apply'}",
            flush=True,
        )

    explanation = receiver.explain_batch(batch_id)
    assert explanation is not None
    print(
        f"EXPLAIN batch={batch_id} receipts={explanation['receipt_count']} "
        f"all_live_rows_match_committed={int(explanation['all_live_rows_match_committed'])}",
        flush=True,
    )

    idempotent: BatchOutcome | None = None
    same_numbers = False
    if second_resend:
        idempotent = receiver.submit_batch(batch_id, segment)
        same_numbers = idempotent.confirmation_numbers == outcome.confirmation_numbers
        print(
            f"IDEMPOTENT_RESEND replay={int(idempotent.replay)} receipts={idempotent.item_count} "
            f"same_confirmation_numbers={int(same_numbers)} numbers={idempotent.confirmation_numbers}",
            flush=True,
        )

    final_progress = dict(
        receiver.db.execute("SELECT writer, commits FROM lab_progress ORDER BY writer").fetchall()
    )
    print(f"FINAL_PROGRESS {json.dumps(final_progress, sort_keys=True)}", flush=True)
    receiver.close()
    return {
        "outcome": outcome,
        "explanation": explanation,
        "progress_before": progress_before,
        "progress_after": progress_after,
        "health_advanced": health_advanced,
        "idempotent": idempotent,
        "same_numbers": same_numbers,
    }


def run_memory_child(db_path: str, segment_path: str, batch_id: str) -> dict[str, int]:
    receiver = SyncReceiver(db_path)
    rss_base = resident_rss_kib()
    peak_base = peak_rss_kib()
    segment = Path(segment_path).read_bytes()
    outcome = receiver.submit_batch(batch_id, segment)
    explanation = receiver.explain_batch(batch_id)
    rss_end = resident_rss_kib()
    peak_end = peak_rss_kib()
    row_count = receiver.db.execute("SELECT COUNT(*) FROM sync_items").fetchone()[0]
    distinct_numbers = receiver.db.execute(
        "SELECT COUNT(DISTINCT confirmation_no) FROM syncguard_receipt WHERE batch_id = ?",
        (batch_id,),
    ).fetchone()[0]
    receiver.close()
    extra_kib = max(0, rss_end - rss_base)
    result = {
        "items": outcome.item_count,
        "receipts": len(outcome.receipts),
        "rows": int(row_count),
        "distinct_numbers": int(distinct_numbers),
        "rss_base_kib": rss_base,
        "rss_end_kib": rss_end,
        "extra_kib": extra_kib,
        "peak_base_kib": peak_base,
        "peak_end_kib": peak_end,
        "peak_extra_kib": max(0, peak_end - peak_base),
        "explain_match": int(bool(explanation and explanation["all_live_rows_match_committed"])),
    }
    print("MEMORY_RESULT " + " ".join(f"{key}={value}" for key, value in result.items()), flush=True)
    return result


def run_memory_baseline(db_path: str) -> dict[str, int]:
    """Open the receiver exactly like the replay child but process no batch."""
    receiver = SyncReceiver(db_path)
    receiver.db.execute("SELECT COUNT(*) FROM sync_items").fetchone()
    result = {"rss_kib": resident_rss_kib(), "peak_kib": peak_rss_kib()}
    receiver.close()
    print("MEMORY_BASELINE " + " ".join(f"{key}={value}" for key, value in result.items()), flush=True)
    return result


def run_memory_probe(workdir: str | Path, item_count: int = MEMORY_ITEM_COUNT) -> dict[str, Any]:
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    segment_path = directory / f"segment-{item_count}.bin"
    db_path = directory / f"memory-{item_count}.db"
    build_bulk_segment(segment_path, item_count)
    build_receiver_db(db_path, seed=False)

    crash = subprocess.run(
        [
            sys.executable, "-m", MODULE, "memory-crash",
            "--db", str(db_path), "--segment", str(segment_path),
            "--batch-id", MEMORY_BATCH_ID, "--after-items", "400",
        ],
        capture_output=True, text=True, timeout=120, env=_child_env(), cwd=_repo_root(),
    )
    print(crash.stdout, end="", flush=True)
    if crash.returncode != CRASH_EXIT_CODE:
        print(crash.stderr, file=sys.stderr, end="", flush=True)
        raise AssertionError(f"memory crash child exit={crash.returncode}")

    checker = apsw.Connection(str(db_path))
    rolled_back_rows = checker.execute("SELECT COUNT(*) FROM sync_items").fetchone()[0]
    rolled_back_batches = checker.execute("SELECT COUNT(*) FROM syncguard_batch").fetchone()[0]
    checker.close()
    print(
        f"MEMORY_CRASH_ROLLBACK rows={rolled_back_rows} batches={rolled_back_batches}",
        flush=True,
    )
    assert rolled_back_rows == 0 and rolled_back_batches == 0

    baseline = subprocess.run(
        [sys.executable, "-m", MODULE, "memory-baseline", "--db", str(db_path)],
        capture_output=True, text=True, timeout=120, env=_child_env(), cwd=_repo_root(),
    )
    print(baseline.stdout, end="", flush=True)
    if baseline.returncode != 0:
        print(baseline.stderr, file=sys.stderr, end="", flush=True)
        raise AssertionError(f"memory baseline child exit={baseline.returncode}")
    baseline_line = next(
        line for line in baseline.stdout.splitlines() if line.startswith("MEMORY_BASELINE ")
    )
    baseline_metrics: dict[str, int] = {}
    for token in baseline_line.split()[1:]:
        key, value = token.split("=", 1)
        baseline_metrics[key] = int(value)

    replay = subprocess.run(
        [
            sys.executable, "-m", MODULE, "memory-child",
            "--db", str(db_path), "--segment", str(segment_path),
            "--batch-id", MEMORY_BATCH_ID,
        ],
        capture_output=True, text=True, timeout=180, env=_child_env(), cwd=_repo_root(),
    )
    print(replay.stdout, end="", flush=True)
    if replay.returncode != 0:
        print(replay.stderr, file=sys.stderr, end="", flush=True)
        raise AssertionError(f"memory replay child exit={replay.returncode}")
    result_line = next(
        line for line in replay.stdout.splitlines() if line.startswith("MEMORY_RESULT ")
    )
    metrics: dict[str, int] = {}
    for token in result_line.split()[1:]:
        key, value = token.split("=", 1)
        metrics[key] = int(value)
    # Extra memory attributable to recovering the 1,000-item batch is the peak
    # RSS delta between the replay process and an identical open-only process.
    metrics["baseline_peak_kib"] = baseline_metrics["peak_kib"]
    metrics["peak_extra_vs_baseline_kib"] = max(
        0, metrics["peak_end_kib"] - baseline_metrics["peak_kib"]
    )
    assert metrics["items"] == item_count
    assert metrics["receipts"] == item_count
    assert metrics["rows"] == item_count
    assert metrics["distinct_numbers"] == item_count
    assert metrics["explain_match"] == 1
    assert metrics["extra_kib"] <= MEMORY_LIMIT_KIB, (
        f"recovery current-RSS extra {metrics['extra_kib']} KiB exceeds 12 MiB"
    )
    assert metrics["peak_extra_vs_baseline_kib"] <= MEMORY_LIMIT_KIB, (
        f"recovery peak-RSS extra {metrics['peak_extra_vs_baseline_kib']} KiB exceeds 12 MiB"
    )
    print(
        f"MEMORY_PROBE_OK items={item_count} current_extra_kib={metrics['extra_kib']} "
        f"peak_extra_vs_baseline_kib={metrics['peak_extra_vs_baseline_kib']} "
        f"peak_extra_mib={metrics['peak_extra_vs_baseline_kib'] / 1024:.2f} limit_mib=12",
        flush=True,
    )
    return metrics


# ---------------------------------------------------------------------------
# Full acceptance orchestration
# ---------------------------------------------------------------------------

def _run_child(args: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", MODULE, *args]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=timeout,
        env=_child_env(), cwd=_repo_root(),
    )


def run_acceptance(workdir: str | Path | None = None) -> dict[str, Any]:
    directory = Path(workdir) if workdir else Path(
        tempfile.mkdtemp(prefix="syncguard-acceptance-", dir=os.environ.get("TMPDIR") or None)
    )
    manifest = build_scenario(directory)
    db = manifest["db"]
    segment = manifest["segment"]
    batch_id = manifest["batch_id"]
    print(f"ACCEPTANCE_WORKDIR {directory}", flush=True)
    print(f"SETUP_OK manifest={directory / 'manifest.json'} items={manifest['item_count']}", flush=True)

    crash = _run_child(
        ["crash-phase", "--db", db, "--segment", segment, "--batch-id", batch_id,
         "--after-decisions", "2"],
        timeout=60,
    )
    print(crash.stdout, end="", flush=True)
    if crash.stderr.strip():
        print(crash.stderr, file=sys.stderr, end="", flush=True)
    assert crash.returncode == CRASH_EXIT_CODE, f"crash phase exit={crash.returncode}"
    crash_lines = crash.stdout.splitlines()
    assert any(line.startswith("EXIT_POINT=after_conflict_decisions") and
               "decisions=2" in line and "batch_confirmed=0" in line for line in crash_lines), \
        "missing expected crash exit point"
    partial_by_key: dict[int, str] = {}
    for line in crash_lines:
        if not line.startswith("PARTIAL_DECISION "):
            continue
        key_id = _key_id_from_line(line)
        decision = _field(line, "decision")
        assert key_id is not None and decision is not None, line
        partial_by_key[key_id] = decision
    assert partial_by_key == {1: DECISION_REJECT_LOCAL_NEWER, 2: DECISION_REJECT_LOCAL_NEWER}, \
        partial_by_key

    recover = _run_child(
        ["recover", "--db", db, "--segment", segment, "--batch-id", batch_id],
        timeout=120,
    )
    print(recover.stdout, end="", flush=True)
    if recover.stderr.strip():
        print(recover.stderr, file=sys.stderr, end="", flush=True)
    assert recover.returncode == 0, f"recover phase exit={recover.returncode}"
    recover_text = recover.stdout
    assert "REOPEN_BATCHES count=0" in recover_text, "crashed batch left a durable batch record"
    assert "CONFIRM_STEP batch=" + batch_id + " state=ABSENT" in recover_text
    assert "HEALTH_CONCURRENCY_ADVANCED=1" in recover_text
    assert "EXPLAIN batch=" + batch_id + " receipts=12 all_live_rows_match_committed=1" in recover_text
    assert "IDEMPOTENT_RESEND replay=1 receipts=12 same_confirmation_numbers=1" in recover_text

    report_line = next(
        line for line in recover_text.splitlines() if line.startswith("RECOVER_REPORT ")
    )
    recover_report = json.loads(report_line.split(" ", 1)[1])
    assert recover_report["replay"] is False
    assert recover_report["item_count"] == 12
    assert recover_report["counts"] == manifest["expected_decisions"], recover_report["counts"]
    assert recover_report["all_live_match"] is True
    assert recover_report["same_confirmation_numbers"] is True
    assert recover_report["health_advanced"] is True
    assert recover_report["confirm_range"] == [1, 12], recover_report["confirm_range"]

    item_decisions: dict[int, tuple[str, str, int]] = {}
    for item in recover_report["items"]:
        item_decisions[int(item["key_id"])] = (
            item["decision"],
            str(item["action"] if item["action"] is not None else "apply"),
            int(item["confirm"]),
        )
    assert len(item_decisions) == 12 and len(set(
        confirm for _, _, confirm in item_decisions.values()
    )) == 12

    for key_id, first_decision in partial_by_key.items():
        final_decision, final_action, confirm_no = item_decisions[key_id]
        assert final_decision == first_decision, (
            f"key {key_id}: first attempt {first_decision} changed to {final_decision} on replay"
        )
        assert final_decision == DECISION_REJECT_LOCAL_NEWER and final_action == "0", (
            f"key {key_id} must remain rejected (OMIT), got {final_decision}/{final_action}"
        )
        assert confirm_no >= 1

    # The overwrite branch and the second conflict disposition are present and
    # backed by the real rows (all_live_match already cross-checks them).
    assert item_decisions[7][0] == DECISION_OVERWRITE_INCOMING_NEWER
    assert item_decisions[201][0] == DECISION_OVERWRITE_INCOMING_NEWER
    assert item_decisions[200][0] == DECISION_REJECT_LOCAL_NEWER
    assert item_decisions[5][0] == DECISION_APPLIED and item_decisions[6][0] == DECISION_APPLIED
    assert item_decisions[10][0] == DECISION_APPLIED

    memory_metrics = run_memory_probe(directory / "memory", MEMORY_ITEM_COUNT)

    report = {
        "workdir": str(directory),
        "batch_id": batch_id,
        "partial_decisions": partial_by_key,
        "final_item_decisions": {str(k): v[0] for k, v in sorted(item_decisions.items())},
        "confirmation_numbers": {str(k): v[2] for k, v in sorted(item_decisions.items())},
        "decision_counts": recover_report["counts"],
        "memory_1000_current_extra_kib": memory_metrics["extra_kib"],
        "memory_1000_peak_extra_vs_baseline_kib": memory_metrics["peak_extra_vs_baseline_kib"],
        "memory_limit_kib": MEMORY_LIMIT_KIB,
        "memory_rows": memory_metrics["rows"],
    }
    print("ACCEPTANCE_REPORT " + json.dumps(report, sort_keys=True), flush=True)
    print("ACCEPTANCE_OK two writers + snapshot reader, mid-callback crash, reopen, "
          "confirm, resend, stable adjudication, single confirmations, memory budget", flush=True)
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_common_db(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", default=None)
    parser.add_argument("--segment", default=None)
    parser.add_argument("--batch-id", default=BATCH_ID)
    parser.add_argument("--workdir", default=None)


def _resolve_paths(args: argparse.Namespace) -> tuple[str, str, str]:
    batch_id = args.batch_id or BATCH_ID
    if args.db:
        db = args.db
        segment = args.segment or ""
        if not segment:
            for candidate in (
                Path(db).parent / "segment.bin",
                Path(args.workdir) / "segment.bin" if args.workdir else None,
            ):
                if candidate is not None and candidate.exists():
                    segment = str(candidate)
                    break
        return db, segment, batch_id
    workdir = args.workdir or os.environ.get("SYNCGUARD_WORKDIR") or tempfile.mkdtemp(
        prefix="syncguard-lab-", dir=os.environ.get("TMPDIR") or None
    )
    manifest = load_manifest(workdir)
    return manifest["db"], manifest["segment"], args.batch_id or manifest["batch_id"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=MODULE, description="SQLite changeset crash-recovery lab")
    sub = parser.add_subparsers(dest="command", required=True)

    setup = sub.add_parser("setup", help="create source segment + receiver DB fixture")
    setup.add_argument("--workdir", default=None)

    crash = sub.add_parser("crash-phase", help="parallel writers/reader + crash in callback")
    _add_common_db(crash)
    crash.add_argument("--after-decisions", type=int, default=2)
    crash.add_argument("--after-observed", type=int, default=None)

    recover = sub.add_parser("recover", help="reopen, confirm, resend and explain")
    _add_common_db(recover)
    recover.add_argument("--health-rounds", type=int, default=25)
    recover.add_argument("--no-second-resend", action="store_true")

    explain = sub.add_parser("explain", help="print per-item receipts joined to the live DB")
    _add_common_db(explain)

    confirm = sub.add_parser("confirm", help="explicit batch confirmation/status")
    _add_common_db(confirm)

    progress = sub.add_parser("progress", help="query writer progress and ledger counts")
    _add_common_db(progress)

    data = sub.add_parser("data", help="dump sync_items rows")
    _add_common_db(data)

    memory_probe = sub.add_parser("memory-probe", help="1000-item crash/replay memory check")
    memory_probe.add_argument("--workdir", default=None)
    memory_probe.add_argument("--items", type=int, default=MEMORY_ITEM_COUNT)

    memory_crash = sub.add_parser("memory-crash", help=argparse.SUPPRESS)
    memory_crash.add_argument("--db", required=True)
    memory_crash.add_argument("--segment", required=True)
    memory_crash.add_argument("--batch-id", required=True)
    memory_crash.add_argument("--after-items", type=int, default=400)

    memory_child = sub.add_parser("memory-child", help=argparse.SUPPRESS)
    memory_child.add_argument("--db", required=True)
    memory_child.add_argument("--segment", required=True)
    memory_child.add_argument("--batch-id", required=True)

    memory_baseline = sub.add_parser("memory-baseline", help=argparse.SUPPRESS)
    memory_baseline.add_argument("--db", required=True)

    verify = sub.add_parser("verify", help="run the full acceptance scenario")
    verify.add_argument("--workdir", default=None)

    sub.add_parser("demo", help="alias for verify")
    return parser


def cli(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "setup":
            manifest = build_scenario(args.workdir or tempfile.mkdtemp(
                prefix="syncguard-setup-", dir=os.environ.get("TMPDIR") or None))
            print(f"SETUP_OK manifest={Path(manifest['workdir']) / 'manifest.json'}", flush=True)
            print(json.dumps(manifest, indent=2, sort_keys=True), flush=True)
            return 0

        if args.command == "crash-phase":
            db, segment, batch_id = _resolve_paths(args)
            run_crash_phase(
                db, segment, batch_id,
                after_decisions=args.after_decisions, after_observed=args.after_observed,
            )
            return 0  # pragma: no cover - os._exit on the crash path

        if args.command == "recover":
            db, segment, batch_id = _resolve_paths(args)
            result = run_recover_phase(
                db, segment, batch_id,
                health_rounds=args.health_rounds, second_resend=not args.no_second_resend,
            )
            outcome: BatchOutcome = result["outcome"]
            report = {
                "batch_id": batch_id,
                "replay": outcome.replay,
                "item_count": outcome.item_count,
                "confirm_range": [outcome.first_confirmation_no, outcome.last_confirmation_no],
                "counts": outcome.decision_counts(),
                "items": [
                    {
                        "key": receipt.row_key,
                        "key_id": next(
                            (value for name, value in receipt.row_key if name == "id"),
                            receipt.row_key[0][1] if receipt.row_key else None,
                        ),
                        "seq": receipt.item_seq,
                        "confirm": receipt.confirmation_no,
                        "decision": receipt.decision,
                        "action": receipt.action,
                        "reason": receipt.conflict_name,
                        "live_match": next(
                            item["live_matches_committed"]
                            for item in result["explanation"]["items"]
                            if item["confirmation_no"] == receipt.confirmation_no
                        ),
                    }
                    for receipt in outcome.receipts
                ],
                "all_live_match": result["explanation"]["all_live_rows_match_committed"],
                "same_confirmation_numbers": result["same_numbers"],
                "health_advanced": result["health_advanced"],
                "progress_before": result["progress_before"],
                "progress_after": result["progress_after"],
            }
            print("RECOVER_REPORT " + json.dumps(report, separators=(",", ":"), sort_keys=True), flush=True)
            return 0

        if args.command == "explain":
            db, _segment, batch_id = _resolve_paths(args)
            receiver = SyncReceiver(db)
            report = receiver.explain_batch(batch_id)
            if report is None:
                print(f"EXPLAIN batch={batch_id} state=ABSENT", flush=True)
                receiver.close()
                return 1
            for item in report["items"]:
                print(
                    f"EXPLAIN_ITEM confirm={item['confirmation_no']} seq={item['item_seq']} "
                    f"{item['table']}.{item['op']} key={_fmt_key(item['row_key'])} "
                    f"reason={item['conflict_name'] or '-'} decision={item['decision']} "
                    f"live_match={int(item['live_matches_committed'])} "
                    f"live_row={item['live_row']}",
                    flush=True,
                )
            print(
                f"EXPLAIN_OK receipts={report['receipt_count']} "
                f"all_live_match={int(report['all_live_rows_match_committed'])}",
                flush=True,
            )
            receiver.close()
            return 0 if report["all_live_rows_match_committed"] else 1

        if args.command == "confirm":
            db, _segment, batch_id = _resolve_paths(args)
            receiver = SyncReceiver(db)
            outcome = receiver.confirm_batch(batch_id)
            if outcome is None:
                print(f"CONFIRM batch={batch_id} state=ABSENT", flush=True)
                receiver.close()
                return 0
            print(
                f"CONFIRM batch={batch_id} state={outcome.status} receipts={len(outcome.receipts)} "
                f"numbers={outcome.confirmation_numbers}",
                flush=True,
            )
            receiver.close()
            return 0

        if args.command == "progress":
            db, _segment, _batch = _resolve_paths(args)
            conn = _connect(db)
            progress = dict(conn.execute("SELECT writer, commits FROM lab_progress ORDER BY writer").fetchall())
            item_count = conn.execute("SELECT COUNT(*) FROM sync_items").fetchone()[0]
            ledger_tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'syncguard_%'"
                ).fetchall()
            }
            batch_count = (
                conn.execute("SELECT COUNT(*) FROM syncguard_batch").fetchone()[0]
                if "syncguard_batch" in ledger_tables else 0
            )
            receipt_count = (
                conn.execute("SELECT COUNT(*) FROM syncguard_receipt").fetchone()[0]
                if "syncguard_receipt" in ledger_tables else 0
            )
            print(
                f"PROGRESS items={item_count} writer_commits={json.dumps(progress, sort_keys=True)} "
                f"batches={batch_count} receipts={receipt_count}",
                flush=True,
            )
            conn.close()
            return 0

        if args.command == "data":
            db, _segment, _batch = _resolve_paths(args)
            conn = _connect(db)
            for row in conn.execute(
                "SELECT id, title, version, writer, note FROM sync_items ORDER BY id"
            ):
                print(f"ROW id={row[0]} title={row[1]} version={row[2]} writer={row[3]} note={row[4]}", flush=True)
            conn.close()
            return 0

        if args.command == "memory-probe":
            workdir = args.workdir or tempfile.mkdtemp(
                prefix="syncguard-memory-", dir=os.environ.get("TMPDIR") or None
            )
            run_memory_probe(workdir, args.items)
            return 0

        if args.command == "memory-crash":
            receiver = SyncReceiver(args.db)
            segment = Path(args.segment).read_bytes()
            state = {"observed": 0}

            def hook(event: str, context: dict[str, Any]) -> None:
                if event == "observed":
                    state["observed"] += 1
                    if state["observed"] >= args.after_items:
                        print(
                            f"EXIT_POINT=memory_after_observed observed={state['observed']} "
                            f"batch_confirmed=0 crash_code={CRASH_EXIT_CODE}",
                            flush=True,
                        )
                        os._exit(CRASH_EXIT_CODE)

            receiver.submit_batch(args.batch_id, segment, crash_hook=hook)
            raise RuntimeError("memory crash threshold not reached")  # pragma: no cover

        if args.command == "memory-child":
            result = run_memory_child(args.db, args.segment, args.batch_id)
            assert result["extra_kib"] <= MEMORY_LIMIT_KIB
            assert result["peak_extra_kib"] <= MEMORY_LIMIT_KIB
            return 0

        if args.command == "memory-baseline":
            run_memory_baseline(args.db)
            return 0

        if args.command in ("verify", "demo"):
            run_acceptance(args.workdir)
            return 0

        parser.error(f"unknown command {args.command}")  # pragma: no cover
        return 2
    except AssertionError as exc:
        print(f"ACCEPTANCE_FAIL {exc}", file=sys.stderr, flush=True)
        return 1
    except Exception as exc:  # noqa: BLE001 - CLI boundary reports every failure
        print(f"LAB_ERROR {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(cli())
