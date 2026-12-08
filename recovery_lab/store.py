"""SQLite/WAL storage for the recoverable collector.

The durability model is deliberately simple:

* ``events`` holds imported rows with the source record ``id`` as PRIMARY KEY.
* ``segment_ledger`` records, for every committed segment, its exact source
  byte range, row count and payload checksum.  A segment's rows and its ledger
  row are written in ONE ``sqlite-utils`` ``atomic()`` transaction, so a reader
  can never observe rows from a segment without its commit record (and vice
  versa).
* The external ``progress.json`` is only a derived report, rewritten
  atomically *after* the ledger transaction commits.  Recovery trusts the
  ledger, never the report file.

The database runs in WAL mode with ``synchronous=FULL``; after each segment
commit a passive checkpoint best-effort merges the WAL into the main file so
that even a file-level copy of the main database stays current.
"""

from __future__ import annotations

import json
import os
import resource
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlite_utils import Database

EVENTS_DDL = """
CREATE TABLE IF NOT EXISTS events (
    id       INTEGER PRIMARY KEY,
    seg_seq  INTEGER NOT NULL,
    line_idx INTEGER NOT NULL,
    ts       TEXT    NOT NULL,
    kind     TEXT    NOT NULL,
    body     TEXT    NOT NULL
)
"""

LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS segment_ledger (
    seg_id          INTEGER PRIMARY KEY,
    seq             INTEGER NOT NULL UNIQUE,
    source_start    INTEGER NOT NULL,
    source_end      INTEGER NOT NULL,
    payload_len     INTEGER NOT NULL,
    row_count       INTEGER NOT NULL,
    crc32           INTEGER NOT NULL,
    payload_sha256  TEXT    NOT NULL,
    committed_at    TEXT    NOT NULL,
    commit_order    INTEGER NOT NULL UNIQUE
)
"""

META_DDL = """
CREATE TABLE IF NOT EXISTS recovery_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
)
"""

EVENTS_SEG_INDEX = "CREATE INDEX IF NOT EXISTS idx_events_seg_seq ON events(seg_seq)"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def rss_peak_bytes() -> int:
    """Peak resident set size of this process in bytes.

    macOS reports ``ru_maxrss`` in bytes; Linux reports kilobytes.
    """
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(value)
    return int(value) * 1024


def open_database(db_path: str | os.PathLike[str]) -> Database:
    """Open (or create) the collector database with WAL + full sync."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = Database(str(path))
    db.execute("PRAGMA busy_timeout=10000")
    db.enable_wal()
    # Per-connection durability: a committed transaction is fsynced through the
    # WAL before commit() returns, so SIGKILL/power loss cannot lose it.
    db.execute("PRAGMA synchronous=FULL")
    db.execute(EVENTS_DDL)
    db.execute(LEDGER_DDL)
    db.execute(META_DDL)
    db.execute(EVENTS_SEG_INDEX)
    db.execute(
        "INSERT OR IGNORE INTO recovery_meta(key, value) VALUES (?, ?)",
        ("schema", "recovery-lab/1"),
    )
    return db


def table_exists(db: Database, name: str) -> bool:
    row = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def ledger_rows(db: Database) -> list[dict[str, Any]]:
    cursor = db.execute(
        """
        SELECT seg_id, seq, source_start, source_end, payload_len,
               row_count, crc32, payload_sha256, committed_at, commit_order
        FROM segment_ledger
        ORDER BY seq
        """
    )
    columns = [description[0] for description in cursor.description]
    return [dict(zip(columns, row)) for row in cursor.fetchall()]


def ledger_tip(db: Database) -> int:
    row = db.execute("SELECT COALESCE(MAX(seq), 0) FROM segment_ledger").fetchone()
    return int(row[0])


def ledger_contiguous(db: Database) -> bool:
    rows = ledger_rows(db)
    return [row["seq"] for row in rows] == list(range(1, len(rows) + 1))


def resume_offset(db: Database) -> int:
    """Byte offset in the source where the next uncommitted frame starts.

    Segments are imported strictly in stream order and ledger sequences are
    contiguous, so the end of the highest committed frame is the resume point.
    """
    row = db.execute(
        "SELECT source_end FROM segment_ledger WHERE seq = "
        "(SELECT COALESCE(MAX(seq), 0) FROM segment_ledger)"
    ).fetchone()
    return int(row[0]) if row else 0


def next_commit_order(db: Database) -> int:
    row = db.execute("SELECT COALESCE(MAX(commit_order), 0) + 1 FROM segment_ledger").fetchone()
    return int(row[0])


def checkpoint_wal(db: Database) -> dict[str, int]:
    """Best-effort passive WAL checkpoint; never raises into the import loop."""
    try:
        cursor = db.execute("PRAGMA wal_checkpoint(PASSIVE)")
        row = cursor.fetchone()
        if row is None:
            return {"busy": -1, "log_frames": -1, "checkpointed_frames": -1}
        return {
            "busy": int(row[0]),
            "log_frames": int(row[1]),
            "checkpointed_frames": int(row[2]),
        }
    except Exception as exc:  # pragma: no cover - defensive
        return {"error": str(exc)}


def build_progress_snapshot(
    source_path: str | os.PathLike[str],
    db_path: str | os.PathLike[str],
    db: Database,
) -> dict[str, Any]:
    rows = ledger_rows(db)
    return {
        "schema": "recovery-progress/1",
        "source": os.path.abspath(os.fspath(source_path)),
        "database": os.path.abspath(os.fspath(db_path)),
        "updated_at": utc_now_iso(),
        "committed_seq": max((row["seq"] for row in rows), default=0),
        "source_offset": max((row["source_end"] for row in rows), default=0),
        "segment_count": len(rows),
        "segments": [
            {
                "seq": row["seq"],
                "seg_id": row["seg_id"],
                "source_start": row["source_start"],
                "source_end": row["source_end"],
                "payload_len": row["payload_len"],
                "row_count": row["row_count"],
                "crc32": row["crc32"],
                "payload_sha256": row["payload_sha256"],
                "committed_at": row["committed_at"],
                "commit_order": row["commit_order"],
            }
            for row in rows
        ],
    }


def write_progress_atomic(progress_path: str | os.PathLike[str], snapshot: dict[str, Any]) -> None:
    """Write the progress report via temp file + atomic rename + directory fsync."""
    path = Path(progress_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
        try:
            directory_fd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # Directory fsync is best-effort (some filesystems do not support it).
            pass
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def read_progress(progress_path: str | os.PathLike[str]) -> dict[str, Any] | None:
    path = Path(progress_path)
    if not path.exists():
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_metrics(metrics_path: str | os.PathLike[str], metrics: dict[str, Any]) -> None:
    path = Path(metrics_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(metrics, handle, indent=2)
        handle.write("\n")
