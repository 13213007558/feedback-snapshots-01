"""Deliberately buggy "field collector" controls and the WAL mechanism demo.

This module is the negative control for the acceptance drill.  It keeps the
same segment framing and uses sqlite-utils like the real collector, but repeats
the two timing mistakes from the field report:

* ``dup`` mode - the caller progress offset is written AFTER the chunk commit.
  A hard kill in the "committed but not yet reported" window leaves progress
  one segment behind; restart re-reads the segment and, because the table has
  no primary key, inserts it a second time (the "多入库一段" control).
* ``missing`` mode - the caller records the source offset/progress BEFORE the
  SQLite commit.  A kill in that window makes recovery skip the segment that
  never became durable (the "数据库比现场日志少一段" incident logic).

``wal-demo`` reproduces the storage-level WAL observation: copying only the
main ``.db`` file while its last commit is still in the uncheckpointed WAL
yields a database missing the newest segment; copying the WAL sidecar or
checkpointing first preserves it.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sqlite3
import sys
from pathlib import Path
from typing import Any

from sqlite_utils import Database

from . import frame as frame_mod
from . import store


def _emit(event: dict[str, Any]) -> None:
    print(json.dumps(event, ensure_ascii=False), flush=True)


def _atomic_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _read_progress(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def naive_import(
    *,
    source_path: str,
    db_path: str,
    progress_path: str,
    mode: str,
    fault: str | None = None,
) -> int:
    """Run the buggy collector over a fully generated source file."""
    if mode not in ("dup", "missing"):
        raise ValueError(mode)
    fault_window, fault_seq_text = (fault.rsplit(":", 1) if fault else (None, None))
    fault_seq = int(fault_seq_text) if fault_seq_text is not None else None

    # The control opens its OWN database with the naive schema (no ledger, no
    # primary key) - it must not reuse the robust store.open_database() DDL.
    db_path_obj = Path(db_path)
    db_path_obj.parent.mkdir(parents=True, exist_ok=True)
    db = Database(str(db_path_obj))
    db.execute("PRAGMA busy_timeout=10000")
    db.enable_wal()
    db.execute("PRAGMA synchronous=FULL")
    # The bug: no PRIMARY KEY / unique constraint, so re-imports duplicate rows.
    if not store.table_exists(db, "events"):
        db.execute(
            """
            CREATE TABLE events (
                id       INTEGER,
                seg_seq  INTEGER,
                line_idx INTEGER,
                ts       TEXT,
                kind     TEXT,
                body     TEXT
            )
            """
        )

    progress_file = Path(progress_path)
    progress = _read_progress(progress_file)
    if mode == "dup":
        start_seq = int(progress.get("next_seq", 1))
    else:
        start_seq = int(progress.get("last_reported_seq", 0)) + 1

    _emit({"event": "naive_start", "mode": mode, "start_seq": start_seq,
           "fault": fault})

    with open(source_path, "rb") as stream:
        while True:
            try:
                framed = frame_mod.read_next_frame(stream)
            except frame_mod.PartialTail:
                break
            if framed is None:
                break
            if framed.seq < start_seq:
                continue

            if mode == "missing":
                # BUG ORDER 1: record the source progress before the DB commit.
                _atomic_json(
                    progress_file,
                    {"last_reported_seq": framed.seq, "offset": framed.end,
                     "updated_at": store.utc_now_iso()},
                )
                _emit({"event": "progress_reported_before_commit", "seq": framed.seq})
                if fault_window == "report_before_commit" and framed.seq == fault_seq:
                    _emit({"event": "fault_kill", "window": fault_window, "seq": framed.seq})
                    sys.stdout.flush()
                    os.kill(os.getpid(), signal.SIGKILL)

            # The naive writer inserts the whole segment through sqlite-utils.
            db["events"].insert_all(framed.records(), batch_size=200)
            _emit({"event": "naive_segment_inserted", "seq": framed.seq,
                   "rows": framed.row_count})

            if mode == "dup":
                # BUG ORDER 2: progress/offset is recorded only after commit;
                # a kill between insert and this write causes a re-read dup.
                if fault_window == "after_commit_before_report" and framed.seq == fault_seq:
                    _emit({"event": "fault_kill", "window": fault_window, "seq": framed.seq})
                    sys.stdout.flush()
                    os.kill(os.getpid(), signal.SIGKILL)
                _atomic_json(
                    progress_file,
                    {"next_seq": framed.seq + 1, "offset": framed.end,
                     "last_imported_seq": framed.seq,
                     "updated_at": store.utc_now_iso()},
                )
                _emit({"event": "progress_reported_after_commit", "next_seq": framed.seq + 1})

    db.close()
    _emit({"event": "naive_finished", "mode": mode})
    return 0


def control_verdict(source_path: str, db_path: str, expected_rows_per_seq: int) -> dict[str, Any]:
    """Compare a naive-control database against the source expectation."""
    parsed = frame_mod.parse_source(source_path)
    expected_counts = {p.frame.seq: len(p.records) for p in parsed.frames}
    conn = sqlite3.connect(db_path)
    try:
        actual_counts = {
            int(seq): int(count)
            for seq, count in conn.execute(
                "SELECT seg_seq, COUNT(*) FROM events GROUP BY seg_seq"
            ).fetchall()
        }
        total = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        distinct = int(conn.execute("SELECT COUNT(DISTINCT id) FROM events").fetchone()[0])
    finally:
        conn.close()

    duplicate_seqs: list[int] = []
    missing_seqs: list[int] = []
    extra_rows = 0
    missing_rows = 0
    for seq, expected in expected_counts.items():
        actual = actual_counts.get(seq, 0)
        if actual > expected:
            duplicate_seqs.append(seq)
            extra_rows += actual - expected
        elif actual < expected:
            missing_seqs.append(seq)
            missing_rows += expected - actual
    return {
        "expected_seqs": sorted(expected_counts),
        "expected_total_rows": sum(expected_counts.values()),
        "actual_total_rows": total,
        "distinct_ids": distinct,
        "duplicate_seqs": sorted(duplicate_seqs),
        "missing_seqs": sorted(missing_seqs),
        "extra_rows": extra_rows,
        "missing_rows": missing_rows,
        "rows_per_segment": expected_rows_per_seq,
        "duplicate_signature": bool(duplicate_seqs),
        "missing_signature": bool(missing_seqs),
    }


def wal_copy_demo(workdir: str | os.PathLike[str]) -> dict[str, Any]:
    """Demonstrate WAL-not-checkpointed loss when only the main file is copied."""
    directory = Path(workdir)
    directory.mkdir(parents=True, exist_ok=True)
    original = directory / "wal_demo.db"
    for suffix in ("", "-wal", "-shm"):
        path = Path(str(original) + suffix)
        if path.exists():
            path.unlink()

    conn = sqlite3.connect(str(original))
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, note TEXT NOT NULL)")
    conn.execute("INSERT INTO t (id, note) VALUES (1, 'segment-1-checkpointed')")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("INSERT INTO t (id, note) VALUES (2, 'segment-2-still-in-wal')")
    conn.commit()

    main_only_copy = directory / "copy_main_only.db"
    with_wal_copy = directory / "copy_main_and_wal.db"
    after_checkpoint_copy = directory / "copy_after_checkpoint.db"

    shutil.copy2(original, main_only_copy)

    shutil.copy2(original, with_wal_copy)
    wal_sidecar = Path(str(original) + "-wal")
    if wal_sidecar.exists():
        shutil.copy2(wal_sidecar, Path(str(with_wal_copy) + "-wal"))

    checkpoint_result = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    shutil.copy2(original, after_checkpoint_copy)

    # Clean same-path reopen: SQLite replays/recovers the WAL itself.
    conn.close()
    reopen_conn = sqlite3.connect(str(original))
    reopen_rows = reopen_conn.execute("SELECT COUNT(*) FROM t").fetchone()[0]
    reopen_conn.close()

    def count_rows(path: Path) -> int:
        check = sqlite3.connect(str(path))
        try:
            return int(check.execute("SELECT COUNT(*) FROM t").fetchone()[0])
        finally:
            check.close()

    result = {
        "demo": "wal-main-file-copy",
        "rows_committed": 2,
        "main_only_copy_rows": count_rows(main_only_copy),
        "main_plus_wal_copy_rows": count_rows(with_wal_copy),
        "after_checkpoint_main_copy_rows": count_rows(after_checkpoint_copy),
        "same_path_reopen_rows": int(reopen_rows),
        "checkpoint_result": [int(v) for v in checkpoint_result],
        "symptom_reproduced": count_rows(main_only_copy) == 1
        and count_rows(with_wal_copy) == 2
        and count_rows(after_checkpoint_copy) == 2
        and int(reopen_rows) == 2,
        "artifacts": {
            "original": str(original),
            "main_only_copy": str(main_only_copy),
            "main_plus_wal_copy": str(with_wal_copy),
            "after_checkpoint_copy": str(after_checkpoint_copy),
        },
    }
    return result


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Buggy control collector and WAL demo")
    sub = parser.add_subparsers(dest="role", required=True)

    importer = sub.add_parser("importer")
    importer.add_argument("--source", required=True)
    importer.add_argument("--db", required=True)
    importer.add_argument("--progress", required=True)
    importer.add_argument("--mode", choices=("dup", "missing"), required=True)
    importer.add_argument("--fault", default=None)

    wal = sub.add_parser("wal-demo")
    wal.add_argument("--workdir", required=True)
    wal.add_argument("--out", default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.role == "importer":
        return naive_import(
            source_path=args.source,
            db_path=args.db,
            progress_path=args.progress,
            mode=args.mode,
            fault=args.fault,
        )
    result = wal_copy_demo(args.workdir)
    text = json.dumps(result, ensure_ascii=False, indent=2)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    print(text, flush=True)
    return 0 if result["symptom_reproduced"] else 2


if __name__ == "__main__":
    sys.exit(main())
