"""Concurrent report reader process.

Polls the SQLite database in short read transactions and evaluates the report
query plus snapshot-integrity invariants on every poll:

* every ``events.seg_seq`` has a matching ``segment_ledger`` row;
* per-segment event counts equal the ledger ``row_count``;
* primary key ids are unique.

Any violation is appended to the JSONL poll log and the process exits nonzero
at shutdown.  Because each segment's rows+ledger commit in one transaction in
WAL mode, a reader can never observe a partial/uncommitted segment.
"""

from __future__ import annotations

import argparse
import json
import signal
import sqlite3
import sys
import threading
import time
from pathlib import Path
from typing import Any


def _now() -> str:
    from .store import utc_now_iso

    return utc_now_iso()


def poll_once(conn: sqlite3.Connection) -> dict[str, Any]:
    conn.execute("BEGIN")
    try:
        report_rows = conn.execute(
            """
            SELECT seg_seq, COUNT(*) AS row_count, MIN(id) AS min_id, MAX(id) AS max_id
            FROM events
            GROUP BY seg_seq
            ORDER BY seg_seq
            """
        ).fetchall()
        ledger_rows = conn.execute(
            "SELECT seq, row_count FROM segment_ledger ORDER BY seq"
        ).fetchall()
        total, distinct_ids = conn.execute(
            "SELECT COUNT(*), COUNT(DISTINCT id) FROM events"
        ).fetchone()
    finally:
        conn.execute("COMMIT")

    report = {int(seq): {"rows": int(count), "min_id": int(min_id), "max_id": int(max_id)}
              for seq, count, min_id, max_id in report_rows}
    ledger = {int(seq): int(count) for seq, count in ledger_rows}

    violations: list[str] = []
    for seq, info in report.items():
        if seq not in ledger:
            violations.append(f"events seg {seq} has no ledger commit record")
        elif ledger[seq] != info["rows"]:
            violations.append(
                f"seg {seq} count mismatch: events={info['rows']} ledger={ledger[seq]}"
            )
    for seq, expected in ledger.items():
        if seq not in report:
            violations.append(f"ledger seg {seq} has no event rows")
        elif report[seq]["rows"] != expected:
            violations.append(f"ledger seg {seq} expects {expected} rows")
    if int(total) != int(distinct_ids):
        violations.append(f"duplicate event ids: total={total} distinct={distinct_ids}")

    return {
        "ts": _now(),
        "total_rows": int(total),
        "distinct_ids": int(distinct_ids),
        "segments": {str(seq): info for seq, info in report.items()},
        "ledger_seqs": list(ledger.keys()),
        "ok": not violations,
        "violations": violations,
    }


def run_report(
    db_path: str,
    log_path: str,
    *,
    interval_ms: float = 25.0,
    stop_flag: str | None = None,
    duration_s: float | None = None,
) -> int:
    log_file = Path(log_path)
    log_file.parent.mkdir(parents=True, exist_ok=True)
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(signum, _handle_signal)
        except (ValueError, OSError):  # pragma: no cover
            pass

    conn = sqlite3.connect(db_path, timeout=10.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=10000")
    journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]

    polls = 0
    violation_polls = 0
    start = time.monotonic()
    stop_flag_path = Path(stop_flag) if stop_flag else None

    with open(log_file, "a", encoding="utf-8") as log_handle:
        log_handle.write(
            json.dumps({"event": "reporter_start", "ts": _now(),
                        "db": db_path, "journal_mode": journal_mode}, ensure_ascii=False)
            + "\n"
        )
        log_handle.flush()

        while True:
            try:
                snapshot = poll_once(conn)
            except sqlite3.OperationalError as exc:
                # Database/schema may not be ready yet; record and retry.
                snapshot = {
                    "ts": _now(), "total_rows": 0, "distinct_ids": 0,
                    "segments": {}, "ledger_seqs": [], "ok": False,
                    "violations": [f"poll error: {exc}"],
                }
            polls += 1
            if not snapshot["ok"]:
                violation_polls += 1
            log_handle.write(json.dumps(snapshot, ensure_ascii=False) + "\n")
            log_handle.flush()

            if stop_event.is_set() or (
                stop_flag_path is not None and stop_flag_path.exists()
            ):
                break
            if duration_s is not None and time.monotonic() - start >= duration_s:
                break
            time.sleep(interval_ms / 1000.0)

        final = {
            "event": "reporter_final",
            "ts": _now(),
            "polls": polls,
            "violation_polls": violation_polls,
            "ok": violation_polls == 0,
        }
        log_handle.write(json.dumps(final, ensure_ascii=False) + "\n")
        log_handle.flush()

    conn.close()
    print(json.dumps(final), flush=True)
    return 0 if violation_polls == 0 else 3


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Concurrent report reader")
    parser.add_argument("--db", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--interval-ms", type=float, default=25.0)
    parser.add_argument("--stop-flag", default=None)
    parser.add_argument("--duration-s", type=float, default=None)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    return run_report(
        args.db,
        args.log,
        interval_ms=args.interval_ms,
        stop_flag=args.stop_flag,
        duration_s=args.duration_s,
    )


if __name__ == "__main__":
    raise SystemExit(main())
