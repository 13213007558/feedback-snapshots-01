"""Streaming recoverable segment importer built on sqlite-utils.

Correctness contract
--------------------
1. Frames are read one at a time; only one bounded segment payload (and one
   batch of rows) is resident.  The whole 64 MiB source is never loaded.
2. For each complete, CRC-valid segment, event rows and the ``segment_ledger``
   row are committed together in a single transaction.  Either the whole
   segment is durable and recorded, or nothing from it is visible.
3. The external progress snapshot is rewritten only after that commit (and a
   best-effort WAL checkpoint).  A crash in the "committed but not reported"
   window leaves the ledger ahead of the report; the next process resumes from
   the ledger and never re-imports the segment (no duplicates).
4. A truncated tail frame is detected via the framing/CRC and simply retried
   while tailing / skipped at EOF in once mode; it is never inserted.

Fault injection (drill only)
----------------------------
``--fault after_commit_before_report:<seq>`` makes the process hard-kill
itself (SIGKILL) immediately after committing segment ``<seq>`` and
checkpointing, before writing the progress report.  This is the independent
process window exercised by the acceptance drill.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import frame as frame_mod
from . import store

MIB = 1024 * 1024


@dataclass
class ImportStats:
    segments_committed: int = 0
    rows_inserted: int = 0
    last_seq: int = 0
    resume_seq: int = 0
    checkpoints: list[dict[str, int]] | None = None
    faults_fired: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _emit(event: dict[str, Any]) -> None:
    print(json.dumps(event, ensure_ascii=False), flush=True)


def _parse_fault(spec: str | None) -> tuple[str, int] | None:
    if not spec:
        return None
    if ":" not in spec:
        raise ValueError(f"invalid --fault spec {spec!r}; expected <window>:<seq>")
    window, seq_text = spec.rsplit(":", 1)
    return window, int(seq_text)


def import_segment(
    db: Any,
    framed: frame_mod.Frame,
    *,
    batch_size: int = 500,
) -> dict[str, Any]:
    """Commit one segment's rows together with its ledger record.

    Returns the ledger metadata that was persisted.  Raises (and rolls the
    whole segment back) if any row fails, e.g. a duplicate primary key.
    """
    committed_at = store.utc_now_iso()
    commit_order = store.next_commit_order(db)
    records = framed.records()

    # One outer transaction: sqlite-utils' per-batch atomic() blocks become
    # savepoints inside it, so the final COMMIT is the single segment commit.
    with db.atomic():
        db["events"].insert_all(
            records,
            pk="id",
            batch_size=batch_size,
        )
        db.execute(
            """
            INSERT INTO segment_ledger (
                seg_id, seq, source_start, source_end, payload_len,
                row_count, crc32, payload_sha256, committed_at, commit_order
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                framed.seg_id,
                framed.seq,
                framed.start,
                framed.end,
                framed.payload_len,
                framed.row_count,
                framed.crc32,
                framed.payload_sha256(),
                committed_at,
                commit_order,
            ),
        )

    return {
        "seq": framed.seq,
        "seg_id": framed.seg_id,
        "source_start": framed.start,
        "source_end": framed.end,
        "row_count": framed.row_count,
        "crc32": framed.crc32,
        "payload_sha256": framed.payload_sha256(),
        "committed_at": committed_at,
        "commit_order": commit_order,
    }


def run_import(
    source_path: str | os.PathLike[str],
    db_path: str | os.PathLike[str],
    progress_path: str | os.PathLike[str] | None = None,
    *,
    mode: str = "once",
    stop_flag: str | os.PathLike[str] | None = None,
    poll_interval: float = 0.05,
    fault: str | None = None,
    batch_size: int = 500,
    stop_after_seq: int | None = None,
    metrics_path: str | os.PathLike[str] | None = None,
    wait_source_timeout: float = 10.0,
    install_signals: bool = True,
) -> ImportStats:
    """Run the importer loop.  See module docstring for the contract."""
    if mode not in ("once", "watch"):
        raise ValueError(f"mode must be 'once' or 'watch', got {mode!r}")
    fault_spec = _parse_fault(fault)
    progress_file = Path(progress_path) if progress_path else Path(str(db_path)) + ".progress.json"
    stop_flag_path = Path(stop_flag) if stop_flag else None

    stop_event = threading.Event()

    if install_signals:
        def _handle_signal(_signum: int, _frame: Any) -> None:
            stop_event.set()

        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(signum, _handle_signal)
            except (ValueError, OSError):  # pragma: no cover - non-main thread
                pass

    source = Path(source_path)
    deadline = time.monotonic() + wait_source_timeout
    while not source.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not source.exists():
        raise FileNotFoundError(f"source file not found: {source}")

    db = store.open_database(db_path)
    stats = ImportStats(checkpoints=[], faults_fired=[])
    peak_before = store.rss_peak_bytes()
    try:
        if not store.ledger_contiguous(db):
            raise RuntimeError(
                "segment_ledger sequences are not contiguous; refusing to resume "
                "from an ambiguous progress point"
            )
        resume_seq = store.ledger_tip(db)
        offset = store.resume_offset(db)
        stats.resume_seq = resume_seq
        _emit(
            {
                "event": "start",
                "source": str(source),
                "db": str(db_path),
                "mode": mode,
                "resume_seq": resume_seq,
                "resume_offset": offset,
                "peak_rss_bytes_before": peak_before,
            }
        )

        with open(source, "rb") as stream:
            stream.seek(offset)
            draining = False
            while True:
                if stop_after_seq is not None and stats.last_seq >= stop_after_seq:
                    break

                stop_requested = stop_event.is_set() or (
                    stop_flag_path is not None and stop_flag_path.exists()
                )
                if stop_requested:
                    # Stop means "finish draining frames that are already
                    # complete", not "abandon the current scan at once": a
                    # frame whose bytes are present and CRC-valid must be
                    # committed even if the stop flag appeared while the last
                    # segment was being polled.
                    draining = True

                try:
                    framed = frame_mod.read_next_frame(stream)
                except frame_mod.PartialTail as partial:
                    _emit({"event": "partial_tail", "tail": partial.to_dict(),
                           "draining": draining})
                    if mode == "once" or draining:
                        # A torn tail is never committed; recovery resumes from
                        # the ledger on the next process.
                        break
                    time.sleep(poll_interval)
                    continue
                except frame_mod.FrameChecksumError:
                    # A complete frame with a bad CRC is corruption, not a torn
                    # tail: fail loudly so no progress is advanced past it.
                    raise

                if framed is None:
                    if mode == "once" or draining:
                        # Clean boundary EOF after draining every complete frame.
                        break
                    time.sleep(poll_interval)
                    continue

                # Defensive gate: never re-commit a sequence already in the
                # ledger even if the resume offset accounting surprised us.
                existing = db.execute(
                    "SELECT 1 FROM segment_ledger WHERE seq = ?", (framed.seq,)
                ).fetchone()
                if existing is not None:
                    _emit({"event": "skip_committed", "seq": framed.seq})
                    continue

                commit_info = import_segment(db, framed, batch_size=batch_size)
                stats.segments_committed += 1
                stats.rows_inserted += framed.row_count
                stats.last_seq = framed.seq
                stats.checkpoints.append(store.checkpoint_wal(db))

                _emit(
                    {
                        "event": "segment_committed",
                        **{k: commit_info[k] for k in (
                            "seq", "source_start", "source_end", "row_count",
                            "crc32", "commit_order",
                        )},
                        "checkpoint": stats.checkpoints[-1],
                    }
                )

                # Fault window: committed (rows + ledger durable, WAL checkpointed)
                # but the external progress report has not been written yet.
                if fault_spec is not None and fault_spec[0] == "after_commit_before_report":
                    window, target_seq = fault_spec
                    if framed.seq == target_seq:
                        stats.faults_fired.append(window)
                        _emit(
                            {
                                "event": "fault_kill",
                                "window": window,
                                "seq": framed.seq,
                                "reason": "SIGKILL before progress report",
                            }
                        )
                        sys.stdout.flush()
                        sys.stderr.flush()
                        os.kill(os.getpid(), signal.SIGKILL)

                snapshot = store.build_progress_snapshot(source, db_path, db)
                store.write_progress_atomic(progress_file, snapshot)
                _emit({"event": "progress_reported", "committed_seq": snapshot["committed_seq"]})

                if stop_after_seq is not None and framed.seq >= stop_after_seq:
                    break
    finally:
        db.close()
        peak_after = store.rss_peak_bytes()
        stats_dict = stats.to_dict()
        stats_dict["peak_rss_bytes"] = peak_after
        stats_dict["peak_rss_mib"] = round(peak_after / MIB, 3)
        if metrics_path is not None:
            store.write_metrics(metrics_path, stats_dict)
        _emit({"event": "finished", **stats_dict})
    return stats


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Recoverable sqlite-utils segment importer")
    parser.add_argument("--source", required=True, help="append-only segment source file")
    parser.add_argument("--db", required=True, help="SQLite database path")
    parser.add_argument(
        "--progress",
        default=None,
        help="progress snapshot JSON path (default: <db>.progress.json)",
    )
    parser.add_argument("--mode", choices=("once", "watch"), default="once")
    parser.add_argument("--stop-flag", default=None, help="file whose appearance stops watch mode")
    parser.add_argument("--poll-interval-ms", type=float, default=50.0)
    parser.add_argument("--fault", default=None, help="e.g. after_commit_before_report:4")
    parser.add_argument("--batch-size", type=int, default=500)
    parser.add_argument(
        "--stop-after-seq",
        type=int,
        default=None,
        help="library/test helper: stop gracefully after committing this seq",
    )
    parser.add_argument("--metrics", default=None, help="write RSS/run metrics JSON here")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        run_import(
            args.source,
            args.db,
            args.progress,
            mode=args.mode,
            stop_flag=args.stop_flag,
            poll_interval=args.poll_interval_ms / 1000.0,
            fault=args.fault,
            batch_size=args.batch_size,
            stop_after_seq=args.stop_after_seq,
            metrics_path=args.metrics,
        )
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"importer failed: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
