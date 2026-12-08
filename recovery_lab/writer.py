"""Independent append-only source writer process for the drills.

Appends deterministic segment frames with pacing so the collector and report
reader run concurrently against a file that is still growing.  Supports a
file-based pause/ack barrier used by the truncation drill.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

from . import frame as frame_mod


def _emit(event: dict[str, Any]) -> None:
    print(json.dumps(event, ensure_ascii=False), flush=True)


def _sleep_interruptible(seconds: float, stop_event: threading.Event) -> bool:
    """Sleep in small slices; return True if stopped."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if stop_event.is_set():
            return True
        time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
    return stop_event.is_set()


def append_segments(
    source_path: str | os.PathLike[str],
    *,
    start_seq: int = 1,
    count: int = 10,
    rows_per_segment: int = 420,
    body_chars: int = 170,
    interval_ms: float = 120.0,
    stop_flag: str | os.PathLike[str] | None = None,
    pause_flag: str | os.PathLike[str] | None = None,
    paused_ack: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Append ``count`` frames starting at ``start_seq`` and return stats."""
    source = Path(source_path)
    source.parent.mkdir(parents=True, exist_ok=True)
    stop_flag_path = Path(stop_flag) if stop_flag else None
    pause_flag_path = Path(pause_flag) if pause_flag else None
    ack_path = Path(paused_ack) if paused_ack else None

    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(signum, _handle_signal)
        except (ValueError, OSError):  # pragma: no cover
            pass

    written: list[dict[str, Any]] = []
    with open(source, "ab") as handle:
        for offset_index in range(count):
            seq = start_seq + offset_index
            if stop_event.is_set() or (
                stop_flag_path is not None and stop_flag_path.exists()
            ):
                _emit({"event": "writer_stop", "written": written[-1]["seq"] if written else 0})
                break

            # Pause barrier: acknowledge once, then wait for the pause flag to
            # be removed.  The barrier is checked between segments only, so the
            # last fully written frame is a clean, complete frame.
            if pause_flag_path is not None and pause_flag_path.exists():
                if ack_path is not None:
                    ack_path.write_text(
                        json.dumps({"paused_at": frame_mod.HEADER_SIZE, "after_seq": seq - 1}),
                        encoding="utf-8",
                    )
                _emit({"event": "writer_paused", "after_seq": seq - 1})
                while pause_flag_path.exists():
                    if stop_event.is_set() or (
                        stop_flag_path is not None and stop_flag_path.exists()
                    ):
                        break
                    time.sleep(0.05)
                if stop_event.is_set():
                    break
                _emit({"event": "writer_resumed", "next_seq": seq})

            records = frame_mod.make_records(seq, rows_per_segment, body_chars)
            frame_bytes = frame_mod.build_frame(seq, records)
            handle.write(frame_bytes)
            handle.flush()
            os.fsync(handle.fileno())
            info = {
                "seq": seq,
                "bytes": len(frame_bytes),
                "start": source.stat().st_size - len(frame_bytes),
                "end": source.stat().st_size,
                "rows": rows_per_segment,
            }
            written.append(info)
            _emit({"event": "segment_appended", **info})

            if offset_index < count - 1 and interval_ms > 0:
                if _sleep_interruptible(interval_ms / 1000.0, stop_event):
                    break

    total_bytes = source.stat().st_size if source.exists() else 0
    result = {
        "source": str(source),
        "segments_written": len(written),
        "first_seq": written[0]["seq"] if written else start_seq,
        "last_seq": written[-1]["seq"] if written else start_seq - 1,
        "total_source_bytes": total_bytes,
        "frames": written,
    }
    _emit({"event": "writer_finished", **{k: v for k, v in result.items() if k != "frames"}})
    return result


def generate_source_file(
    source_path: str | os.PathLike[str],
    *,
    target_bytes: int,
    rows_per_segment: int = 4000,
    body_chars: int = 200,
    start_seq: int = 1,
) -> dict[str, Any]:
    """Generate a deterministic valid source of at least ``target_bytes``."""
    source = Path(source_path)
    source.parent.mkdir(parents=True, exist_ok=True)
    segments = 0
    rows_total = 0
    bytes_total = 0
    with open(source, "wb") as handle:
        seq = start_seq
        while bytes_total < target_bytes:
            frame_bytes = frame_mod.build_frame(
                seq, frame_mod.make_records(seq, rows_per_segment, body_chars)
            )
            handle.write(frame_bytes)
            bytes_total += len(frame_bytes)
            rows_total += rows_per_segment
            segments += 1
            seq += 1
        handle.flush()
        os.fsync(handle.fileno())
    return {
        "source": str(source),
        "segments": segments,
        "rows": rows_total,
        "bytes": bytes_total,
        "mib": round(bytes_total / (1024 * 1024), 3),
        "rows_per_segment": rows_per_segment,
        "body_chars": body_chars,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Append-only segment source writer")
    parser.add_argument("--source", required=True)
    parser.add_argument("--start-seq", type=int, default=1)
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--rows-per-segment", type=int, default=420)
    parser.add_argument("--body-chars", type=int, default=170)
    parser.add_argument("--interval-ms", type=float, default=120.0)
    parser.add_argument("--stop-flag", default=None)
    parser.add_argument("--pause-flag", default=None)
    parser.add_argument("--paused-ack", default=None)
    parser.add_argument(
        "--generate-target-mib",
        type=float,
        default=None,
        help="generate a valid source of at least this many MiB and exit",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.generate_target_mib is not None:
        stats = generate_source_file(
            args.source,
            target_bytes=int(args.generate_target_mib * 1024 * 1024),
            rows_per_segment=args.rows_per_segment,
            body_chars=args.body_chars,
        )
        print(json.dumps(stats), flush=True)
        return 0
    append_segments(
        args.source,
        start_seq=args.start_seq,
        count=args.count,
        rows_per_segment=args.rows_per_segment,
        body_chars=args.body_chars,
        interval_ms=args.interval_ms,
        stop_flag=args.stop_flag,
        pause_flag=args.pause_flag,
        paused_ack=args.paused_ack,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
