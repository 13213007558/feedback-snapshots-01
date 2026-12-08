#!/usr/bin/env python3
"""Subprocess roles for the Plyvel audit-snapshot acceptance scenario.

These roles are spawned by ``verify/audit_acceptance.py`` so that the
durability and crash-control checks cross a real process boundary:

* ``readback`` -- open a database in a fresh process (``paranoid_checks``),
  verify every receipted confirmed write and exhaustively scan the view,
  optionally run recovery compactions; prints one ``RESULT <json>`` line.
* ``crash-worker`` -- the control-group process: two concurrent writer
  threads (synchronously receipted confirmed writes plus bulk compaction
  fuel and churn) and exactly one background ``CompactRange`` over the bulk
  prefix.  The driver sends SIGKILL while the compaction is in flight.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import plyvel  # noqa: E402
from plyvel import audit  # noqa: E402


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def load_receipts(path: str) -> list[dict]:
    receipts: list[dict] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                receipts.append(json.loads(line))
    return receipts


def cmd_readback(args: argparse.Namespace) -> int:
    database = plyvel.DB(args.db, create_if_missing=False, paranoid_checks=True)
    try:
        receipts = []
        if args.receipts and os.path.exists(args.receipts):
            receipts = load_receipts(args.receipts)

        missing: list[str] = []
        mismatched: list[str] = []
        for record in receipts:
            key = b64decode(record["key_b64"])
            expected = b64decode(record["value_b64"])
            actual = database.get(key)
            label = record.get("label") or key.decode("latin-1", "replace")
            if actual is None:
                missing.append(label)
            elif actual != expected:
                mismatched.append(label)

        scan_entries = 0
        for _key, _value in database.iterator():
            scan_entries += 1

        sweep_results = []
        for prefix_text in args.sweep_prefix:
            prefix = prefix_text.encode("utf-8")
            stop = audit.byte_increment(prefix)
            started = time.monotonic()
            database.compact_range(start=prefix, stop=stop)
            sweep_results.append(
                {"prefix": prefix_text, "seconds": round(time.monotonic() - started, 4)}
            )

        result = {
            "role": "readback",
            "db": args.db,
            "receipts": len(receipts),
            "missing": len(missing),
            "mismatched": len(mismatched),
            "scan_entries": scan_entries,
            "sweeps": sweep_results,
        }
        print("RESULT " + json.dumps(result, sort_keys=True))
        if missing or mismatched:
            print(
                "READBACK_FAIL missing=%r mismatched=%r"
                % (missing[:5], mismatched[:5]),
                file=sys.stderr,
            )
            return 1
        print(
            "READBACK_OK receipts=%d scan_entries=%d sweeps=%d"
            % (len(receipts), scan_entries, len(sweep_results))
        )
        return 0
    finally:
        database.close()


def cmd_crash_worker(args: argparse.Namespace) -> int:
    marker_dir = Path(args.marker_dir)
    marker_dir.mkdir(parents=True, exist_ok=True)
    for name in ("seeded", "compacting", "done", "compact-error"):
        marker = marker_dir / name
        if marker.exists():
            marker.unlink()

    receipt_lock = threading.Lock()
    receipt_handle = open(args.receipts, "a", encoding="utf-8")

    def receipt(key: bytes, value: bytes, writer_id: int, sequence: int) -> None:
        record = {
            "key_b64": b64encode(key),
            "value_b64": b64encode(value),
            "writer": writer_id,
            "seq": sequence,
            "label": "cf:w%d:k%05d" % (writer_id, sequence),
        }
        with receipt_lock:
            receipt_handle.write(json.dumps(record, sort_keys=True) + "\n")
            receipt_handle.flush()
            os.fsync(receipt_handle.fileno())

    database = plyvel.DB(
        args.db,
        create_if_missing=True,
        write_buffer_size=args.write_buffer,
        max_file_size=args.max_file,
        compression=None,
    )

    seed_ready = [threading.Event(), threading.Event()]
    stop_churn = threading.Event()

    def writer(writer_id: int, ready: threading.Event) -> None:
        try:
            # Durable, synchronously confirmed writes: the acceptance claim
            # checked by the post-crash new-process readback.
            for sequence in range(args.conf_per_writer):
                key = b"cf:w%d:k%05d" % (writer_id, sequence)
                value = (
                    b"confirmed-w%d-%05d-" % (writer_id, sequence)
                    + b"d" * args.conf_value_width
                )
                database.put(key, value, sync=True)
                receipt(key, value, writer_id, sequence)

            # Bulk fuel for the one compaction: many smallish values so the
            # compaction rewrites hundreds of table files and stays in flight
            # long enough for the driver's SIGKILL to land mid-compaction.
            for sequence in range(args.bulk_per_writer):
                key = b"bulk:w%d:k%06d" % (writer_id, sequence)
                value = (
                    b"bulk-w%d-%06d-" % (writer_id, sequence)
                    + b"u" * args.bulk_value_width
                )
                database.put(key, value, sync=False)

            ready.set()

            # Continued dual-writer churn while the compaction runs.
            round_no = 0
            while not stop_churn.is_set():
                for sequence in range(0, args.bulk_per_writer, 5):
                    key = b"bulk:w%d:k%06d" % (writer_id, sequence)
                    database.put(
                        key,
                        b"churn-r%d-w%d-%06d-" % (round_no, writer_id, sequence)
                        + b"z" * args.bulk_value_width,
                    )
                for sequence in range(0, args.bulk_per_writer, 11):
                    database.delete(b"bulk:w%d:k%06d" % (writer_id, sequence))
                round_no += 1
                time.sleep(0.02)
        except Exception as exc:  # pragma: no cover - reported via marker
            (marker_dir / "writer-error").write_text(repr(exc))
            raise

    writer_threads = [
        threading.Thread(target=writer, args=(wid, seed_ready[wid]),
                         name="crash-writer-%d" % wid, daemon=True)
        for wid in range(2)
    ]
    for thread in writer_threads:
        thread.start()

    for event in seed_ready:
        if not event.wait(timeout=args.seed_timeout):
            (marker_dir / "writer-error").write_text("seed timeout")
            return 2

    (marker_dir / "seeded").write_text("seeded\n", encoding="utf-8")

    def run_one_compaction() -> None:
        (marker_dir / "compacting").write_text("compacting\n", encoding="utf-8")
        try:
            database.compact_range(
                start=b"bulk:", stop=audit.byte_increment(b"bulk:")
            )
        except Exception as exc:  # pragma: no cover
            (marker_dir / "compact-error").write_text(repr(exc))
            return
        (marker_dir / "done").write_text("done\n", encoding="utf-8")

    compaction_thread = threading.Thread(
        target=run_one_compaction, name="crash-compaction", daemon=True
    )
    compaction_thread.start()

    # The driver kills this process with SIGKILL.  Keep the main thread alive
    # so the compaction thread and writer threads are not joined.
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_churn.set()
        return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Plyvel audit verification roles")
    sub = parser.add_subparsers(dest="role", required=True)

    readback = sub.add_parser("readback")
    readback.add_argument("--db", required=True)
    readback.add_argument("--receipts", default="")
    readback.add_argument("--sweep-prefix", action="append", default=[])
    readback.set_defaults(func=cmd_readback)

    worker = sub.add_parser("crash-worker")
    worker.add_argument("--db", required=True)
    worker.add_argument("--marker-dir", required=True)
    worker.add_argument("--receipts", required=True)
    worker.add_argument("--conf-per-writer", type=int, default=300)
    worker.add_argument("--conf-value-width", type=int, default=64)
    worker.add_argument("--bulk-per-writer", type=int, default=5000)
    worker.add_argument("--bulk-value-width", type=int, default=2000)
    worker.add_argument("--write-buffer", type=int, default=32 * 1024)
    worker.add_argument("--max-file", type=int, default=64 * 1024)
    worker.add_argument("--seed-timeout", type=float, default=180.0)
    worker.set_defaults(func=cmd_crash_worker)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
