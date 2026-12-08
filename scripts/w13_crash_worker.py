#!/usr/bin/env python3
"""Crash-recovery worker for the W13 device-index acceptance scenario.

Opens a legacy-ordered device index (generation-1 comparator, stable name
``device-index``), seeds an SST via a compaction, appends a few confirmed
writes to the WAL, then kills itself with SIGKILL without closing LevelDB.
The parent process reopens the directory with the matching legacy comparator
to prove WAL replay restores every acknowledged write.

Usage: python w13_crash_worker.py <db-path> [--keys N]
"""

import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import plyvel  # noqa: E402
from plyvel import device_index as di  # noqa: E402


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("missing db path", file=sys.stderr)
        return 2
    root = argv[0]
    key_count = 50
    if "--keys" in argv:
        key_count = int(argv[argv.index("--keys") + 1])

    db = plyvel.DB(
        root,
        create_if_missing=True,
        comparator=di.legacy_compare,
        comparator_name=di.COMPARATOR_NAME,
    )
    with db.write_batch() as batch:
        for index in range(1, key_count + 1):
            batch.put(
                di.device_key(b"sensor", b"%06d" % index),
                b"seed-%06d" % index,
            )
    db.compact_range()

    # Confirmed writes that remain in the write log (one fsynced pair plus
    # one acknowledged-but-not-fsynced write).
    db.put(di.device_key(b"sensor", b"rec-sync-1"), b"rec1", sync=True)
    db.put(di.device_key(b"gateway", b"rec-sync-2"), b"rec2", sync=True)
    db.put(di.device_key(b"sensor", b"rec-async-3"), b"rec3")

    sys.stdout.write("READY %s\n" % root)
    sys.stdout.flush()
    time.sleep(0.2)
    os.kill(os.getpid(), signal.SIGKILL)
    return 0  # pragma: no cover


if __name__ == "__main__":
    raise SystemExit(main())
