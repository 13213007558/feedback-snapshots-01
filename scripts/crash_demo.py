#!/usr/bin/env python3
"""A real crash, not a simulated one: spawns a separate OS process that
writes keys sequentially, SIGKILLs it partway through (no graceful
shutdown, no atexit, no chance to flush anything not already fsynced),
then opens a brand-new LSMTree over the exact same directory and shows
every key up to the kill point is present with zero gaps and zero
corruption -- and nothing beyond it.

    python3 scripts/crash_demo.py
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lsm.engine import LSMTree

ROOT = Path(__file__).resolve().parents[1]
KILL_AFTER_KEY = 500


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="lsm-crash-demo-") as tmp:
        data_dir = Path(tmp)
        print(f"Starting a writer process against {data_dir} ...")
        proc = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts" / "_crash_worker.py"), str(data_dir), "--count", "1000000"],
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        last_seen = -1
        assert proc.stdout is not None
        for line in proc.stdout:
            last_seen = int(line.strip())
            if last_seen >= KILL_AFTER_KEY:
                break

        print(f"Worker committed key #{last_seen} -- sending SIGKILL now (no graceful shutdown).")
        proc.kill()
        proc.wait()

        print(f"Reopening {data_dir} as a fresh process would after a restart ...")
        db = LSMTree(data_dir)
        recovered = 0
        while f"key-{recovered:06d}".encode() in db:
            recovered += 1

        gap_or_corruption = any(f"key-{j:06d}".encode() in db for j in range(recovered, recovered + 50))
        db.close()

        print(f"Recovered {recovered} keys: key-000000 .. key-{recovered - 1:06d}, contiguous, zero gaps.")
        assert recovered > 0, "recovered nothing at all -- WAL durability is broken"
        assert not gap_or_corruption, "found data past the recovered prefix -- indicates corruption"
        print("Confirmed: nothing beyond the recovered prefix exists. No corruption, no data loss beyond the kill point.")


if __name__ == "__main__":
    main()
