#!/usr/bin/env python3
"""Writes keys sequentially forever, printing each index as it durably
commits. Meant to be killed (SIGKILL) by scripts/crash_demo.py partway
through -- it never exits on its own."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lsm.engine import LSMTree


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("directory")
    parser.add_argument("--count", type=int, default=1_000_000)
    args = parser.parse_args()

    db = LSMTree(args.directory, memtable_max_bytes=1 << 30)  # never auto-flushes; pure WAL recovery demo
    for i in range(args.count):
        db.put(f"key-{i:06d}".encode(), f"value-{i}".encode())
        print(i, flush=True)  # only printed AFTER put() -- i.e. after the WAL fsync completed


if __name__ == "__main__":
    main()
