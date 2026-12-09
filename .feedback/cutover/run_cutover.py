#!/usr/bin/env python3
"""Thin script entry so the drill runs as ``python .feedback/cutover/run_cutover.py``.

The script directory is placed on ``sys.path[0]`` by Python, so the sibling
flat modules (cli, engine, ...) import directly.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cli import main  # noqa: E402

if __name__ == '__main__':
    raise SystemExit(main())
