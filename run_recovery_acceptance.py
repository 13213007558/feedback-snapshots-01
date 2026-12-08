#!/usr/bin/env python3
"""Convenience entry point for the SS-261208-W23 recoverable-import drills.

Usage:
    .venv/bin/python run_recovery_acceptance.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from recovery_lab.run_acceptance import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
