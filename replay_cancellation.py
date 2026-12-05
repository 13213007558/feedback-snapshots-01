#!/usr/bin/env python3
"""Acceptance replay for the optional U2F confirmation handle.

Runs the local transport-double scenario described in the task: two
fictional registered devices, D1's result arriving late after the user
cancels the first confirmation, D2 completing normally in the new current
confirmation, plus one follow-up ordinary ``Authenticate`` call.

Prints the reconciliation and writes the full evidence record to
``artifacts/cancellation-replay.json``.  Exit code is 0 only when every
ownership/cleanup assertion holds.

Usage:
    .venv/bin/python replay_cancellation.py
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
  sys.path.insert(0, str(ROOT))

from pyu2f.tests.confirmation_test import print_report, run_replay  # noqa: E402


def main():
  report = run_replay()
  print_report(report)
  return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
  raise SystemExit(main())
