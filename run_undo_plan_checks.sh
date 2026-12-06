#!/usr/bin/env bash
# One-command re-verification for the approved ZODB undo-plan delivery
# (question FB-20261207-WORK-57368). Run from the repository root or any
# directory; the script locates the repository itself.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi

cd "$ROOT"
export PYTHONPATH="$ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

echo "== [1/2] unit tests: ZODB.tests.test_undoplan =="
"$PY" -m unittest ZODB.tests.test_undoplan

echo
echo "== [2/2] end-to-end scenario matrix: undo_plan_lab.matrix =="
"$PY" -m undo_plan_lab.matrix

echo
echo "All checks completed. Evidence: $ROOT/undo-plan-evidence/report.json"
