#!/usr/bin/env bash
# Run the acceptance suite and the end-to-end byte/path/stage verification.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-./.venv/bin/python}"
[ -x "$PY" ] || PY="python3"

echo "== pytest: tests/support_desk =="
"$PY" -m pytest -q -o addopts= tests/support_desk \
  -W ignore::pytest.PytestConfigWarning

echo "== end-to-end verification (both emission orders) =="
"$PY" -m support_desk.verify
