#!/usr/bin/env bash
# Reproduce the migration sign-off drill (two scenarios, two short migrations).
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON_BIN="${PYTHON:-./.venv/bin/python}"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi
exec "$PYTHON_BIN" demo_signoff/run_demo.py "$@"
