#!/usr/bin/env bash
# One-command entry point for the SS-261208-B19 zstd flush/frame-end
# two-process acceptance.
#
# Usage:
#   ./verify/run.sh [smoke|full] [extra harness args...]
#   ./verify/run.sh full --workdir /tmp/run --report /tmp/r.json --markdown /tmp/r.md
#
# The Python interpreter is chosen from $ZSTD_ACCEPT_PYTHON, then .venv/bin/python
# (the prepared environment), then python3 on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${ZSTD_ACCEPT_PYTHON:-.venv/bin/python}"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi

SCALE="${1:-full}"
if [ "$#" -gt 0 ]; then
  shift
fi

exec "$PY" verify/zstd_flush_acceptance.py "$SCALE" "$@"
