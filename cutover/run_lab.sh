#!/usr/bin/env bash
# Reproduce the T09 cutover experiment in the batch Linux lab.
# Run from the repository root with the host Python (the lab client is stdlib-only).
set -euo pipefail
cd "$(dirname "$0")/.."
PEERS="${PEERS:-2}"
SECONDS_LIMIT="${SECONDS_LIMIT:-240}"
MODE_ARGS="${MODE_ARGS:-}"
exec .venv/bin/python .feedback/lab.py --peers "$PEERS" --seconds "$SECONDS_LIMIT" \
  -- python -m cutover.experiment $MODE_ARGS
