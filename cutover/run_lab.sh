#!/usr/bin/env bash
# Reproduce the T07 cutover experiment in the batch Linux lab.
set -euo pipefail
cd "$(dirname "$0")/.."
PEERS="${PEERS:-2}"
SECONDS_LIMIT="${SECONDS_LIMIT:-220}"
MODE_ARGS="${MODE_ARGS:-}"
exec python3 .feedback/lab.py --peers "$PEERS" --seconds "$SECONDS_LIMIT" \
  -- python -m cutover.experiment $MODE_ARGS
