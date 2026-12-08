#!/bin/bash
#
# Drive the end-to-end CDC cutover inside the batch Linux fixture.
#
# The fixture provides two real PostgreSQL clusters (LAB_OLD_* and LAB_NEW_*)
# on a private experiment network plus the LAB_* credentials.  One invocation
# keeps both server processes and live slot state in the same container.
#
#   python3 .feedback/lab.py --seconds 200 -- bash scripts/run_cdc_lab.sh
#
set -euo pipefail
cd "$(dirname "$0")/.."

PY=python3
if [ -x .venv/bin/python ]; then PY=.venv/bin/python; fi

# The fixture already provisions psycopg2; ensure this worktree is importable.
export PYTHONPATH="$(pwd):${PYTHONPATH:-}"

STATE_DIR="${CDC_STATE_DIR:-./run-state}"
mkdir -p "$STATE_DIR"

"$PY" -m cdc_migration.run_cutover \
    --state-dir "$STATE_DIR" \
    --rate "${CDC_RATE:-25}" \
    --pre-writes "${CDC_PRE:-40}" \
    --post-writes "${CDC_POST:-40}" \
    "$@"
