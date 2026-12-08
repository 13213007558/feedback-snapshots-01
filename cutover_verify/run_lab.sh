#!/usr/bin/env bash
# Submit the GEO cutover verification to the isolated Linux lab fixture.
#
# Run from the prepared feedback workspace that the lab worker watches (the
# repository root containing .feedback/lab.py and the .lab/ mailbox):
#
#   ./cutover_verify/run_lab.sh            # full scenario, 2 peer containers
#   ./cutover_verify/run_lab.sh smoke       # fast connectivity/shape probe
#   PEERS=3 ./cutover_verify/run_lab.sh     # two load peers + orchestrator
#
# Each invocation creates a fresh private experiment network with two
# independent Redis 7.4 sides (LAB_OLD_HOST/LAB_NEW_HOST) and PEERS client
# containers running `python -m cutover_verify.entry`.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

MODE_ARGS=("$@")
if [ "${#MODE_ARGS[@]}" -eq 0 ]; then
  MODE_ARGS=("full")
fi

exec python3 .feedback/lab.py \
  --peers "${PEERS:-2}" \
  --seconds "${SECONDS:-240}" \
  -- python -m cutover_verify.entry "${MODE_ARGS[@]}"
