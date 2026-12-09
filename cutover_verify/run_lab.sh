#!/usr/bin/env bash
# Submit the T37 three-peer two-Redis acceptance scenario to the isolated Linux lab.
#
# Run from the repository root (the directory containing .feedback/lab.py):
#   ./cutover_verify/run_lab.sh                       # 3 peer containers, 240s budget
#   PEERS=1 ./cutover_verify/run_lab.sh               # single peer (uses LAB_PEER=0)
#   LAB_SECONDS=240 ./cutover_verify/run_lab.sh
#
# Each peer runs cutover_verify/t37_group_cutover.py against the fresh private
# LAB_OLD_* / LAB_NEW_* Redis pair; the script auto-detects lab mode and reads
# LAB_PEER / LAB_EXPERIMENT from the environment injected by the lab worker.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PEERS="${PEERS:-3}"
LAB_SECONDS="${LAB_SECONDS:-240}"

exec python3 .feedback/lab.py \
  --peers "${PEERS}" \
  --seconds "${LAB_SECONDS}" \
  -- python -u cutover_verify/t37_group_cutover.py
