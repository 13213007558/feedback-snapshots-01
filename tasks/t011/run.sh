#!/usr/bin/env bash
# Reproduce the T011 GoodJob cutover reconstruction inside the isolated Linux lab.
# Runs from the workspace root on the host (the same machine where .lab/lab.py lives).
#
#   ./tasks/t011/run.sh                 # full 3-peer authoritative run (~2-3 min)
#   TIMING=fast SECONDS=170 ./tasks/t011/run.sh   # compressed mechanics validation
#   PEERS=1 ./tasks/t011/run.sh         # single-peer self-contained topology
set -euo pipefail

TASK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "$TASK_DIR/../.." && pwd)"
cd "$WORKSPACE_ROOT"

PEERS="${PEERS:-3}"
SECONDS="${SECONDS:-230}"
TIMING="${TIMING:-full}"

if [ "$TIMING" = "fast" ]; then
  TIMING_PREFIX="T011_TIMING=fast "
else
  TIMING_PREFIX=""
fi

if [ "$PEERS" -ge 3 ]; then
  INNER_CMD="cd /work && ${TIMING_PREFIX}ruby tasks/t011/bin/peer.rb"
else
  INNER_CMD="cd /work && ${TIMING_PREFIX}ruby tasks/t011/bin/peer.rb orchestrate"
fi

echo "[t011] peers=$PEERS seconds=$SECONDS timing=$TIMING"
exec python3 .lab/lab.py --peers "$PEERS" --seconds "$SECONDS" -- bash -lc "$INNER_CMD"
