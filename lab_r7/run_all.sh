#!/usr/bin/env bash
# SS-261208-R07 canonical entry point for the Linux feedback lab.
# Runs the cutover drill under strace (the scenario self-wraps when needed),
# then summarizes the strace thread/I-O evidence.
#
# Invoke from the repository root on the host:
#   python3 .feedback/lab.py --seconds 240 -- bash lab_r7/run_all.sh
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

export GEVENT_THREADPOOL_IDLE_TASK_TIMEOUT="${R7_IDLE_TIMEOUT:-1.5}"
export PYTHONUNBUFFERED=1

ART_DIR="$REPO_ROOT/artifacts-r7/r7"
mkdir -p "$ART_DIR"

echo "== R7 run_all: repo=$REPO_ROOT python=$(command -v python3) =="
python3 lab_r7/scenario.py "$@"
SCENARIO_RC=$?
echo "== scenario exit code: $SCENARIO_RC =="

python3 lab_r7/analyze_strace.py --log "$ART_DIR/strace.log"
ANALYZER_RC=$?
echo "== analyzer exit code: $ANALYZER_RC =="

echo "== artifacts =="
ls -la "$ART_DIR" || true
if [ -f "$ART_DIR/verdict.txt" ]; then
  echo "----- verdict.txt -----"
  cat "$ART_DIR/verdict.txt"
fi
exit "$SCENARIO_RC"
