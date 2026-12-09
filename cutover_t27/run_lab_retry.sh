#!/bin/bash
set -u
cd "$(dirname "$0")/.."
STATUS=cutover_t27/lab_retry_status.log
: > "$STATUS"
for i in $(seq 1 24); do
  log="cutover_t27/lab_retry_${i}.log"
  echo "== attempt $i start $(date '+%H:%M:%S') ==" >> "$STATUS"
  python3 .feedback/lab.py --seconds 220 -- python /work/cutover_t27/drill.py > "$log" 2>&1
  rc=$?
  echo "attempt $i rc=$rc end $(date '+%H:%M:%S')" >> "$STATUS"
  if grep -q "T27 ACCEPTANCE" "$log" || grep -q "core_checks=" "$log"; then
    echo "DRILL_EXECUTED_ATTEMPT=$i" >> "$STATUS"
    exit 0
  fi
  if grep -qi "no space left on device" "$log"; then
    echo "DISK_FULL_RETRY" >> "$STATUS"
    sleep 45
    continue
  fi
  echo "OTHER_ERROR_ATTEMPT=$i" >> "$STATUS"
  tail -30 "$log" >> "$STATUS"
  exit 2
done
echo "EXHAUSTED" >> "$STATUS"
exit 3
