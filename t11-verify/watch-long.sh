#!/bin/bash
# Long best-effort watcher: run the T11 scenario through the lab once the
# shared Lima fixture's disk-full condition is cleared. Logs separately so the
# earlier 60-attempt evidence is preserved.
set -u
cd "$(dirname "$0")/.."
OUT=t11-verify/lab-output-long.log
: > "$OUT"
for attempt in $(seq 1 110); do
  echo "=== long attempt $attempt $(date -u +%H:%M:%S) ===" >> "$OUT"
  T11_ROUNDS=12 T11_LOAD_SECONDS=20 \
    python3 .feedback/lab.py --seconds 180 -- env T11_ROUNDS=12 T11_LOAD_SECONDS=20 \
      python t11-verify/scenario.py >> "$OUT" 2>&1
  rc=$?
  echo "lab client rc=$rc" >> "$OUT"
  if grep -q "T11_RESULT" "$OUT"; then
    echo "SCENARIO_RAN" >> "$OUT"
    grep "T11_RESULT" "$OUT" | tail -1 >> "$OUT"
    exit 0
  fi
  if grep -q "no space left on device\|filesystem error" "$OUT"; then
    sleep 30
    continue
  fi
  sleep 15
done
echo "LONG_WATCH_GAVE_UP" >> "$OUT"
exit 1
