#!/bin/bash
# Retry the T11 scenario through the feedback Linux lab until the fixture
# runtime recovers from its guest disk-full condition and the scenario runs.
set -u
cd "$(dirname "$0")/.."
OUT=t11-verify/lab-output.log
: > "$OUT"
for attempt in $(seq 1 60); do
  echo "=== attempt $attempt $(date -u +%H:%M:%S) ===" | tee -a "$OUT"
  python3 .feedback/lab.py --seconds 220 -- python t11-verify/scenario.py \
      >> "$OUT" 2>&1
  rc=$?
  echo "lab client rc=$rc" | tee -a "$OUT"
  if grep -q "T11_RESULT" "$OUT"; then
    echo "SCENARIO_RAN" | tee -a "$OUT"
    grep "T11_RESULT" "$OUT" | tail -1 | tee -a "$OUT"
    exit 0
  fi
  if grep -q "no space left on device\|filesystem error" "$OUT"; then
    echo "lab runtime still full; waiting 45s" | tee -a "$OUT"
    sleep 45
    continue
  fi
  # Any other failure (e.g. scenario import/setup error) also retry a few times.
  echo "unexpected lab failure; waiting 20s" | tee -a "$OUT"
  tail -5 "$OUT" | tee -a "$OUT"
  sleep 20
done
echo "GAVE_UP" | tee -a "$OUT"
exit 1
