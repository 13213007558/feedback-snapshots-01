#!/usr/bin/env bash
# One-shot Linux-lab acceptance: authoritative bench run + strace correlation run.
set -u
cd /work || exit 2
TS="$(date -u +%Y%m%dT%H%M%SZ)"
EVID="/work/.feedback/evidence/${TS}-lab"
mkdir -p "$EVID"
# Reclaim oversized raw traces from earlier runs in the shared evidence tree.
find /work/.feedback/evidence -maxdepth 2 -type f -name 'strace-trace.log' \
    -size +50M -print -delete 2>/dev/null || true
echo "EVIDENCE_DIR=$EVID"
PY="${PYTHON:-python}"

echo "=== [1/3] authoritative bench scenario (no tracer) ==="
"$PY" .feedback/acceptance/acceptance.py --tag bench --evidence-dir "$EVID" \
    > "$EVID/bench.stdout" 2> "$EVID/bench.stderr"
BENCH_RC=$?
echo "BENCH_RC=$BENCH_RC"
tail -25 "$EVID/bench.stdout"
if [ "$BENCH_RC" -ne 0 ]; then
  echo "--- bench stderr ---"; tail -40 "$EVID/bench.stderr"
fi

echo "=== [2/3] traced scenario under strace -f (futex + marker writes) ==="
strace -f -tt -T -s 1024 \
    -e trace=futex,write \
    -o "$EVID/strace-trace.log" \
    "$PY" .feedback/acceptance/acceptance.py --tag trace --trace-mode \
        --evidence-dir "$EVID" \
    > "$EVID/trace.stdout" 2> "$EVID/trace.stderr"
TRACE_RC=$?
echo "TRACE_RC=$TRACE_RC"
tail -25 "$EVID/trace.stdout"
if [ "$TRACE_RC" -ne 0 ]; then
  echo "--- trace stderr ---"; tail -40 "$EVID/trace.stderr"
fi
ls -la "$EVID/strace-trace.log"

echo "=== [3/3] strace correlation analysis (streaming) ==="
"$PY" .feedback/acceptance/analyze_strace.py \
    "$EVID/strace-trace.log" "$EVID/report-trace.json" \
    "$EVID/strace-correlation.json" \
    > "$EVID/analyze.stdout" 2> "$EVID/analyze.stderr"
AN_RC=$?
echo "ANALYZE_RC=$AN_RC"
cat "$EVID/analyze.stdout"
if [ "$AN_RC" -ne 0 ]; then
  echo "--- analyze stderr ---"; cat "$EVID/analyze.stderr"
fi
echo "=== correlation artifact ==="
cat "$EVID/strace-correlation.json" 2>/dev/null | head -80

echo "=== evidence files ==="
ls -la "$EVID"
echo "EVIDENCE_DIR_FINAL=$EVID"
exit $(( BENCH_RC != 0 ? BENCH_RC : (TRACE_RC != 0 ? TRACE_RC : AN_RC) ))
