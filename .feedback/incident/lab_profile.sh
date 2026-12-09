#!/bin/sh
cd /work || exit 1
echo "=== perf record (fixed code, quick load) ==="
perf record -q -F 99 -g -o /tmp/r05-perf.data -- python3 .feedback/incident/duty_incident.py --quick --tag perf-fixed >/tmp/r05-perf-run.log 2>&1
echo "perf record rc=$?"
perf report -i /tmp/r05-perf.data --stdio --no-children --sort=symbol 2>/dev/null | sed -n '1,40p'
echo "=== strace -c -f (fixed code, quick load) ==="
strace -q -c -f -o /tmp/r05-strace.txt python3 .feedback/incident/duty_incident.py --quick --tag strace-fixed >/tmp/r05-strace-run.log 2>&1 || true
sed -n '1,35p' /tmp/r05-strace.txt
echo "=== harness summaries ==="
grep -H "^SUMMARY" /tmp/r05-perf-run.log /tmp/r05-strace-run.log
