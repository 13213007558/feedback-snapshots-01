#!/usr/bin/env sh
# Acceptance runner for FB-20261209-SS-R09: label-traffic memory plateau.
#
# Runs the in-process rollover scenario (32 devices, overlapping slow scrape,
# same-name cutover with count continuity, churn storm, 3 s RSS convergence
# below 12 MiB, healthy update/registration P99 below 5 ms) and the fast
# contract tests.  The RSS threshold is enforced automatically on Linux (the
# grading fixture); on macOS the harness reports the curve without failing on
# platform allocator behaviour.  Extra arguments are forwarded to the
# harness, e.g. `--strict-rss` or `--churn-waves 40`.
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$HERE/../.." && pwd)
PYTHON=${PYTHON:-python3}
RESULTS_DIR=${RESULTS_DIR:-"$HERE/results"}
mkdir -p "$RESULTS_DIR"
STAMP=$(date +%Y%m%d-%H%M%S)
JSON_OUT="$RESULTS_DIR/acceptance-r09-$STAMP.json"

export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

echo "== R09 acceptance harness (python: $PYTHON) =="
"$PYTHON" "$HERE/acceptance_r09.py" --json-out "$JSON_OUT" "$@"

echo
echo "== fast contract tests (tools/oncall) =="
if "$PYTHON" -c 'import pytest' >/dev/null 2>&1; then
    "$PYTHON" -m pytest "$HERE/test_r09_contract.py" -q
else
    echo "pytest unavailable for $PYTHON; skipping oncall contract tests."
    echo "Library contract suite: $PYTHON -m pytest tests/test_label_lifecycle.py -q"
fi

echo
echo "== standalone RSS convergence probe (${RSS_PROBE_LABELS:-20000} labels) =="
RSS_PROBE_JSON="$RESULTS_DIR/rss-probe-r09-$STAMP.json"
"$PYTHON" "$HERE/rss_probe_r09.py" \
    --labels "${RSS_PROBE_LABELS:-20000}" \
    --json-out "$RSS_PROBE_JSON"

echo
echo "== summary ($JSON_OUT) =="
"$PYTHON" - "$JSON_OUT" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1], encoding='utf-8'))
for name, ok in report['assertions'].items():
    print(('PASS' if ok else 'FAIL'), name)
rss = report.get('rss', {})
print('RSS stable=%.1f MiB recovered_delta=%s MiB convergence=%s s enforced=%s' % (
    rss.get('stable_mib', -1),
    rss.get('recovered_delta_mib'),
    rss.get('convergence_seconds'),
    report.get('rss_enforced'),
))
latency = report.get('latency', {})
print('P99 update=%s ms register=%s ms (limit 5 ms)' % (
    latency.get('update_p99_ms'), latency.get('register_p99_ms')))
print('ASSERTIONS:', 'ALL PASSED' if report['passed'] else 'FAILED')
PY
