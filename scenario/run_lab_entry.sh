#!/usr/bin/env bash
# Run the metrics-switch acceptance driver in the Linux lab.
# Usage: bash scenario/run_lab_entry.sh [inproc|cli] [extra driver args...]
# Ensures the rebuilt native extension (if present in /work/target) overlays the
# entrypoint shadow package before importing granian.
set -euo pipefail
MODE="${1:-inproc}"; shift || true
PY="${PYO3_PYTHON:-/opt/feedback-venv/bin/python3}"
TAG="$("$PY" -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
if [ -f /work/target/debug/lib_granian.so ] && [ -d /tmp/lab-import/granian ]; then
  cp -f /work/target/debug/lib_granian.so "/tmp/lab-import/granian/_granian${TAG}"
  echo "run_lab_entry: overlay rebuilt extension _granian${TAG}"
fi
cd /work
exec "$PY" scenario/metrics_switch.py "$MODE" "$@"
