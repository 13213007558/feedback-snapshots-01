#!/usr/bin/env sh
# Host-side launcher for the cutover acceptance scenario.
# Usage: sh cutover_lab/run_acceptance.sh [solo|peers]
set -eu
cd "$(dirname "$0")/.."
MODE="${1:-solo}"
PYBIN=/opt/feedback-venv/bin/python
if [ "$MODE" = "peers" ]; then
  exec python3 .feedback/lab.py --peers 3 --seconds 240 -- \
    "$PYBIN" -m cutover_lab.verify --role auto
else
  exec python3 .feedback/lab.py --seconds 240 -- \
    "$PYBIN" -m cutover_lab.verify --mode solo
fi
