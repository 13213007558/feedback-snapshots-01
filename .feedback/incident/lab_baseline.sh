#!/bin/sh
# Run the acceptance harness against the pristine upstream Loguru tree
# exported under .feedback/incident/.baseline (pinned upstream 28349be).
export PYTHONPATH=/work/.feedback/incident/.baseline:/work
exec python3 /work/.feedback/incident/duty_incident.py \
  --tag lab-baseline --normal 120 --errors 240 --depth 160 --workers 8 \
  --no-require-gates "$@"
