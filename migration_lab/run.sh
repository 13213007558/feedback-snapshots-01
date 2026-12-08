#!/usr/bin/env bash
# Run the cross-backend chord migration lab.
# Inside the batch Linux fixture the two Redis endpoints are provided via
# LAB_OLD_HOST/PORT and LAB_NEW_HOST/PORT and this script uses them.
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
if [[ -x ".venv/bin/python" && -z "${LAB_OLD_HOST:-}" ]]; then
  PY=".venv/bin/python"
fi
exec "$PY" -m migration_lab.run "$@"
