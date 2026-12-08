#!/usr/bin/env bash
# One-command entry point for the SS-261208-W11 audit snapshot acceptance.
set -euo pipefail
cd "$(dirname "$0")/.."

PY=".venv/bin/python"
if [ ! -x "$PY" ]; then
  PY="$(command -v python3)"
fi

SCALE="${1:-full}"
shift || true
exec "$PY" verify/audit_acceptance.py --scale "$SCALE" "$@"
