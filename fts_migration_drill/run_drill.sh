#!/usr/bin/env bash
# One-command reproducible FTS migration rehearsal + verification.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
PYTHON_BIN="${PYTHON:-$REPO_ROOT/.venv/bin/python}"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3)"
fi
mkdir -p "$SCRIPT_DIR/reports" "$SCRIPT_DIR/work"
cd "$SCRIPT_DIR"
echo "Using Python: $PYTHON_BIN"
"$PYTHON_BIN" -m fts_drill.run_demo "$@"
