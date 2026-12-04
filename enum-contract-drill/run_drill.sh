#!/usr/bin/env bash
# 一键运行 drf-spectacular 枚举契约两版编排核验（9 次真实 SchemaGenerator 生成 + 全部断言 + 证据）。
# 用法: ./enum-contract-drill/run_drill.sh [--evidence-dir DIR]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
  PY_BIN="$PYTHON"
elif [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PY_BIN="$REPO_ROOT/.venv/bin/python"
else
  PY_BIN="$(command -v python3)"
fi

echo "[run_drill] repo root : $REPO_ROOT"
echo "[run_drill] python    : $PY_BIN"
exec "$PY_BIN" "$SCRIPT_DIR/enum_contract_drill.py" run "$@"
