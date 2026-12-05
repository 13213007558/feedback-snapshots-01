#!/bin/sh
# 离线复跑入口：优先使用仓库锁定的 Ruby 3.3 + .venv 离线 gems 环境，
# 不存在时回退到系统 ruby（脚本仅依赖 stdlib 与仓库 lib/，redis-client 的
# runtime 依赖 connection_pool 在两种环境中均已可用）。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
MODE=${1:-auto}

cd "$REPO_ROOT"

if [ -f "$REPO_ROOT/.feedback/ruby-env.sh" ]; then
  exec sh "$REPO_ROOT/.feedback/ruby-env.sh" ruby -Ilib \
    "$SCRIPT_DIR/db_attribution_diagnostic.rb" "$MODE"
else
  exec ruby -Ilib "$SCRIPT_DIR/db_attribution_diagnostic.rb" "$MODE"
fi
