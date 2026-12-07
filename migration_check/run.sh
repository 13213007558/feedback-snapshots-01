#!/usr/bin/env sh
# 离线核对原型便捷入口：等价于 ruby migration_check.rb run "$@"
set -e
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ruby "$SCRIPT_DIR/migration_check.rb" run "$@"
