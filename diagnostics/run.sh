#!/bin/sh
# 可复跑入口：用仓库锁定的 Ruby 3.3 + 本地 lib/csv 运行位置诊断。
# 不依赖 bundler/网络：csv gem 本仓库零运行时依赖（strscan 为 Ruby 自带）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(dirname "$SCRIPT_DIR")
DIAG="$SCRIPT_DIR/csv_position_diagnostic.rb"

if [ -x /opt/homebrew/opt/ruby@3.3/bin/ruby ]; then
  RUBY=/opt/homebrew/opt/ruby@3.3/bin/ruby
elif command -v ruby >/dev/null 2>&1; then
  RUBY=ruby
else
  echo "ERROR: ruby not found (task baseline uses Ruby 3.3)" >&2
  exit 2
fi

exec "$RUBY" -I"$REPO_ROOT/lib" "$DIAG" "$@"
