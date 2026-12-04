#!/bin/sh
# 握手可选政策的本地验收入口。
# 使用仓库 .feedback 锁定的 Ruby 3.3 与依赖，不绑定 TCP 端口、不访问网络。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

echo "################################################################"
echo "# 握手可选政策验收：两个内存入口的同源意图握手"
echo "# Ruby $(sh .feedback/ruby-env.sh ruby -e 'print RUBY_VERSION' 2>/dev/null || echo unknown)"
echo "################################################################"

sh .feedback/ruby-env.sh ruby -Ilib acceptance/handshake_policy_acceptance.rb
