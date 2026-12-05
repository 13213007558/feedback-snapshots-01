#!/bin/sh
# 本地验收入口：用 .feedback 锁定的 Ruby 3.3 + async 环境运行
# 「健康探测 / 业务用途授权分离」契约验收。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

echo "################################################################"
echo "# Async::Pool 用途授权契约验收"
echo "# Ruby: $(sh .feedback/ruby-env.sh ruby -v 2>/dev/null | head -1)"
echo "################################################################"

sh .feedback/ruby-env.sh ruby -Ilib acceptance/purpose_acceptance.rb
