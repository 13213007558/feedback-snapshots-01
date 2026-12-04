#!/bin/sh
# 本地验收入口：用 .feedback 锁定的 Ruby 3.3 环境运行接管契约验收。
# 默认选择（Rack 3.2.9 -> Rack31）与强制 PROTOCOL_RACK_ADAPTER_VERSION=2
# （Rack2/Generic 血统，经工厂选择 + Rewindable 包装）各跑一遍。
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

echo "################################################################"
echo "# 验收轮次 1/2：默认适配器选择（Rack.release = $(sh .feedback/ruby-env.sh ruby -e 'require "rack"; print Rack::VERSION' 2>/dev/null || echo unknown)）"
echo "################################################################"
sh .feedback/ruby-env.sh ruby -Ilib acceptance/hijack_acceptance.rb

echo
echo "################################################################"
echo "# 验收轮次 2/2：PROTOCOL_RACK_ADAPTER_VERSION=2（Rack2/Generic 契约）"
echo "################################################################"
PROTOCOL_RACK_ADAPTER_VERSION=2 sh .feedback/ruby-env.sh ruby -Ilib acceptance/hijack_acceptance.rb
