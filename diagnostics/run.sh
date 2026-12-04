#!/bin/sh
# 用仓库自带的 Ruby 3.3 反馈环境运行 SSH 登记诊断。
# 用法: sh diagnostics/run.sh [透传给 ssh_registration_diagnosis.rb 的参数]
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

if [ -x /opt/homebrew/opt/ruby@3.3/bin/ruby ]; then
  PATH="/opt/homebrew/opt/ruby@3.3/bin:$PATH"
  export PATH
fi

# 优先走仓库 .feedback 约定的 bundle 环境（其中以 path 方式引用本仓库 sshkey）。
if [ -f .feedback/ruby-env.sh ]; then
  exec sh .feedback/ruby-env.sh ruby -Ilib diagnostics/ssh_registration_diagnosis.rb "$@"
fi

exec ruby -Ilib diagnostics/ssh_registration_diagnosis.rb "$@"
