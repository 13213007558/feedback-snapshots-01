#!/bin/sh
# Local acceptance entry for Async::Pool graceful shutdown (FB-20261208-WORK-57427).
# Uses the locked Ruby 3.3 + async environment under .feedback; no test gems needed.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
cd "$ROOT_DIR"

echo "################################################################"
echo "# Async::Pool 停机过程本地验收（停止接单 / 空闲关闭 / 在途归还 / 故障退役）"
echo "# Ruby: $(sh .feedback/ruby-env.sh ruby -v 2>/dev/null | head -1)"
echo "################################################################"

sh .feedback/ruby-env.sh ruby -Ilib acceptance/shutdown_acceptance.rb
