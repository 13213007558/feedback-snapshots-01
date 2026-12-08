#!/usr/bin/env bash
# One-command acceptance for the MessagePack short-write object-boundary task.
#   bash scripts/acceptance.sh
# Runs: standalone criterion runner -> RSpec suite -> 32 MiB RSS budget.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "################################################################"
echo "# 1/3 standalone acceptance runner (double + real pipe + memory)"
echo "################################################################"
bash .feedback/ruby-env.sh scripts/verify_record_stream.rb

echo "################################################################"
echo "# 2/3 RSpec suite (spec/record_stream_spec.rb)"
echo "################################################################"
bash .feedback/ruby-env.sh .venv/gems/bin/rspec spec/record_stream_spec.rb --format progress

echo "################################################################"
echo "# 3/3 32 MiB streaming peak-extra-RSS budget (< 12 MiB)"
echo "################################################################"
python3 scripts/measure_memory_rss.py | grep -E 'MEMORY_RSS_JSON|MEMORY_CHECK mode=transfer'

echo
echo "ALL ACCEPTANCE STEPS PASSED"
