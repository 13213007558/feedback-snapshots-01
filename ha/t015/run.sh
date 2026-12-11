#!/usr/bin/env bash
# One-command T015 drill entrypoint inside the lab client container.
set -uo pipefail
cd /work
echo "== contract tests =="
ruby -I/work/lib ha/t015/version_contract_test.rb
contract_code=$?
echo "contract exit=$contract_code"
echo "== end-to-end drill =="
ruby -I/work/lib ha/t015/drill.rb
drill_code=$?
echo "drill exit=$drill_code"
if [ "$contract_code" -ne 0 ] || [ "$drill_code" -ne 0 ]; then
  exit 1
fi
