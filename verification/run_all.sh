#!/usr/bin/env bash
# Run the retry-identity verification suite inside the lab.
set -euo pipefail
cd /work

echo "== incident reproduction (baseline shows wrong job) =="
ruby verification/repro_dual.rb | grep -E 'VERIFY_|WRONG'

echo "== dual-store acceptance =="
ruby verification/dual_acceptance.rb | grep -E 'PASS|FAIL'

echo "== unit: identity, replay, bulk =="
ruby verification/retry_identity_test.rb | tail -1

echo "== unit: final outcomes =="
ruby verification/final_state_tests.rb | tail -1

echo "== shared ledger =="
ruby verification/shared_ledger.rb | tail -1

echo "== same intent key across stores =="
ruby verification/same_id_two_stores.rb | tail -1

echo "== interrupted retry =="
ruby verification/interrupted_retry_test.rb | tail -1

echo "== pre-migration compatibility =="
ruby verification/pre_migration_test.rb | tail -1

echo "== ordinary-job P95 =="
ruby verification/p95_check.rb | tail -2
