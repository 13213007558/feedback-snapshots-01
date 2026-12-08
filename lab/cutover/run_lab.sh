#!/bin/bash
# Run the cutover pressure harness inside the prepared Linux lab container
# (the same fixture that provides LAB_OLD_HOST/LAB_NEW_HOST and two independent
# Redis instances). From the repository root:
#
#   lab/cutover/run_lab.sh
#
# Tune scale by exporting T15_* variables; they are forwarded into the container.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
seconds="${T15_LAB_SECONDS:-240}"

env_prefix=""
for var in T15_RUN_ID T15_CORRECT_BATCHES T15_BATCH_SIZE T15_MIDDLE_INDEX \
           T15_MIX_SINGLES T15_BASE_ROUNDS T15_BASE_ITEMS T15_BENCH_ROUNDS \
           T15_BENCH_ITEMS T15_HAMMER_SINGLES T15_WORKER_CONCURRENCY \
           T15_DRAIN_TIMEOUT T15_MIN_RATIO; do
  if [ -n "${!var:-}" ]; then
    env_prefix="$env_prefix $var=$(printf '%q' "${!var}")"
  fi
done

remote_cmd="cd /work &&${env_prefix} ruby -I/work/lib /work/lab/cutover/pressure.rb"
cd "$repo"
exec python3 .feedback/lab.py --seconds "$seconds" -- bash -lc "$remote_cmd"
