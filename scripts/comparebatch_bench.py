#!/usr/bin/env python
"""Benchmark the CompareBatchStore healthy synchronous write path.

Measures per-commit latency for the frozen-view replay commit (one atomic
synchronous LevelDB WriteBatch carrying the view, three related data keys,
their versions and the receipt) and compares throughput against a raw
Plyvel synchronous write batch with the same number of puts.

The acceptance gate is the W09 SLO: healthy write P99 < 45 ms.  The script
exits non-zero when the measured P99 reaches the limit.

Examples:
    .venv/bin/python scripts/comparebatch_bench.py
    .venv/bin/python scripts/comparebatch_bench.py --rounds 500 --warmup 80 \
        --limit-ms 45
"""

import argparse
import os
import shutil
import tempfile
import time

import plyvel

from plyvel import CompareBatchStore, CompareCheck, CompareView

RELATED_KEYS = 3
PAYLOAD = b"x" * 48
PUTS_PER_COMMIT = 1 + RELATED_KEYS * 2 + 1  # view + data/version pairs + receipt


def percentile(values, ratio):
    ordered = sorted(values)
    index = max(0, int(round(ratio * len(ordered))) - 1)
    return ordered[index]


def raw_sync_baseline(database, rounds):
    started = time.perf_counter()
    for index in range(rounds):
        with database.write_batch(sync=True) as batch:
            batch.put(b"bench-view-%06d" % index, b"{}")
            for slot in range(RELATED_KEYS):
                batch.put(b"bench-d-%06d-%d" % (index, slot), PAYLOAD)
                batch.put(b"bench-v-%06d-%d" % (index, slot), b"1")
            batch.put(b"bench-rcpt-%06d" % index, b"{}")
    return time.perf_counter() - started


def prepare_commit_rounds(store, rounds, warmup):
    for index in range(warmup + rounds):
        keys = [("lat-k%d-%06d" % (slot, index)).encode("ascii") for slot in range(RELATED_KEYS)]
        batch_id = ("lat-b-%06d" % index).encode("ascii")
        view = CompareView(
            batch_id,
            [CompareCheck(key, 0) for key in keys],
            [(key, PAYLOAD) for key in keys],
        )
        store.prepare(view)


def measure_commit_latency(store, rounds, warmup):
    latencies = []
    for index in range(warmup, warmup + rounds):
        batch_id = ("lat-b-%06d" % index).encode("ascii")
        started = time.perf_counter()
        result = store.commit(batch_id)
        elapsed = (time.perf_counter() - started) * 1000.0
        if not result.wrote:
            raise RuntimeError("benchmark commit %r was not written" % batch_id)
        latencies.append(elapsed)
    return latencies


def measure_submit_latency(store, rounds, warmup):
    for index in range(warmup):
        key = ("sub-warm-%06d" % index).encode("ascii")
        store.submit(CompareView(
            ("sub-warm-b-%06d" % index).encode("ascii"),
            [CompareCheck(key, 0)], [(key, PAYLOAD)]))
    latencies = []
    for index in range(rounds):
        key = ("sub-key-%06d" % index).encode("ascii")
        view = CompareView(
            ("sub-b-%06d" % index).encode("ascii"),
            [CompareCheck(key, 0)],
            [(key, PAYLOAD)],
        )
        started = time.perf_counter()
        result = store.submit(view)
        latencies.append((time.perf_counter() - started) * 1000.0)
        if not result.wrote:
            raise RuntimeError("benchmark submit %d was not written" % index)
    return latencies


def report(name, latencies_ms, limit_ms):
    p50 = percentile(latencies_ms, 0.50)
    p95 = percentile(latencies_ms, 0.95)
    p99 = percentile(latencies_ms, 0.99)
    maximum = max(latencies_ms)
    print(
        "%-28s n=%4d p50=%6.3f ms p95=%6.3f ms p99=%6.3f ms max=%7.3f ms"
        % (name, len(latencies_ms), p50, p95, p99, maximum)
    )
    return p99


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--warmup", type=int, default=80)
    parser.add_argument("--limit-ms", type=float, default=45.0)
    args = parser.parse_args()

    root = tempfile.mkdtemp(prefix="plyvel-comparebatch-bench-")
    try:
        baseline_db = plyvel.DB(os.path.join(root, "baseline"), create_if_missing=True)
        store_db = plyvel.DB(os.path.join(root, "store"), create_if_missing=True)
        store = CompareBatchStore(store_db, prefix=b"bench")

        prepare_commit_rounds(store, args.rounds, args.warmup)
        latencies = measure_commit_latency(store, args.rounds, args.warmup)
        commit_p99 = report("replay commit (sync)", latencies, args.limit_ms)
        commit_seconds = sum(latencies) / 1000.0

        submit_latencies = measure_submit_latency(store, args.rounds, args.warmup)
        submit_p99 = report("one-shot submit (sync)", submit_latencies, args.limit_ms)

        raw_elapsed = raw_sync_baseline(baseline_db, args.rounds)
        raw_rate = args.rounds / raw_elapsed
        commit_rate = args.rounds / commit_seconds
        print(
            "raw sync batches (%d puts each): %.1f batches/s (%.3f s)"
            % (PUTS_PER_COMMIT, raw_rate, raw_elapsed)
        )
        print(
            "compare commit path:        %.1f batches/s (%.3f s); rate ratio %.1f%%"
            % (commit_rate, commit_seconds, 100.0 * commit_rate / raw_rate)
        )
        baseline_db.close()
        store_db.close()

        worst_p99 = max(commit_p99, submit_p99)
        print("SLO gate: healthy write P99 < %.1f ms -> measured worst P99 = %.3f ms -> %s"
              % (args.limit_ms, worst_p99, "PASS" if worst_p99 < args.limit_ms else "FAIL"))
        if worst_p99 >= args.limit_ms:
            raise SystemExit(1)
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
