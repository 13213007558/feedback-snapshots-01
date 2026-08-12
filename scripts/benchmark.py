#!/usr/bin/env python3
"""In-process benchmark against the real LSMTree engine (no network layer
here -- this is an embedded storage engine, not a server). Measures three
things:

  1. Sequential PUT latency: WAL append + fsync + skip-list insert, one at
     a time -- this project's actual unit of write work.
  2. Bulk PUT throughput: sustained writes with realistic auto-flush/
     auto-compaction behavior enabled.
  3. Read amplification: GET latency as the number of on-disk SSTables
     grows (each extra table is one more bloom-filter check and, for a
     genuine hit, one more file to search), then the same measurement
     again immediately after a single compaction collapses everything
     back to one table. This is the number that makes "why compact"
     concrete instead of hand-wavy.

    python3 scripts/benchmark.py --sequential-ops 2000 --sstable-levels 1 5 10 15 20
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lsm.engine import LSMTree

ROOT = Path(__file__).resolve().parents[1]


def percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    idx = min(len(s) - 1, int(p * len(s)))
    return s[idx]


def sequential_put_benchmark(directory: Path, n_ops: int) -> dict:
    db = LSMTree(directory)
    latencies_us = []
    for i in range(n_ops):
        key = f"seq-{i:08d}".encode()
        value = f"value-{i}".encode()
        t0 = time.perf_counter()
        db.put(key, value)
        latencies_us.append((time.perf_counter() - t0) * 1_000_000.0)
    db.close()
    return {
        "n_ops": n_ops,
        "mean_us": sum(latencies_us) / len(latencies_us),
        "p50_us": percentile(latencies_us, 0.50),
        "p95_us": percentile(latencies_us, 0.95),
        "p99_us": percentile(latencies_us, 0.99),
        "max_us": max(latencies_us),
        "raw_us": latencies_us,
    }


def bulk_put_throughput_benchmark(directory: Path, n_ops: int) -> dict:
    db = LSMTree(directory, memtable_max_bytes=1 << 16)  # small enough to exercise real flush/compaction
    started = time.perf_counter()
    for i in range(n_ops):
        db.put(f"bulk-{i:08d}".encode(), f"value-{i}".encode())
    db.flush()
    elapsed = time.perf_counter() - started
    n_sstables = len(db.manifest.sstables)
    db.close()
    return {
        "n_ops": n_ops,
        "elapsed_s": elapsed,
        "ops_per_second": n_ops / elapsed,
        "final_sstable_count": n_sstables,
    }


def _timed_get(db: LSMTree, key: bytes, repeats: int) -> float:
    """Mean GET latency in microseconds over ``repeats`` calls."""
    started = time.perf_counter()
    for _ in range(repeats):
        try:
            db.get(key)
        except KeyError:
            pass
    return (time.perf_counter() - started) * 1_000_000.0 / repeats


def read_amplification_benchmark(
    directory: Path, sstable_levels: list[int], keys_per_table: int, repeats: int
) -> dict:
    db = LSMTree(directory, memtable_max_bytes=1 << 30, compaction_threshold=1_000_000)
    oldest_key = b"table-0000-key-0000"
    missing_key = b"this-key-was-never-written"

    results = {"sstable_counts": [], "hit_latency_us": [], "miss_latency_us": []}
    tables_built = 0
    for target in sstable_levels:
        while tables_built < target:
            for j in range(keys_per_table):
                db.put(f"table-{tables_built:04d}-key-{j:04d}".encode(), b"v")
            db.flush()
            tables_built += 1
        assert len(db.manifest.sstables) == tables_built
        results["sstable_counts"].append(tables_built)
        results["hit_latency_us"].append(_timed_get(db, oldest_key, repeats))
        results["miss_latency_us"].append(_timed_get(db, missing_key, repeats))

    db.compact()
    after = {
        "num_tables": len(db.manifest.sstables),
        "hit_latency_us": _timed_get(db, oldest_key, repeats),
        "miss_latency_us": _timed_get(db, missing_key, repeats),
    }
    db.close()
    results["after_compaction"] = after
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sequential-ops", type=int, default=2000)
    parser.add_argument("--bulk-ops", type=int, default=20000)
    parser.add_argument("--sstable-levels", type=int, nargs="+", default=[1, 5, 10, 15, 20])
    parser.add_argument("--keys-per-table", type=int, default=300)
    parser.add_argument("--read-repeats", type=int, default=300)
    parser.add_argument("--output", type=Path, default=Path("results/benchmark.json"))
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="lsm-bench-") as tmp:
        print(f"Sequential PUT: {args.sequential_ops} writes, one at a time ...")
        seq = sequential_put_benchmark(Path(tmp) / "seq", args.sequential_ops)
        print(
            f"  mean={seq['mean_us']:.1f}us p50={seq['p50_us']:.1f}us "
            f"p95={seq['p95_us']:.1f}us p99={seq['p99_us']:.1f}us max={seq['max_us']:.1f}us"
        )

        print(f"Bulk PUT throughput: {args.bulk_ops} writes with auto-flush enabled ...")
        bulk = bulk_put_throughput_benchmark(Path(tmp) / "bulk", args.bulk_ops)
        print(f"  {bulk['ops_per_second']:.0f} ops/s ({bulk['final_sstable_count']} sstables at the end)")

        print(f"Read amplification: GET latency at {args.sstable_levels} SSTables, then after compaction ...")
        amp = read_amplification_benchmark(
            Path(tmp) / "amp", args.sstable_levels, args.keys_per_table, args.read_repeats
        )
        for count, hit, miss in zip(amp["sstable_counts"], amp["hit_latency_us"], amp["miss_latency_us"]):
            print(f"  {count:>3} sstables: hit={hit:6.1f}us miss={miss:6.1f}us")
        after = amp["after_compaction"]
        print(
            f"  after compaction ({after['num_tables']} table): "
            f"hit={after['hit_latency_us']:.1f}us miss={after['miss_latency_us']:.1f}us"
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w") as f:
        json.dump({"sequential_put": seq, "bulk_put": bulk, "read_amplification": amp}, f, indent=2)
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
