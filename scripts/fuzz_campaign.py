#!/usr/bin/env python3
"""The verification campaign the README's fuzz numbers come from: N
randomized trials, each a sequence of puts/deletes/gets/explicit
flushes/compactions/simulated-crash-restarts against a real on-disk
LSMTree, continuously checked against a plain-dict reference model.
tests/test_fuzz.py runs 50 of these (parametrized, for fast CI); this
script runs a larger campaign and reports aggregate statistics, mirroring
raft-kv-store's chaos_campaign.py.

Unlike raft's simulated-network chaos campaign, every trial here does
real file I/O with real fsyncs (that's the whole point -- it's exercising
actual crash-recovery code paths against actual files), so it is
meaningfully slower per-trial. Numbers are reported honestly as measured.

    python3 scripts/fuzz_campaign.py --trials 500 --ops-per-trial 150
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lsm.engine import LSMTree

KEYSPACE_SIZE = 30


def _assert_absent(db: LSMTree, key: bytes, context: str) -> None:
    try:
        db.get(key)
    except KeyError:
        return
    raise AssertionError(f"expected KeyError for {key!r} ({context})")


def run_trial(directory: Path, seed: int, num_ops: int) -> dict:
    rng = random.Random(seed)
    reference: dict[bytes, bytes] = {}
    keyspace = [f"key-{i:03d}".encode() for i in range(KEYSPACE_SIZE)]
    memtable_max_bytes = rng.choice([80, 300, 1000])
    compaction_threshold = rng.choice([2, 3, 4])

    db = LSMTree(directory, memtable_max_bytes=memtable_max_bytes, compaction_threshold=compaction_threshold)
    restarts = flushes = compactions = 0
    error: str | None = None
    try:
        for _ in range(num_ops):
            action = rng.random()
            key = rng.choice(keyspace)

            if action < 0.45:
                value = str(rng.random()).encode()
                reference[key] = value
                db.put(key, value)
            elif action < 0.65:
                reference.pop(key, None)
                db.delete(key)
            elif action < 0.80:
                if key in reference:
                    assert db.get(key) == reference[key], f"stale read for {key!r}"
                else:
                    _assert_absent(db, key, "mid-trial read")
            elif action < 0.90:
                db.flush()
                flushes += 1
            elif action < 0.97:
                db.compact()
                compactions += 1
            else:
                # Simulated crash: no close(), just reopen over the same directory.
                db = LSMTree(
                    directory, memtable_max_bytes=memtable_max_bytes, compaction_threshold=compaction_threshold
                )
                restarts += 1

        for key in keyspace:
            if key in reference:
                assert db.get(key) == reference[key], f"final mismatch for {key!r}"
            else:
                _assert_absent(db, key, "final check")
        scanned = dict(db.scan())
        assert scanned == reference, "scan() disagreed with reference dict"
    except AssertionError as exc:
        error = str(exc)
    finally:
        db.close()

    return {
        "trial_seed": seed,
        "ok": error is None,
        "error": error,
        "num_ops": num_ops,
        "restarts": restarts,
        "flushes": flushes,
        "compactions": compactions,
        "final_key_count": len(reference),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=500)
    parser.add_argument("--ops-per-trial", type=int, default=150)
    parser.add_argument("--output", type=Path, default=Path("results/fuzz_campaign.json"))
    args = parser.parse_args()

    started = time.time()
    results = []
    violations = 0
    with tempfile.TemporaryDirectory(prefix="lsm-fuzz-") as tmp_root:
        for seed in range(args.trials):
            trial_dir = Path(tmp_root) / f"trial-{seed}"
            trial_dir.mkdir()
            result = run_trial(trial_dir, seed, args.ops_per_trial)
            results.append(result)
            if not result["ok"]:
                violations += 1
            if (seed + 1) % max(1, args.trials // 10) == 0:
                elapsed = time.time() - started
                print(f"{seed + 1}/{args.trials} trials ({elapsed:.1f}s elapsed, {violations} violations so far)")

    elapsed = time.time() - started
    summary = {
        "trials": args.trials,
        "ops_per_trial": args.ops_per_trial,
        "elapsed_s": elapsed,
        "trials_per_second": args.trials / elapsed,
        "violations": violations,
        "total_restarts": sum(r["restarts"] for r in results),
        "total_flushes": sum(r["flushes"] for r in results),
        "total_compactions": sum(r["compactions"] for r in results),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w") as f:
        json.dump({"summary": summary, "trials": results}, f, indent=2)

    print(f"\n{args.trials} trials x {args.ops_per_trial} ops in {elapsed:.1f}s ({summary['trials_per_second']:.1f} trials/s)")
    print(f"Violations: {violations}")
    print(f"Simulated restarts: {summary['total_restarts']}, flushes: {summary['total_flushes']}, compactions: {summary['total_compactions']}")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
