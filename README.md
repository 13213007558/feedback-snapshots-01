# lsm-kv-store

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero dependencies](https://img.shields.io/badge/core%20dependencies-zero-brightgreen)
![Tests](https://img.shields.io/badge/tests-100%20passed-brightgreen)
![Fuzz campaign](https://img.shields.io/badge/fuzz%20campaign-2%2C000%20trials%2C%200%20violations-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A from-scratch log-structured merge-tree (LSM-tree) storage engine and
embedded key-value store, in the style of the storage layer inside
LevelDB, RocksDB, and Cassandra. The engine itself has **zero third-party
dependencies** -- only the Python 3.10+ standard library (`heapq`,
`struct`, `zlib`, `hashlib`, `json`) -- and every core data structure
(skip list, bloom filter, SSTable format, write-ahead log) is implemented
from scratch rather than imported. It's validated by 100 tests and a
2,000-trial randomized fuzz campaign against a reference-dict model,
covering ordinary reads/writes, crash recovery, and compaction together
rather than each in isolation.

```bash
pip install -r requirements.txt
pytest -q                                        # 100 tests, ~1s
python3 scripts/crash_demo.py                     # SIGKILLs a real writer process mid-stream, recovers cleanly
python3 scripts/fuzz_campaign.py --trials 2000     # the larger verification campaign
python3 scripts/benchmark.py                       # write latency + read-amplification numbers
```

![Read amplification grows with SSTable count, then compaction resets it](figures/read_amplification.svg)

*Mean GET latency as the number of on-disk SSTables grows from 1 to 20, then immediately after a single compaction collapses them back to one table (★). This is the measured, not asserted, reason compaction exists. Full writeup in [Benchmarks](#benchmarks) below.*

## Why this exists

An LSM-tree turns random writes into sequential ones by never modifying
data in place: writes land in an in-memory structure and an append-only
log, and only get organized into sorted, immutable files later, in the
background. That trade -- fast writes now, in exchange for having to
search multiple files on read and periodically rewrite old data -- is
the central design decision behind most modern write-heavy storage
engines (LevelDB, RocksDB, Cassandra, ScyllaDB, and the storage layer
Raft-based systems like etcd build on top of). This project implements
that trade-off's actual moving parts -- a probabilistic skip-list
memtable, a checksummed write-ahead log, an immutable sorted SSTable
format with a sparse index and a bloom filter, and size-tiered
compaction with correct tombstone garbage collection -- and then proves
each one's specific job is actually being done: that a torn write during
a real `SIGKILL` recovers cleanly, and that read latency visibly grows
with SSTable count and visibly drops after a compaction, not just that
`get()` happens to return the right answer in a unit test.

## Architecture

```mermaid
flowchart TB
    subgraph WP["Write path"]
        PUT["put(key, value) / delete(key)"]
        WAL["WriteAheadLog\n(append + fsync, crc32-framed)"]
        MT["SkipList memtable\n(ordered, in-memory)"]
        PUT --> WAL --> MT
    end

    subgraph FL["Flush (memtable full)"]
        SST["write_sstable()\ndata block + sparse index + bloom filter"]
        MF["Manifest.save()\natomic: tmp file + fsync + os.replace"]
        MT -.->|memtable_max_bytes exceeded| SST --> MF
    end

    subgraph CP["Compaction (too many SSTables)"]
        CMP["compact_all()\nk-way merge, newest wins,\ntombstones dropped"]
        MF -.->|len(sstables) >= threshold| CMP --> SST
    end

    subgraph RP["Read path"]
        GET["get(key)"]
        BLOOM["per-SSTable bloom filter\n(newest to oldest)"]
        IDX["sparse index\n(binary search to a block)"]
        SCAN["linear scan within the block"]
        GET --> MT
        MT -.->|miss| BLOOM --> IDX --> SCAN
    end
```

`LSMTree` (in `lsm/engine.py`) is the only stateful coordinator; every
other module is either a pure data structure (`skiplist.py`,
`bloom.py`) or operates on immutable files (`sstable.py`,
`compaction.py`). `manifest.py` is the pivot that makes flush and
compaction crash-safe -- see "Crash safety" below.

## The on-disk SSTable format

Each SSTable is one immutable file, written once and never modified:

```
[data block]   sorted (key, value-or-tombstone) entries, back to back
[index block]  sparse index: one (key, offset) pair every 16 entries,
               plus always the first and last entry
[bloom block]  a serialized bloom filter covering every key in the file
[footer]       fixed-size pointers to the index and bloom blocks
```

A `get()` never scans a whole file. It checks the bloom filter first
(most negative lookups stop there), then binary-searches the sparse
index to find which ~16-entry block the key could be in, then linearly
scans just that block. The bloom filter is sized from the standard
`m = -(n·ln p)/(ln 2)²` formula for a 1% target false-positive rate, and
uses the Kirsch-Mitzenmacher trick (two 64-bit hashes from one
`blake2b` digest, combined as `h1 + i·h2`) instead of running `k`
separate hash functions.

## Crash safety

Every write is durable the moment `put()`/`delete()` returns: the
change is appended to the write-ahead log and `fsync`'d *before* it
touches the in-memory memtable. Flush and compaction both follow the
same rule everywhere they touch disk:

1. Write the new file (SSTable, or an updated manifest) to a `.tmp` path.
2. `fsync` it.
3. `os.replace()` it into place -- atomic on POSIX, so a reader can never
   observe a half-written file.
4. Only *after* the manifest durably points at the new state, delete
   whatever it superseded (an old WAL segment, or SSTables that were
   just compacted away).

If the process dies at any point, the on-disk manifest still describes
the last known-good state, and startup replays whichever WAL segment it
names to rebuild the memtable exactly as it was. `scripts/crash_demo.py`
demonstrates this against a *real* crash, not a simulated one: it spawns
a separate process that writes keys sequentially and prints each index
right after it durably commits, `SIGKILL`s that process mid-stream with
no graceful shutdown, then opens a brand-new `LSMTree` over the same
directory:

```
Worker committed key #500 -- sending SIGKILL now (no graceful shutdown).
Reopening ... as a fresh process would after a restart ...
Recovered 503 keys: key-000000 .. key-000502, contiguous, zero gaps.
Confirmed: nothing beyond the recovered prefix exists. No corruption, no data loss beyond the kill point.
```

(The count lands a little past 500 because the kill signal takes a few
writes to actually arrive -- exactly what you'd expect, and the point is
that it's still a clean, gap-free prefix.) `tests/test_crash_recovery.py`
additionally covers a torn WAL write directly: truncating the log file
mid-record and confirming the complete record before it survives while
the incomplete one is silently and safely dropped, via the checksum
described below.

## Compaction and tombstone garbage collection

Compaction policy here is deliberately simple -- **major compaction
only**: once the number of on-disk SSTables reaches
`COMPACTION_THRESHOLD` (default 4), *all* of them are merged into one
new table via a k-way merge keyed by `(key, recency_rank)`, so the
newest table's version of a duplicated key always wins. Real engines use
leveled or tiered compaction that merges only a subset at a time, to
bound write amplification; always-merging-everything gives up some of
that efficiency in exchange for a property worth having in a project
this size: **tombstone garbage collection becomes trivially correct.** A
delete is recorded as a tombstone (a key mapped to `None`, not an
absence), and a tombstone can only ever be safely discarded once nothing
*older* could still be shadowed by it. If a compaction always includes
*every* existing table, there is by definition nothing older left
outside the merge -- so any tombstone encountered can be dropped
immediately, with no separate "is it safe yet" bookkeeping.
`tests/test_compaction.py::test_compaction_garbage_collects_tombstones_from_disk`
checks this by reading the compacted file directly, not just checking
that `get()` returns `KeyError`.

## Verification campaign

`scripts/fuzz_campaign.py` runs a much larger version of the property
test `tests/test_fuzz.py` parametrizes 50 times for CI speed: each trial
runs a random sequence of puts, deletes, gets, explicit flushes,
explicit compactions, and simulated crash-restarts (opening a fresh
`LSMTree` over the same directory without ever calling `close()`)
against a real on-disk engine, continuously checked against a plain
Python `dict` reference model.

| Metric | Result |
| --- | --- |
| Trials | 2,000 |
| Ops per trial | 150 (300,000 total) |
| Violations | **0** |
| Wall-clock | 34.2 s (58.5 trials/s) |
| Simulated crash-restarts exercised | 8,941 |
| Flushes / compactions exercised | 29,914 / 21,072 |

Unlike a purely in-memory chaos test, every trial here does real file
I/O with real `fsync` calls -- that's the point, it's exercising actual
crash-recovery code paths against actual files -- so it's meaningfully
slower per-trial than a simulated-network test would be. That's reported
honestly rather than optimized away.

## Benchmarks

![Single-write latency histogram](figures/write_latency.svg)

| Measurement | Result |
| --- | --- |
| Sequential PUT latency (2,000 writes, one at a time) | mean 21.2 µs, p50 20.3 µs, p95 25.3 µs, p99 47.1 µs |
| Bulk PUT throughput (20,000 writes, auto-flush enabled) | **33,792 ops/s** |
| GET latency, 1 SSTable | hit 2.9 µs, miss 0.6 µs |
| GET latency, 20 SSTables | hit 6.8 µs, miss 5.5 µs |
| GET latency, immediately after compacting those 20 down to 1 | hit 2.7 µs, miss 0.6 µs |

The read-amplification figure at the top of this README is built from
the last three rows: latency grows close to linearly with SSTable count
(each extra table costs one more bloom-filter check, and for a genuine
hit, one more file to search) and drops straight back down once
compaction collapses everything into a single table -- a real,
reproducible, architecturally-explained curve, not noise.

## Verification (test suite)

```
pytest -q
# 100 passed in ~1s
```

| File | Covers |
| --- | --- |
| `test_bloom.py` | False-positive rate, no false negatives, serialization |
| `test_skiplist.py` | Ordering, overwrites, tombstones, matches a dict under randomized ops |
| `test_wal.py` | Append/replay round trip, truncated-tail and corrupted-checksum tolerance |
| `test_sstable.py` | Multi-block sparse index, bloom pruning, tombstone reads |
| `test_engine.py` | put/get/delete, flush, scan with bounds, memtable-shadows-SSTable ordering |
| `test_crash_recovery.py` | Unflushed and flushed data surviving a restart, orphaned-file sweep, torn WAL writes |
| `test_compaction.py` | Automatic triggering, overlapping-key correctness, tombstone GC, survives a restart |
| `test_fuzz.py` | 50 randomized trials (put/delete/get/flush/compact/restart) vs. a dict reference model |

## Model boundaries

Honest about what this is *not*: it's a single-process embedded engine
with no network layer, no concurrent-writer support (one `LSMTree`
instance per directory, no internal locking), and no leveled compaction
-- the always-major-compaction policy above trades write amplification
for a simpler, more obviously correct tombstone story, which is the
right call for a project this size but not for a system meant to hold
terabytes. It's also worth being direct about one platform quirk in the
crash-safety story: on macOS, `os.fsync()` does not force a full flush
past the drive's write cache the way it does on Linux (Apple's own
`fsync(2)` man page recommends `F_FULLFSYNC` for that guarantee); the
durability argument above is correct for what `fsync()` is documented to
do and is what every measurement here actually exercises, but a
production deployment on macOS specifically would want `F_FULLFSYNC`
where the extra latency is worth it.

## Repository layout

```
lsm/                   the engine (zero third-party dependencies)
  skiplist.py               ordered in-memory memtable
  wal.py                    checksummed, fsync'd write-ahead log
  sstable.py                immutable sorted file: data + sparse index + bloom
  bloom.py                  from-scratch bloom filter
  manifest.py                crash-safe pointer to current on-disk state
  compaction.py              k-way merge + tombstone GC
  engine.py                  LSMTree: put/get/delete/scan/flush/compact
tests/                  100 tests (unit + engine + crash recovery + compaction + fuzz)
scripts/
  benchmark.py               write latency + read-amplification measurements
  fuzz_campaign.py           the 2,000-trial verification campaign above
  crash_demo.py               real SIGKILL crash-recovery demo
  plot_benchmark.py           regenerates the two figures above
results/                    2 JSONs referenced above
figures/                    2 SVGs referenced above
```
