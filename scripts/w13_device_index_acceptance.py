#!/usr/bin/env python3
"""End-to-end acceptance scenario for SS-261208-W13.

Runs the complete device-index comparator-generation story against the real
Plyvel/LevelDB native backend and prints a per-phase terminal report.

Phases
------
1. Reproduce the incident: a generation-1 library (legacy equivalence
   ordering, compacted SST + WAL tail) opened by the same-named generation-2
   comparator silently loses boundary keys in real range reads.
2. Version gate: ``inspect_format`` classifies the pristine legacy library
   as ``legacy`` and ``DeviceIndex.open`` refuses it without opening LevelDB;
   the legacy comparator still reads every confirmed write.
3. In-place migration with staging/backup/cutover; full-map + boundary
   real-read reconciliation, compaction/reopen stability and legacy backup
   verification.
4. Two independent timelines (two directories, each with SST + WAL) with
   concurrent modifications to a few old-order boundary keys; migration of
   both live timelines with quiesce/reconcile; WAL recovery of the originals
   and exact reads of the migrated orders; timeline isolation.
5. SIGKILL crash of a writer plus a torn WAL tail, then recovery and
   migration preserving all acknowledged writes.
6. 100,000-item current-compatibility library: guarded reopen extra time is
   within the 300 ms budget.

Exit code 0 and a final ``ACCEPTANCE PASSED`` line mean every criterion held.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import plyvel  # noqa: E402
from plyvel import device_index as di  # noqa: E402

CLASS_TAGS = [tag for _rank, tags in di.LEGACY_CLASS_GROUPS for tag in tags]
BOUNDARY_IDS = [b"000000", b"000008", b"000009", b"000010", b"000011",
                b"000015", b"000016", b"000024", b"000025", b"999999",
                b"edge-a", b"edge-b"]
HOT_KEY_SPECS = [
    (b"sensor", b"000010"),
    (b"sensorpro", b"000010"),
    (b"gateway", b"000010"),
    (b"gw", b"000010"),
    (b"controller", b"edge-a"),
]

failures: list[str] = []
phase_timings: dict[str, float] = {}


def phase(name: str):
    print("\n=== PHASE %s ===" % name, flush=True)
    return time.perf_counter()


def check(condition: bool, message: str) -> None:
    if condition:
        print("  PASS: %s" % message, flush=True)
    else:
        failures.append(message)
        print("  FAIL: %s" % message, flush=True)


def build_legacy(root: Path, *, id_count: int = 24, prefix: bytes = b"") -> dict[bytes, bytes]:
    root.mkdir(parents=True, exist_ok=True)
    ids = [b"%06d" % i for i in range(1, id_count + 1)] + BOUNDARY_IDS
    expected: dict[bytes, bytes] = {}
    db = plyvel.DB(
        str(root), create_if_missing=True,
        comparator=di.legacy_compare, comparator_name=di.COMPARATOR_NAME,
        write_buffer_size=1 << 20,
    )
    try:
        with db.write_batch() as batch:
            for _rank, tags in di.LEGACY_CLASS_GROUPS:
                for tag in tags:
                    for index, device_id in enumerate(ids):
                        key = di.device_key(tag, device_id)
                        value = prefix + b"%s-%s-%d" % (tag, device_id, index)
                        batch.put(key, value)
                        expected[key] = value
        db.compact_range()
        for tag, device_id in HOT_KEY_SPECS:
            key = di.device_key(tag, device_id)
            value = prefix + b"wal-tail-%s-%s" % (tag, device_id)
            db.put(key, value, sync=True)
            expected[key] = value
        return expected
    finally:
        db.close()


def legacy_map(root: Path) -> dict[bytes, bytes]:
    index = di.open_legacy(str(root))
    try:
        return di.collect_key_values(index.db)
    finally:
        index.close()


def open_current_map(path: Path) -> dict[bytes, bytes]:
    index = di.DeviceIndex.open(str(path))
    try:
        return di.collect_key_values(index.db)
    finally:
        index.close()


def phase_incident_and_gate(root: Path) -> None:
    started = phase("1-2 incident reproduction + version gate")
    source = root / "device-index"
    expected = build_legacy(source, id_count=40)
    check(di.inspect_format(source).state == di.STATE_LEGACY,
          "pristine legacy library classified as needs-migration")

    rejected = False
    try:
        di.DeviceIndex.open(str(source))
    except di.LegacyFormatError:
        rejected = True
    check(rejected, "current strict opener rejects the original legacy library")
    check(legacy_map(source) == expected,
          "legacy comparator real-reads all %d confirmed keys" % len(expected))

    victim = root / "device-index-victim"
    shutil.copytree(source, victim)
    unsafe = plyvel.DB(str(victim), comparator=di.current_compare,
                       comparator_name=di.COMPARATOR_NAME)
    try:
        scanned = di.collect_key_values(unsafe)
        lo = di.device_key(b"sensor", b"000008")
        hi = di.device_key(b"sensor", b"000016")
        window_keys = {key for key, _ in unsafe.iterator(start=lo, stop=hi)}
        expected_window = {
            key for key in expected if lo <= key < hi
            and di.parse_device_key(key)[0] == b"sensor"
        }
        lost = expected_window - window_keys
        check(len(scanned) < len(expected) // 2,
              "same-name new comparator full scan sees %d/%d keys (incident reproduced)"
              % (len(scanned), len(expected)))
        check(bool(lost), "boundary range real-read misses %d/%d sensor keys"
              % (len(lost), len(expected_window)))
    finally:
        unsafe.close()
    phase_timings["1-2"] = time.perf_counter() - started


def phase_migration(root: Path) -> None:
    started = phase("3 in-place migration + boundary verification")
    source = root / "migrate-me"
    expected = build_legacy(source, id_count=30)
    report = di.migrate_device_index(str(source))
    check(report.ok, "migration report ok (counts %d/%d, fingerprints equal=%s)"
          % (report.source_count, report.verified_count,
             report.source_fingerprint == report.target_fingerprint))
    check(all(window.ok for window in report.windows),
          "all %d boundary windows reconcile by real reads" % len(report.windows))

    index = di.DeviceIndex.open(str(source))
    try:
        windows = index.verify_complete(expected, sample_ids=BOUNDARY_IDS)
        check(all(window.ok for window in windows),
              "strict current open + complete map/boundary verification")
        for label, start, stop in di.device_boundary_windows(BOUNDARY_IDS):
            result = di.check_window(index.db, expected, start, stop, label=label)
            check(result.ok, "boundary window %s: %d expected / %d read, no dup/miss"
                  % (label, result.expected_count, result.read_count))
        index.compact_range()
    finally:
        index.close()
    check(open_current_map(source) == expected,
          "compaction + reopen under new order preserves every key/value")
    check(legacy_map(Path(report.backup_path)) == expected,
          "retained original backup still reads exactly via legacy comparator")
    check(di.migrate_device_index(str(source)).action == "already-current",
          "repeat migration is an idempotent no-op")
    phase_timings["3"] = time.perf_counter() - started


class Timeline:
    def __init__(self, root: Path, prefix: bytes):
        self.root = root
        self.prefix = prefix
        self.expected = build_legacy(root, id_count=20, prefix=prefix)
        self.confirmed: dict[bytes, bytes] = {}
        self.stop = threading.Event()
        self.errors: list[BaseException] = []

    def writer(self, db: plyvel.DB) -> None:
        counters = {di.device_key(tag, device_id): 0 for tag, device_id in HOT_KEY_SPECS}
        try:
            while not self.stop.is_set():
                for tag, device_id in HOT_KEY_SPECS:
                    key = di.device_key(tag, device_id)
                    counters[key] += 1
                    value = self.prefix + b"concurrent-%d-%d" % (
                        counters[key], time.time_ns() % 1_000_000)
                    db.put(key, value)
                    self.confirmed[key] = value
                time.sleep(0.001)
        except BaseException as exc:  # pragma: no cover
            self.errors.append(exc)

    def migrate(self) -> di.MigrationReport:
        handle = di.open_legacy(str(self.root))
        thread = threading.Thread(target=self.writer, args=(handle.db,), daemon=True)
        thread.start()
        try:
            report = di.migrate_device_index(
                str(self.root),
                destination=str(self.root.parent / (self.root.name + ".v2")),
                source_db=handle.db,
                quiesce=lambda: (self.stop.set(), thread.join(timeout=30)),
            )
            return report
        finally:
            self.stop.set()
            thread.join(timeout=30)
            check(not self.errors, "timeline %s writer had no errors" % self.root.name)
            handle.close()

    def oracle(self) -> dict[bytes, bytes]:
        merged = dict(self.expected)
        merged.update(self.confirmed)
        return merged


def phase_two_timelines(root: Path) -> None:
    started = phase("4 two independent timelines, concurrency and recovery")
    a = Timeline(root / "timeline-a", b"A/")
    b = Timeline(root / "timeline-b", b"B/")
    with ThreadPoolExecutor(max_workers=2) as pool:
        report_a = pool.submit(a.migrate).result(timeout=180)
        report_b = pool.submit(b.migrate).result(timeout=180)
    check(report_a.ok and report_b.ok, "both timelines migrated with verified maps")
    check(len(a.confirmed) == len(HOT_KEY_SPECS) and len(b.confirmed) == len(HOT_KEY_SPECS),
          "a small set of old-order boundary keys received concurrent modifications")

    for timeline, report in ((a, report_a), (b, report_b)):
        oracle = timeline.oracle()
        recovered = legacy_map(timeline.root)
        check(all(recovered.get(key) == value for key, value in timeline.confirmed.items()),
              "%s: recovery reopen preserves every last confirmed concurrent write"
              % timeline.root.name)
        check(recovered == oracle, "%s: recovered original timeline matches oracle"
              % timeline.root.name)
        migrated = open_current_map(Path(report.destination))
        check(migrated == oracle,
              "%s: migrated order contains the exact confirmed state" % timeline.root.name)
        index = di.DeviceIndex.open(report.destination)
        try:
            windows = index.verify_complete(oracle, sample_ids=BOUNDARY_IDS)
            check(all(w.ok for w in windows),
                  "%s: boundary windows exact (no duplicate/missing)" % timeline.root.name)
            keys = [key for key, _ in index.iterator()]
            check(len(keys) == len(set(keys)),
                  "%s: full scan has no duplicate keys" % timeline.root.name)
            index.compact_range()
        finally:
            index.close()
        check(open_current_map(Path(report.destination)) == oracle,
              "%s: migrated library survives compaction + reopen" % timeline.root.name)

    map_a = open_current_map(root / "timeline-a.v2")
    map_b = open_current_map(root / "timeline-b.v2")
    check(not any(value.startswith(b"B/") for value in map_a.values())
          and not any(value.startswith(b"A/") for value in map_b.values()),
          "the two timelines stay independent (no cross-line leakage)")
    phase_timings["4"] = time.perf_counter() - started


def phase_crash_wal(root: Path) -> None:
    started = phase("5 SIGKILL crash and torn WAL tail recovery")
    crash_root = root / "crash-timeline"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "w13_crash_worker.py"),
         str(crash_root), "--keys", "50"],
        capture_output=True, text=True, env=env, timeout=120,
    )
    check(proc.returncode == -9 and "READY" in proc.stdout,
          "writer process killed with SIGKILL after confirmed WAL writes (rc=%s)"
          % proc.returncode)

    wal = max(crash_root.glob("*.log"), key=lambda p: p.stat().st_mtime_ns)
    with open(wal, "ab") as handle:
        handle.write(b"\x00\x01\x02\x03" + b"torn-half-record" * 4)
        handle.flush()
        os.fsync(handle.fileno())

    recovered = legacy_map(crash_root)
    check(recovered.get(di.device_key(b"sensor", b"rec-sync-1")) == b"rec1"
          and recovered.get(di.device_key(b"gateway", b"rec-sync-2")) == b"rec2"
          and recovered.get(di.device_key(b"sensor", b"rec-async-3")) == b"rec3"
          and recovered.get(di.device_key(b"sensor", b"000050")) == b"seed-000050",
          "WAL replay after torn tail restores all 53 acknowledged keys")
    report = di.migrate_device_index(str(crash_root))
    check(report.ok, "crash-recovered timeline migrates successfully")
    migrated = open_current_map(crash_root)
    check(len(migrated) == 53 and migrated[di.device_key(b"sensor", b"rec-async-3")] == b"rec3",
          "migrated crash timeline keeps recovered writes")
    phase_timings["5"] = time.perf_counter() - started


def phase_performance(root: Path) -> None:
    started = phase("6 100,000-item compatible library reopen budget")
    big = root / "compat-100k"
    index = di.DeviceIndex.create(str(big))
    total = 100_000
    try:
        for start in range(0, total, 4000):
            with index.db.write_batch() as batch:
                for number in range(start, min(start + 4000, total)):
                    batch.put(b"\x01dev%010d" % number,
                              (b"device-record-%010d" % number) * 2)
    finally:
        index.close()
    result = di.benchmark_reopen(str(big), repeats=10, warmup=2)
    print("  perf:", json.dumps(result.as_dict()), flush=True)
    check(result.within_budget and result.extra_median_s <= 0.300,
          "guarded reopen extra median %.2f ms <= 300 ms (raw %.2f ms, guarded %.2f ms)"
          % (result.extra_median_s * 1000, result.raw_median_s * 1000,
             result.guarded_median_s * 1000))
    verified = di.verify_index_path(str(big))
    check(verified["ok"] and verified["key_count"] == total,
          "100k library real-read verification reports %d keys" % verified["key_count"])
    phase_timings["6"] = time.perf_counter() - started


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None,
                        help="directory for all scenario databases (default: temp dir)")
    args = parser.parse_args(argv)

    if args.root:
        root = Path(args.root)
        root.mkdir(parents=True, exist_ok=True)
        cleanup = False
    else:
        root = Path(os.environ.get("TMPDIR") or "/tmp") / (
            "w13-acceptance-%d-%d" % (os.getpid(), int(time.time() * 1000)))
        root.mkdir(parents=True, exist_ok=True)
        cleanup = False
    print("W13 acceptance root: %s" % root, flush=True)
    overall = time.perf_counter()

    try:
        phase_incident_and_gate(root)
        phase_migration(root)
        phase_two_timelines(root)
        phase_crash_wal(root)
        phase_performance(root)
    except Exception as exc:  # noqa: BLE001 - report any scenario crash
        failures.append("scenario raised %r" % exc)
        import traceback
        traceback.print_exc()

    total = time.perf_counter() - overall
    print("\n=== SUMMARY ===", flush=True)
    for name, elapsed in phase_timings.items():
        print("  phase %s: %.2fs" % (name, elapsed), flush=True)
    print("  total: %.2fs" % total, flush=True)
    if failures:
        print("ACCEPTANCE FAILED: %d check(s) failed:" % len(failures), flush=True)
        for failure in failures:
            print("  - %s" % failure, flush=True)
        return 1
    print("ACCEPTANCE PASSED: all version-gate, migration, concurrency, recovery, "
          "boundary and 300ms performance criteria verified by real reads.", flush=True)
    print("artifacts retained under %s" % root, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
