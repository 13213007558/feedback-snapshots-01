"""Acceptance tests for SS-261208-W13.

Device index comparator generation migration:

* same comparator name, changed ordering semantics (legacy equivalence-group
  ordering -> canonical bytewise order);
* version detection that separates safely-openable current libraries from
  legacy libraries that must be migrated (cheap reopen path for 100k items);
* strict rejection of the original legacy library before the wrong
  comparator can touch its SST/WAL;
* migration that preserves every acknowledged write (existing SST + WAL,
  concurrent modifications to a few old-order boundary keys, SIGKILL crash
  and torn-WAL recovery);
* real-read boundary reconciliation with no duplicate or missing keys;
* two independent read/write timelines migrated concurrently.

These tests exercise the real Plyvel/LevelDB native backend and real
directories; they are not mock tests.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import plyvel
from plyvel import device_index as di

REPO_ROOT = Path(__file__).resolve().parent.parent
CRASH_WORKER = REPO_ROOT / "scripts" / "w13_crash_worker.py"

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


# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def build_legacy_library(root: Path, *, id_count: int = 24,
                         prefix: bytes = b"") -> dict[bytes, bytes]:
    """Create a generation-1 library with compacted SSTs and WAL tail writes.

    Returns the logical expected map (latest values).
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    ids = [b"%06d" % index for index in range(1, id_count + 1)] + BOUNDARY_IDS
    expected: dict[bytes, bytes] = {}

    db = plyvel.DB(
        str(root), create_if_missing=True,
        comparator=di.legacy_compare, comparator_name=di.COMPARATOR_NAME,
        write_buffer_size=1 << 20,
    )
    try:
        with db.write_batch() as batch:
            for rank, tags in di.LEGACY_CLASS_GROUPS:
                for tag in tags:
                    for index, device_id in enumerate(ids):
                        key = di.device_key(tag, device_id)
                        value = prefix + b"%s-%s-%d" % (tag, device_id, index)
                        batch.put(key, value)
                        expected[key] = value
        # Background-style organization: force SST output in legacy order.
        db.compact_range()

        # A few confirmed boundary writes that stay in the write log.
        for tag, device_id in HOT_KEY_SPECS:
            key = di.device_key(tag, device_id)
            value = prefix + b"wal-tail-%s-%s" % (tag, device_id)
            db.put(key, value, sync=True)
            expected[key] = value
        return expected
    finally:
        db.close()


def reopen_legacy_map(root: Path) -> dict[bytes, bytes]:
    index = di.open_legacy(str(root))
    try:
        return di.collect_key_values(index.db)
    finally:
        index.close()


# ---------------------------------------------------------------------------
# Comparator semantics
# ---------------------------------------------------------------------------


def test_comparators_are_total_and_implement_two_order_generations():
    import functools

    keys = [di.device_key(tag, device_id)
            for tag in CLASS_TAGS
            for device_id in [b"000001", b"000010", b"000024", b"edge-a"]]
    keys += [di.FORMAT_MARKER_KEY, b"\x00meta/other", b"\x02raw-ish"]

    def sorted_with(comparator):
        return sorted(keys, key=functools.cmp_to_key(comparator))

    # Both callbacks order the fixture key space consistently (a strict total
    # order over distinct keys), which LevelDB requires from a comparator.
    for comparator in (di.legacy_compare, di.current_compare):
        ordered = sorted_with(comparator)
        assert len(ordered) == len(set(ordered))
        for index in range(len(ordered) - 1):
            assert comparator(ordered[index], ordered[index + 1]) <= 0
        for left in keys:
            for right in keys:
                sign = comparator(left, right)
                assert (sign == 0) == (left == right)

    # Current generation is plain bytewise order.
    assert sorted(keys) == sorted_with(di.current_compare)

    # Legacy generation packs equivalent classes by group rank: meta first,
    # then rank-0 keys, rank-1 keys, rank-2 keys, then unknown shapes.
    legacy_order = sorted_with(di.legacy_compare)
    ranks = []
    for key in legacy_order:
        parsed = di.parse_device_key(key)
        if key.startswith(di.META_NAMESPACE_PREFIX):
            ranks.append(-1)
        elif parsed is not None:
            ranks.append(di.LEGACY_GROUP_OF[parsed[0]])
        else:
            ranks.append(99)
    assert ranks == sorted(ranks)

    # The semantic change is observable at a cross-group boundary.
    sensor_first = di.device_key(b"sensor", b"000001")
    gw_last = di.device_key(b"gw", b"999999")
    assert di.legacy_compare(sensor_first, gw_last) < 0   # rank 0 before rank 1
    assert di.current_compare(sensor_first, gw_last) > 0  # bytewise: gw < sensor


# ---------------------------------------------------------------------------
# Version detection and rejection
# ---------------------------------------------------------------------------


def test_inspect_format_classifies_current_legacy_and_empty(tmp_path):
    current = di.DeviceIndex.create(str(tmp_path / "current"))
    current.close()
    info = di.inspect_format(tmp_path / "current")
    assert info.state == di.STATE_CURRENT
    assert info.safe_to_open_current
    assert (tmp_path / "current" / di.SIDECAR_NAME).exists()

    legacy = tmp_path / "legacy"
    build_legacy_library(legacy, id_count=6)
    info = di.inspect_format(legacy)
    assert info.state == di.STATE_LEGACY
    assert info.needs_migration
    assert not (legacy / di.SIDECAR_NAME).exists()

    empty = tmp_path / "empty"
    empty.mkdir()
    assert di.inspect_format(empty).state == di.STATE_EMPTY
    assert di.inspect_format(tmp_path / "missing").state == di.STATE_MISSING


def test_strict_gate_rejects_legacy_without_touching_the_database(tmp_path):
    legacy = tmp_path / "legacy"
    expected = build_legacy_library(legacy, id_count=8)
    before = sorted((p.name, p.stat().st_mtime_ns) for p in legacy.iterdir())

    with pytest.raises(di.LegacyFormatError):
        di.DeviceIndex.open(str(legacy))

    # The rejection is a filesystem verdict: no LevelDB open/recovery.
    after = sorted((p.name, p.stat().st_mtime_ns) for p in legacy.iterdir())
    assert before == after

    # The legacy library is still fully readable through its own comparator.
    assert reopen_legacy_map(legacy) == expected


def test_small_wal_only_sample_opens_fine_under_new_order(tmp_path):
    """Narrative phase 0: no old SST yet, WAL replay lands in new memtable."""
    root = tmp_path / "small-wal"
    db = plyvel.DB(
        str(root), create_if_missing=True,
        comparator=di.legacy_compare, comparator_name=di.COMPARATOR_NAME,
    )
    for index in range(5):
        db.put(di.device_key(b"sensor", b"%06d" % index), b"v%d" % index)
    db.put(di.device_key(b"sensor", b"000003"), b"updated", sync=True)
    db.close()
    assert not list(root.glob("*.ldb")) and not list(root.glob("*.sst"))

    upgraded = plyvel.DB(
        str(root), comparator=di.current_compare, comparator_name=di.COMPARATOR_NAME)
    try:
        values = dict(upgraded.iterator())
        assert values[di.device_key(b"sensor", b"000003")] == b"updated"
        assert len(values) == 5
    finally:
        upgraded.close()


# ---------------------------------------------------------------------------
# The reproduced failure mode on a sacrificial copy
# ---------------------------------------------------------------------------


def test_same_name_new_comparator_loses_boundary_keys_after_sst(tmp_path):
    legacy = tmp_path / "legacy-victim-source"
    expected = build_legacy_library(legacy, id_count=40)

    victim = tmp_path / "victim"
    shutil.copytree(legacy, victim)

    # The new deployment opens with the SAME comparator name; LevelDB's
    # name check passes and no error is raised.
    unsafe = plyvel.DB(
        str(victim), create_if_missing=False,
        comparator=di.current_compare, comparator_name=di.COMPARATOR_NAME,
    )
    try:
        scanned = di.collect_key_values(unsafe)
        assert len(scanned) < len(expected) // 2, (len(scanned), len(expected))

        lo = di.device_key(b"sensor", b"000008")
        hi = di.device_key(b"sensor", b"000016")
        rows = list(unsafe.iterator(start=lo, stop=hi))
        read_keys = {key for key, _ in rows}
        expected_window = {
            key for key in expected if lo <= key < hi
            and di.parse_device_key(key)[0] == b"sensor"
        }
        missing = expected_window - read_keys
        assert missing, "characterization: boundary range must lose keys"
    finally:
        unsafe.close()

    # The pristine source (never opened by the new comparator) is intact.
    assert reopen_legacy_map(legacy) == expected


# ---------------------------------------------------------------------------
# Migration correctness and boundary reconciliation
# ---------------------------------------------------------------------------


def test_in_place_migration_verifies_all_reads_and_preserves_backup(tmp_path):
    root = tmp_path / "device-db"
    expected = build_legacy_library(root, id_count=30)

    report = di.migrate_device_index(str(root))
    assert report.ok, report.as_dict()
    assert report.action == "migrated"
    assert report.source_count == len(expected)
    assert report.verified_count == len(expected)
    assert report.source_fingerprint == report.target_fingerprint
    assert all(window.ok for window in report.windows)
    assert report.backup_path and Path(report.backup_path).is_dir()

    # Strict current open works and the format marker is current.
    index = di.DeviceIndex.open(str(root))
    try:
        assert di.marker_is_current(index.format_marker)
        windows = index.verify_complete(expected, sample_ids=BOUNDARY_IDS)
        assert all(window.ok for window in windows)

        # Every boundary key appears exactly once in the relevant range read.
        for label, start, stop in di.device_boundary_windows(BOUNDARY_IDS):
            result = di.check_window(index.db, expected, start, stop, label=label)
            assert result.ok, (label, result.as_dict())
            keys = [key for key, _ in index.iterator(start=start, stop=stop)]
            assert len(keys) == len(set(keys))
    finally:
        index.close()

    # Compaction under the new order and reopen keep the complete map.
    reopened = di.DeviceIndex.open(str(root))
    try:
        reopened.compact_range()
    finally:
        reopened.close()
    again = di.DeviceIndex.open(str(root))
    try:
        assert di.collect_key_values(again.db) == expected
    finally:
        again.close()

    # The original legacy library is retained and still real-reads exactly.
    assert reopen_legacy_map(Path(report.backup_path)) == expected

    # Re-running migration is a safe no-op.
    second = di.migrate_device_index(str(root))
    assert second.action == "already-current" and second.ok


def test_migration_to_separate_destination_keeps_source_untouched(tmp_path):
    source = tmp_path / "timeline-x"
    expected = build_legacy_library(source, id_count=12)
    target = tmp_path / "timeline-x-v2"

    report = di.migrate_device_index(str(source), destination=str(target))
    assert report.ok
    assert di.inspect_format(target).state == di.STATE_CURRENT
    # Source remains legacy and readable.
    assert di.inspect_format(source).state == di.STATE_LEGACY
    assert reopen_legacy_map(source) == expected

    index = di.DeviceIndex.open(str(target))
    try:
        assert di.collect_key_values(index.db) == expected
    finally:
        index.close()


def test_migration_refuses_nonempty_destination(tmp_path):
    source = tmp_path / "src"
    build_legacy_library(source, id_count=4)
    target = tmp_path / "dst"
    target.mkdir()
    (target / "stray").write_text("x", encoding="utf-8")
    with pytest.raises(di.MigrationError):
        di.migrate_device_index(str(source), destination=str(target))
    assert reopen_legacy_map(source)  # source untouched


# ---------------------------------------------------------------------------
# Two independent timelines with concurrent modifications + recovery
# ---------------------------------------------------------------------------


class TimelineRun:
    def __init__(self, root: Path, prefix: bytes):
        self.root = root
        self.prefix = prefix
        self.expected = build_legacy_library(root, id_count=20, prefix=prefix)
        self.confirmed: dict[bytes, bytes] = {}
        self.stop = threading.Event()
        self.writer_errors: list[BaseException] = []

    def writer_loop(self, db: plyvel.DB) -> None:
        counters = {di.device_key(tag, device_id): 0 for tag, device_id in HOT_KEY_SPECS}
        try:
            while not self.stop.is_set():
                for tag, device_id in HOT_KEY_SPECS:
                    key = di.device_key(tag, device_id)
                    counters[key] += 1
                    value = self.prefix + b"concurrent-%d-%d" % (
                        counters[key], int(time.time() * 1000) % 100000)
                    db.put(key, value)
                    self.confirmed[key] = value
                time.sleep(0.001)
        except BaseException as exc:  # pragma: no cover - surfaced via join
            self.writer_errors.append(exc)

    def run_migration(self) -> di.MigrationReport:
        db = di.open_legacy(str(self.root))
        writer = threading.Thread(target=self.writer_loop, args=(db.db,), daemon=True)
        writer.start()
        try:
            report = di.migrate_device_index(
                str(self.root),
                destination=str(self.root.parent / (self.root.name + ".v2")),
                source_db=db.db,
                quiesce=lambda: (self.stop.set(), writer.join(timeout=30)),
                progress=None,
            )
            assert report.ok, report.as_dict()
            return report
        finally:
            self.stop.set()
            writer.join(timeout=30)
            assert not self.writer_errors, self.writer_errors
            db.close()

    def oracle(self) -> dict[bytes, bytes]:
        merged = dict(self.expected)
        merged.update(self.confirmed)
        return merged


def test_two_timelines_concurrent_writes_recovery_and_migration(tmp_path):
    timeline_a = TimelineRun(tmp_path / "timeline-a", prefix=b"A/")
    timeline_b = TimelineRun(tmp_path / "timeline-b", prefix=b"B/")

    with ThreadPoolExecutor(max_workers=2) as pool:
        future_a = pool.submit(timeline_a.run_migration)
        future_b = pool.submit(timeline_b.run_migration)
        report_a = future_a.result(timeout=120)
        report_b = future_b.result(timeout=120)

    # Both timelines carried real concurrent modification traffic.
    assert len(timeline_a.confirmed) == len(HOT_KEY_SPECS)
    assert len(timeline_b.confirmed) == len(HOT_KEY_SPECS)
    assert all(value.startswith(b"A/concurrent-") for value in timeline_a.confirmed.values())
    assert all(value.startswith(b"B/concurrent-") for value in timeline_b.confirmed.values())

    for timeline, report in ((timeline_a, report_a), (timeline_b, report_b)):
        oracle = timeline.oracle()

        # Recovery beat: reopen the ORIGINAL legacy timeline (WAL replay +
        # SST merge) and every acknowledged concurrent write is present.
        recovered = reopen_legacy_map(timeline.root)
        for key, value in timeline.confirmed.items():
            assert recovered[key] == value, (timeline.root.name, key, recovered.get(key))
        assert recovered == oracle

        # Migrated current-order library reads the same confirmed state with
        # exact boundary windows and unique keys.
        migrated_path = Path(report.destination)
        index = di.DeviceIndex.open(str(migrated_path))
        try:
            actual = di.collect_key_values(index.db)
            assert actual == oracle
            windows = index.verify_complete(oracle, sample_ids=BOUNDARY_IDS)
            assert all(window.ok for window in windows)
            all_keys = [key for key, _ in index.iterator()]
            assert len(all_keys) == len(set(all_keys))
            index.compact_range()
        finally:
            index.close()

        reopened = di.DeviceIndex.open(str(migrated_path))
        try:
            assert di.collect_key_values(reopened.db) == oracle
        finally:
            reopened.close()

    # Timeline identity stays independent: no cross-prefix leakage.
    map_a = _open_map(tmp_path / "timeline-a.v2")
    map_b = _open_map(tmp_path / "timeline-b.v2")
    assert any(key.startswith(b"\x01sensor") and value.startswith(b"A/")
               for key, value in map_a.items())
    assert not any(value.startswith(b"B/") for value in map_a.values())
    assert not any(value.startswith(b"A/") for value in map_b.values())


def _open_map(path: Path) -> dict[bytes, bytes]:
    index = di.DeviceIndex.open(str(path))
    try:
        return di.collect_key_values(index.db)
    finally:
        index.close()


# ---------------------------------------------------------------------------
# Process crash and torn WAL recovery
# ---------------------------------------------------------------------------


def test_sigkill_crash_and_torn_wal_then_migration(tmp_path):
    root = tmp_path / "crash-timeline"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(CRASH_WORKER), str(root), "--keys", "50"],
        capture_output=True, text=True, env=env, timeout=90,
    )
    assert proc.returncode == -9, (proc.returncode, proc.stderr[-500:])
    assert "READY" in proc.stdout

    # Inject a torn/garbage tail directly into the surviving WAL before the
    # first recovery open; LevelDB must stop at the bad tail but keep the
    # acknowledged prefix.
    logs = sorted(root.glob("*.log"))
    assert logs
    wal = max(logs, key=lambda path: path.stat().st_mtime_ns)
    with open(wal, "ab") as handle:
        handle.write(b"\x00\x01\x02\x03" + b"torn-half-record" * 4)
        handle.flush()
        os.fsync(handle.fileno())

    recovered = reopen_legacy_map(root)
    assert recovered[di.device_key(b"sensor", b"rec-sync-1")] == b"rec1"
    assert recovered[di.device_key(b"gateway", b"rec-sync-2")] == b"rec2"
    assert recovered[di.device_key(b"sensor", b"rec-async-3")] == b"rec3"
    assert recovered[di.device_key(b"sensor", b"000050")] == b"seed-000050"
    assert len(recovered) == 53

    report = di.migrate_device_index(str(root))
    assert report.ok, report.as_dict()
    index = di.DeviceIndex.open(str(root))
    try:
        migrated = di.collect_key_values(index.db)
        assert migrated[di.device_key(b"sensor", b"rec-sync-1")] == b"rec1"
        assert migrated[di.device_key(b"gateway", b"rec-sync-2")] == b"rec2"
        assert migrated[di.device_key(b"sensor", b"rec-async-3")] == b"rec3"
        assert len(migrated) == 53
    finally:
        index.close()


# ---------------------------------------------------------------------------
# Cutover journal / rollback recovery
# ---------------------------------------------------------------------------


def test_rollback_restores_legacy_backup(tmp_path):
    root = tmp_path / "cutover"
    expected = build_legacy_library(root, id_count=10)
    report = di.migrate_device_index(str(root))
    assert report.ok

    restored_path = di.rollback_migration(str(root))
    assert Path(restored_path) == root
    assert di.inspect_format(root).state == di.STATE_LEGACY
    assert reopen_legacy_map(root) == expected
    # The migrated generation was preserved aside for inspection.
    parent = root.parent
    assert list(parent.glob(root.name + ".failed-migration-*"))


def test_recover_interrupted_source_moved_cutover(tmp_path):
    root = tmp_path / "interrupted"
    expected = build_legacy_library(root, id_count=8)
    parent = root.parent
    base = root.name
    journal = di._journal_path(str(parent), base)

    staging = Path(di.tempfile.mkdtemp(prefix=".%s.migrate-" % base, dir=str(parent)))
    report = di.migrate_database(str(root), str(staging))
    assert report.ok
    backup = parent / (base + ".legacy-backup-interrupted")

    # Simulate the crash window after source->backup rename, before
    # staging->source rename, with the journal left at source-moved.
    os.rename(root, backup)
    di._write_journal(journal, "source-moved", path=str(root),
                      staging=str(staging), backup=str(backup))

    outcome = di.recover_cutover(str(root), action="finish")
    assert outcome["state"] == "done"
    index = di.DeviceIndex.open(str(root))
    try:
        assert di.collect_key_values(index.db) == expected
    finally:
        index.close()


# ---------------------------------------------------------------------------
# 100k compatibility library reopen budget
# ---------------------------------------------------------------------------


def test_100k_current_library_reopen_extra_time_under_300ms(tmp_path):
    root = tmp_path / "compat-100k"
    index = di.DeviceIndex.create(str(root))
    total = 100_000
    batch_size = 4_000
    try:
        for start in range(0, total, batch_size):
            with index.db.write_batch() as batch:
                for number in range(start, min(start + batch_size, total)):
                    batch.put(b"\x01dev%010d" % number,
                              (b"device-record-%010d" % number) * 2)
    finally:
        index.close()

    result = di.benchmark_reopen(str(root), repeats=10, warmup=2)
    print("\n[perf] " + json.dumps(result.as_dict()))
    assert result.within_budget, result.as_dict()
    assert result.extra_median_s <= 0.300

    verified = di.verify_index_path(str(root))
    assert verified["ok"] and verified["key_count"] == total


# ---------------------------------------------------------------------------
# CLI and the standalone acceptance script
# ---------------------------------------------------------------------------


def test_cli_inspect_migrate_verify(tmp_path, capsys):
    root = tmp_path / "cli-db"
    build_legacy_library(root, id_count=6)

    assert di.main(["inspect", str(root)]) == 0
    inspect_out = capsys.readouterr().out
    assert "legacy" in inspect_out

    assert di.main(["migrate", str(root)]) == 0
    migrate_out = capsys.readouterr().out
    assert '"ok": true' in migrate_out

    assert di.main(["verify", str(root)]) == 0
    verify_out = capsys.readouterr().out
    assert '"ok": true' in verify_out


def test_standalone_acceptance_script_passes(tmp_path):
    script = REPO_ROOT / "scripts" / "w13_device_index_acceptance.py"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [sys.executable, str(script), "--root", str(tmp_path / "accept-run")],
        capture_output=True, text=True, env=env, timeout=300,
    )
    print(proc.stdout[-4000:])
    print(proc.stderr[-2000:])
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "ACCEPTANCE PASSED" in proc.stdout
