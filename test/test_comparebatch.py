# encoding: UTF-8
"""Tests for frozen compare views and replay-safe conditional batches.

The scenario under test (FB-20261209-SS-W09): two Plyvel index business
lines commit against versions they read; one multi-key batch is interrupted
by compaction and an abnormal exit; its retry must keep using the frozen
compare view from its own transaction rather than fresh values mixed with a
competing line's higher versions.  Conflicting groups write nothing, durable
sync writes survive reopen, retries have exactly one effect, independent
batches keep progressing, and healthy sync writes meet the P99 budget.
"""

import base64
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import plyvel
from plyvel import (
    CompareBatchIdConflict,
    CompareBatchStore,
    CompareCheck,
    CompareConflict,
    CompareView,
    VersionedValue,
)

PREFIX = b"w09"
GROUP = [b"k1", b"k2", b"k3"]
BASE_VALUES = {key: b"base-" + key for key in GROUP}
A_VALUES = {key: b"A-new-" + key for key in GROUP}


@pytest.fixture
def db_dir():
    name = tempfile.mkdtemp(prefix="w09-test-")
    yield name
    shutil.rmtree(name, ignore_errors=True)


@pytest.fixture
def db(db_dir):
    database = plyvel.DB(db_dir, create_if_missing=True)
    try:
        yield database
    finally:
        database.close()


@pytest.fixture
def store(db):
    return CompareBatchStore(db, prefix=PREFIX)


def b64(raw):
    return base64.b64encode(raw).decode("ascii")


def run_child(program, *args, env_extra=None):
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.getcwd() + os.pathsep + environment.get("PYTHONPATH", "")
    if env_extra:
        environment.update(env_extra)
    return subprocess.run(
        [sys.executable, "-c", program, *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=environment,
    )


# A fresh-process reopen retry for one prepared batch.  Prints one
# CHILD_JSON line with the outcome; never touches the frozen view itself.
REPLAY_CHILD = r"""
import base64, json, sys
import plyvel
from plyvel import CompareBatchStore, CompareConflict

path, batch_id = sys.argv[1], sys.argv[2].encode("ascii")

def b64(raw):
    return base64.b64encode(raw).decode("ascii")

db = plyvel.DB(path)
store = CompareBatchStore(db, prefix=b"w09")
try:
    result = store.replay(batch_id)
    outcome = {
        "outcome": "committed",
        "duplicate": result.duplicate,
        "wrote": result.wrote,
        "versions": {b64(key): version for key, version in result.versions.items()},
        "checks": {b64(check.key): check.version for check in result.view.checks},
        "values": {b64(key): b64(store.read_value(key) or b"") for key, _ in result.view.writes},
    }
except CompareConflict as exc:
    outcome = {
        "outcome": "conflict",
        "conflicts": [
            {
                "key": b64(item.key),
                "expected_version": item.expected_version,
                "actual_version": item.actual_version,
                "expected_value": b64(item.expected_value) if item.expected_value is not None else None,
                "actual_value": b64(item.actual_value) if item.actual_value is not None else None,
            }
            for item in exc.conflicts
        ],
    }
except Exception as exc:  # pragma: no cover - reported as failure evidence
    outcome = {"outcome": "error", "error": repr(exc)}
print("CHILD_JSON " + json.dumps(outcome))
db.close()
"""


def parse_child_json(process):
    for line in process.stdout.splitlines():
        if line.startswith("CHILD_JSON "):
            return json.loads(line[len("CHILD_JSON "):])
    raise AssertionError(
        "child produced no JSON line; rc=%s stderr=%s stdout=%s"
        % (process.returncode, process.stderr[-2000:], process.stdout[-2000:])
    )


CRASH_AFTER_WRITE_CHILD = r"""
import os, sys
import plyvel
from plyvel import CompareBatchStore

path, batch_id, marker = sys.argv[1], sys.argv[2].encode("ascii"), sys.argv[3]
db = plyvel.DB(path)
store = CompareBatchStore(db, prefix=b"w09")

def crash_after_native_write(batch):
    # The atomic commit (data + versions + frozen view + receipt) has
    # reached the synchronous native write; the caller never gets a result.
    batch.write()
    with open(marker, "w") as fp:
        fp.write("durable")
    os._exit(9)

store._write = crash_after_native_write
store.replay(batch_id)
raise AssertionError("replay should have exited in the seam")
"""


CRASH_BEFORE_WRITE_CHILD = r"""
import os, sys
import plyvel
from plyvel import CompareBatchStore

path, batch_id = sys.argv[1], sys.argv[2].encode("ascii")
db = plyvel.DB(path)
store = CompareBatchStore(db, prefix=b"w09")

def crash_before_native_write(batch):
    # Process dies after validation and batch assembly but before the native
    # write; the frozen view alone remains durable.
    os._exit(82)

store._write = crash_before_native_write
store.replay(batch_id)
raise AssertionError("replay should have exited in the seam")
"""


COMPETING_LINE_CHILD = r"""
import threading, time, sys
import plyvel
from plyvel import CompareBatchStore, CompareCheck, CompareView

path = sys.argv[1]
db = plyvel.DB(path, compression=None, write_buffer_size=512 * 1024)
store = CompareBatchStore(db, prefix=b"w09")

interval = []
def compact():
    interval.append(time.perf_counter())
    db.compact_range(start=b"w09\x00", stop=b"w09\x01")
    interval.append(time.perf_counter())

compactor = threading.Thread(target=compact)
compactor.start()
time.sleep(0.02)
began = time.perf_counter()
# Business line B read k2 at version 1 (the same base view as line A) and
# commits a higher version with its own value while compaction is running.
view = CompareView(
    b"B",
    [CompareCheck(b"k2", 1, b"base-k2")],
    [(b"k2", b"B-higher-k2")],
)
result = store.submit(view)
ended = time.perf_counter()
compactor.join()
start, finish = interval
print("B window offsets ms: commit=%.3f..%.3f compact=%.3f..%.3f wrote=%s versions=%s"
      % ((began - start) * 1000, (ended - start) * 1000, 0.0, (finish - start) * 1000,
         result.wrote, result.versions))
assert result.wrote and result.versions == {b"k2": 2}, result
db.close()
"""


# ---------------------------------------------------------------------------
# Basic protocol
# ---------------------------------------------------------------------------


def test_capture_records_consistent_versions_and_values(store):
    for key in GROUP:
        store.put(key, BASE_VALUES[key])
    view = store.capture(GROUP, batch_id=b"A")
    assert view.batch_id == b"A"
    assert [check.key for check in view.checks] == sorted(GROUP)
    assert all(check.version == 1 for check in view.checks)
    assert {check.key: check.value for check in view.checks} == BASE_VALUES


def test_submit_commits_group_and_advances_per_key_versions(store):
    for key in GROUP:
        store.put(key, BASE_VALUES[key])
    view = store.capture(GROUP, writes=A_VALUES, batch_id=b"A")
    result = store.submit(view)
    assert result.wrote and not result.duplicate
    assert result.compare_versions == {key: 1 for key in GROUP}
    assert result.versions == {key: 2 for key in GROUP}
    state = store.state()
    for key in GROUP:
        assert state.get(key).value == A_VALUES[key]
        assert state.get(key).version == 2
    receipt = store.receipt(b"A")
    assert receipt.view == view
    assert receipt.versions == {key: 2 for key in GROUP}
    assert store.recover().consistent


def test_prepare_is_idempotent_and_rejects_different_view_for_same_id(store):
    view = CompareView(b"A", [CompareCheck(b"k1", 0)], [(b"k1", b"one")])
    assert store.prepare(view) == store.prepare(view)
    with pytest.raises(CompareBatchIdConflict):
        store.prepare(CompareView(b"A", [CompareCheck(b"k1", 99)], [(b"k1", b"two")]))
    # The original frozen view is untouched and still replays.
    result = store.replay(b"A")
    assert result.wrote and result.view.writes == ((b"k1", b"one"),)


def test_batch_id_accepts_str_and_int(store):
    result = store.submit(76411, [CompareCheck(b"n", 0)], {b"n": b"v"})
    assert result.batch_id == b"76411"
    assert store.receipt("76411").batch_id == b"76411"


def test_check_view_reports_conflicts_without_writing(store):
    store.put(b"k1", b"base")
    stale = CompareView(b"A", [CompareCheck(b"k1", 0, None)], [(b"k1", b"new")])
    # Current version is 1 while the frozen check expects 0.
    items = store.check_view(stale)
    assert len(items) == 1 and items[0].expected_version == 0 and items[0].actual_version == 1
    assert store.get(b"k1") == b"base"


# ---------------------------------------------------------------------------
# Idempotent retry and crash recovery
# ---------------------------------------------------------------------------


def test_retry_after_reopen_is_duplicate_with_one_effect(db_dir, db):
    store = CompareBatchStore(db, prefix=PREFIX)
    store.submit(CompareView(b"old", [CompareCheck(b"seed", 0)], [(b"seed", b"previous")]))
    view = CompareView(
        b"A",
        [CompareCheck(key, 0) for key in GROUP],
        [(key, A_VALUES[key]) for key in GROUP],
    )
    store.prepare(view)
    first = store.replay(b"A")
    assert first.wrote and first.versions == {key: 1 for key in GROUP}
    before = list(db.iterator(prefix=PREFIX))

    db.close()
    reopened = plyvel.DB(db_dir, create_if_missing=True)
    try:
        store2 = CompareBatchStore(reopened, prefix=PREFIX)
        retry = store2.retry(b"A")
        assert retry.duplicate and not retry.wrote
        assert retry.versions == first.versions
        assert tuple(retry.view.checks) == tuple(view.checks)
        assert list(reopened.iterator(prefix=PREFIX)) == before
        # Further retries keep the namespace byte-identical.
        for _ in range(3):
            assert store2.replay(b"A").duplicate
        assert list(reopened.iterator(prefix=PREFIX)) == before
        report = store2.recover()
        assert report.consistent and report.receipts == 2 and report.pending == 0
    finally:
        reopened.close()


def test_exit_after_durable_write_then_new_process_retry_is_one_effect(db_dir, db):
    store = CompareBatchStore(db, prefix=PREFIX)
    store.submit(CompareView(b"old", [CompareCheck(b"seed", 0)], [(b"seed", b"previous")]))
    view = CompareView(
        b"crash-A",
        [CompareCheck(key, 0) for key in GROUP],
        [(key, A_VALUES[key]) for key in GROUP],
    )
    store.prepare(view)
    db.close()

    marker = os.path.join(db_dir, "durable.marker")
    process = run_child(CRASH_AFTER_WRITE_CHILD, db_dir, "crash-A", marker)
    assert process.returncode == 9, process.stderr
    assert os.path.exists(marker)

    # A brand-new process reopens the database and retries the batch.
    replay_process = run_child(REPLAY_CHILD, db_dir, "crash-A")
    outcome = parse_child_json(replay_process)
    assert replay_process.returncode == 0, replay_process.stderr
    assert outcome["outcome"] == "committed", outcome
    assert outcome["duplicate"] is True and outcome["wrote"] is False
    assert {base64.b64decode(k): v for k, v in outcome["versions"].items()} == {
        key: 1 for key in GROUP
    }

    reopened = plyvel.DB(db_dir, create_if_missing=True)
    try:
        store2 = CompareBatchStore(reopened, prefix=PREFIX)
        state = store2.state()
        for key in GROUP:
            assert state.get(key).value == A_VALUES[key]
            assert state.get(key).version == 1
        assert store2.receipt(b"crash-A") is not None
        assert store2.recover().consistent
        before = list(reopened.iterator(prefix=PREFIX))
        assert store2.replay(b"crash-A").duplicate
        assert list(reopened.iterator(prefix=PREFIX)) == before
    finally:
        reopened.close()


def test_exit_before_commit_leaves_pending_view_that_replays_original_checks(db_dir, db):
    store = CompareBatchStore(db, prefix=PREFIX)
    view = CompareView(
        b"pending-A",
        [CompareCheck(b"k1", 0, None)],
        [(b"k1", b"A-only")],
    )
    store.prepare(view)
    db.close()

    process = run_child(CRASH_BEFORE_WRITE_CHILD, db_dir, "pending-A")
    assert process.returncode == 82, process.stderr

    reopened = plyvel.DB(db_dir, create_if_missing=True)
    try:
        store2 = CompareBatchStore(reopened, prefix=PREFIX)
        report = store2.recover()
        assert report.consistent
        assert report.views == 1 and report.receipts == 0 and report.pending == 1
        assert report.pending_ids == (b"pending-A",)
        # Replay uses the frozen check (version 0 / absent), not a fresh read.
        result = store2.replay(b"pending-A")
        assert result.wrote and result.versions == {b"k1": 1}
        assert store2.get(b"k1") == b"A-only"
        assert store2.replay(b"pending-A").duplicate
        assert store2.recover().receipts == 1
    finally:
        reopened.close()


# ---------------------------------------------------------------------------
# The W09 core: mixed higher versions after reopen -> frozen compare wins
# ---------------------------------------------------------------------------


def test_reopen_retry_against_competing_higher_batch_conflicts_without_partial(db_dir, db):
    store = CompareBatchStore(db, prefix=PREFIX)
    for key in GROUP:
        store.put(key, BASE_VALUES[key])
    view_a = store.capture(GROUP, writes=A_VALUES, batch_id=b"A")
    assert {check.key: check.version for check in view_a.checks} == {key: 1 for key in GROUP}
    store.prepare(view_a)
    db.close()

    # The other business line commits its raised version during a real
    # compaction, in a separate process (the runtime that was reorganising).
    competitor = run_child(COMPETING_LINE_CHILD, db_dir)
    assert competitor.returncode == 0, competitor.stderr
    assert "B window offsets" in competitor.stdout

    # Fresh-process reopen: retrying A must evaluate A's frozen view.
    retry = run_child(REPLAY_CHILD, db_dir, "A")
    outcome = parse_child_json(retry)
    assert retry.returncode == 0, retry.stderr
    assert outcome["outcome"] == "conflict", outcome
    assert len(outcome["conflicts"]) == 1
    conflict = outcome["conflicts"][0]
    assert base64.b64decode(conflict["key"]) == b"k2"
    assert (conflict["expected_version"], conflict["actual_version"]) == (1, 2)
    assert base64.b64decode(conflict["expected_value"]) == b"base-k2"
    assert base64.b64decode(conflict["actual_value"]) == b"B-higher-k2"

    reopened = plyvel.DB(db_dir, create_if_missing=True)
    try:
        store2 = CompareBatchStore(reopened, prefix=PREFIX)
        state = store2.state()
        # The conflict group has no partial result: k1/k3 keep A's base
        # versions and values; only line B's k2 higher value is present.
        assert state.get(b"k1") == VersionedValue(1, b"base-k1")
        assert state.get(b"k3") == VersionedValue(1, b"base-k3")
        assert state.get(b"k2") == VersionedValue(2, b"B-higher-k2")
        assert store2.receipt(b"A") is None
        report = store2.recover()
        assert report.consistent and report.pending_ids == (b"A",)

        listing_before = list(reopened.iterator(prefix=PREFIX))
        with pytest.raises(CompareConflict) as exc_info:
            store2.retry(b"A")
        assert [item.key for item in exc_info.value.conflicts] == [b"k2"]
        assert list(reopened.iterator(prefix=PREFIX)) == listing_before

        # Other independent batches on disjoint keys keep advancing.
        independent = store2.submit(
            CompareView(b"C-independent", [CompareCheck(b"c1", 0)], [(b"c1", b"c-ok")])
        )
        assert independent.wrote and independent.versions == {b"c1": 1}
        assert store2.get(b"c1") == b"c-ok"
        # A is still the same pending frozen batch with its original view.
        assert store2.recover().pending_ids == (b"A",)
    finally:
        reopened.close()


def test_conflicting_group_is_atomic_when_multiple_keys_moved(store):
    for key in GROUP:
        store.put(key, BASE_VALUES[key])
    view_a = store.capture(GROUP, writes=A_VALUES, batch_id=b"A")
    store.prepare(view_a)
    # Competing line moves k1 and k3 to higher versions.
    store.submit(
        CompareView(
            b"B",
            [CompareCheck(b"k1", 1, b"base-k1"), CompareCheck(b"k3", 1, b"base-k3")],
            [(b"k1", b"B-k1"), (b"k3", b"B-k3")],
        )
    )
    with pytest.raises(CompareConflict) as exc_info:
        store.replay(b"A")
    moved = {item.key for item in exc_info.value.conflicts}
    assert moved == {b"k1", b"k3"}
    # No key of A's group carries A's effects; nothing is partially written.
    assert store.get(b"k1") == b"B-k1"
    assert store.get(b"k3") == b"B-k3"
    assert store.get(b"k2") == b"base-k2"
    assert store.read_version(b"k2") == 1
    assert store.receipt(b"A") is None
    assert store.recover().pending_ids == (b"A",)
    # The store remains usable and an unrelated batch commits.
    assert store.put(b"other", b"ok").version == 1


def test_committed_batch_id_reused_with_different_data_never_changes_keys(store):
    view = CompareView(b"A", [CompareCheck(b"k1", 0)], [(b"k1", b"original")])
    result = store.submit(view)
    assert result.wrote
    before = list(store.db.iterator(prefix=PREFIX))
    # A retry with the same id but different payload cannot replace the view.
    with pytest.raises(CompareBatchIdConflict):
        store.prepare(CompareView(b"A", [CompareCheck(b"k1", 0)], [(b"k1", b"different")]))
    retry = store.replay(b"A")
    assert retry.duplicate and retry.view.writes == ((b"k1", b"original"),)
    assert list(store.db.iterator(prefix=PREFIX)) == before
    assert store.get(b"k1") == b"original"


# ---------------------------------------------------------------------------
# Concurrency, snapshots and compaction interleaving
# ---------------------------------------------------------------------------


def test_concurrent_fixed_views_commit_during_one_real_compaction(db_dir):
    path = os.path.join(db_dir, "compact-db")
    database = plyvel.DB(path, create_if_missing=True, compression=None,
                          write_buffer_size=512 * 1024)
    try:
        payload = os.urandom(8192)
        with database.write_batch() as batch:
            for block in range(128):
                for index in range(64):
                    batch.put(b"w09\x00z%03d-%02d" % (block, index), payload)

        store = CompareBatchStore(database, prefix=PREFIX)
        group_a = [b"ga1", b"ga2", b"ga3"]
        group_b = [b"gb1", b"gb2", b"gb3"]
        for key in group_a + group_b:
            store.put(key, b"base")
        view_a = store.capture(group_a, writes={key: b"A-" + key for key in group_a},
                               batch_id=b"line-A")
        view_b = store.capture(group_b, writes={key: b"B-" + key for key in group_b},
                               batch_id=b"line-B")
        store.prepare(view_a)
        store.prepare(view_b)

        started = threading.Event()
        interval = []
        windows = {}

        def compact():
            interval.append(time.perf_counter())
            started.set()
            database.compact_range(start=b"w09\x00", stop=b"w09\x01")
            interval.append(time.perf_counter())

        def commit_line(line, batch_id):
            assert started.wait(10)
            began = time.perf_counter()
            result = store.commit(batch_id)
            ended = time.perf_counter()
            windows[line] = (began, ended, result)
            return result

        with ThreadPoolExecutor(max_workers=3) as pool:
            future_a = pool.submit(commit_line, "A", b"line-A")
            future_b = pool.submit(commit_line, "B", b"line-B")
            future_compact = pool.submit(compact)
            result_a = future_a.result(timeout=30)
            result_b = future_b.result(timeout=30)
            future_compact.result(timeout=30)

        start, finish = interval
        for line, (began, ended, result) in windows.items():
            assert result.wrote and not result.duplicate, line
            assert start < began < ended < finish, (
                line,
                "commit window %.3f..%.3f ms; compaction %.3f..%.3f ms"
                % ((began - start) * 1000, (ended - start) * 1000, 0.0,
                   (finish - start) * 1000),
            )
            print("line %s commit offsets %.3f..%.3f ms inside compaction %.3f ms"
                  % (line, (began - start) * 1000, (ended - start) * 1000,
                     (finish - start) * 1000))
        assert {result_a.batch_id: result_a.versions,
                result_b.batch_id: result_b.versions} == {
            b"line-A": {key: 2 for key in group_a},
            b"line-B": {key: 2 for key in group_b},
        }
    finally:
        database.close()

    reopened = plyvel.DB(path)
    try:
        store = CompareBatchStore(reopened, prefix=PREFIX)
        report = store.recover()
        assert report.consistent, report.errors
        state = store.state()
        for key in group_a:
            assert state.get(key).value == b"A-" + key
            assert state.get(key).version == 2
        for key in group_b:
            assert state.get(key).value == b"B-" + key
            assert state.get(key).version == 2
        assert store.receipt(b"line-A").versions and store.receipt(b"line-B").versions
    finally:
        reopened.close()


def test_snapshot_readers_observe_only_complete_versioned_state(store):
    errors = []
    stop = threading.Event()

    def reader():
        while not stop.is_set():
            try:
                state = store.state()
                for key, version in state.versions.items():
                    assert key in state.values
                    assert type(version) is int and version >= 1
            except Exception as exc:  # pragma: no cover - failure evidence
                errors.append(repr(exc))

    reader_thread = threading.Thread(target=reader)
    reader_thread.start()
    try:
        for index in range(60):
            view = store.capture(
                [b"g1", b"g2"],
                writes={b"g1": ("a-%04d" % index).encode(),
                        b"g2": ("b-%04d" % index).encode()},
                batch_id=("reader-batch-%04d" % index).encode(),
            )
            store.submit(view)
    finally:
        stop.set()
        reader_thread.join()
    assert not errors, errors
    report = store.recover()
    assert report.consistent and report.receipts == 60
    state = store.state()
    assert state.versions == {b"g1": 60, b"g2": 60}


def test_prefix_isolation_between_stores_on_one_db(db):
    first = CompareBatchStore(db, prefix=b"ns-a")
    second = CompareBatchStore(db, prefix=b"ns-b")
    first.put(b"shared-key", b"from-a")
    assert second.get(b"shared-key") is None
    view_a = CompareView(b"same-id", [CompareCheck(b"k", 0)], [(b"k", b"va")])
    view_b = CompareView(b"same-id", [CompareCheck(b"k", 0)], [(b"k", b"vb")])
    assert first.submit(view_a).wrote
    assert second.submit(view_b).wrote
    assert first.get(b"k") == b"va" and second.get(b"k") == b"vb"
    assert first.recover().receipts == 1 and second.recover().receipts == 1


def test_recover_reports_corrupt_receipt(store):
    store.put(b"k", b"v")
    store.db.put(store._receipt_prefix + b"bad", b"not-json")
    report = store.recover()
    assert not report.consistent
    assert any("compare receipt" in error for error in report.errors)


# ---------------------------------------------------------------------------
# Performance acceptance: healthy synchronous write P99 < 45 ms
# ---------------------------------------------------------------------------


def percentile(values, ratio):
    ordered = sorted(values)
    index = max(0, math.ceil(ratio * len(ordered)) - 1)
    return ordered[index]


def _prepare_commit_latencies(store, rounds, warmup):
    """Time the replay commit critical path after real commit warmup."""
    for index in range(warmup):
        key = ("warm-key-%05d" % index).encode("ascii")
        batch_id = ("warm-batch-%05d" % index).encode("ascii")
        store.submit(CompareView(batch_id, [CompareCheck(key, 0)], [(key, b"x" * 48)]))

    latencies = []
    for index in range(rounds):
        key = ("lat-key-%05d" % index).encode("ascii")
        batch_id = ("lat-batch-%05d" % index).encode("ascii")
        store.prepare(CompareView(batch_id, [CompareCheck(key, 0)], [(key, b"x" * 48)]))
        started = time.perf_counter()
        result = store.commit(batch_id)
        latencies.append((time.perf_counter() - started) * 1000.0)
        assert result.wrote
    return latencies


def _submit_latencies(store, rounds, warmup):
    for index in range(warmup):
        key = ("e2e-warm-key-%05d" % index).encode("ascii")
        store.submit(CompareView(
            ("e2e-warm-batch-%05d" % index).encode("ascii"),
            [CompareCheck(key, 0)], [(key, b"y" * 32)]))
    latencies = []
    for index in range(rounds):
        key = ("e2e-key-%05d" % index).encode("ascii")
        view = CompareView(
            ("e2e-batch-%05d" % index).encode("ascii"),
            [CompareCheck(key, 0)],
            [(key, b"y" * 32)],
        )
        started = time.perf_counter()
        result = store.submit(view)
        latencies.append((time.perf_counter() - started) * 1000.0)
        assert result.wrote
    return latencies


def test_healthy_sync_commit_p99_is_below_45_ms(store):
    latencies = _prepare_commit_latencies(store, rounds=500, warmup=80)
    p50 = percentile(latencies, 0.50)
    p95 = percentile(latencies, 0.95)
    p99 = percentile(latencies, 0.99)
    maximum = max(latencies)
    print("healthy compare commit ms: n=%d p50=%.3f p95=%.3f p99=%.3f max=%.3f"
          % (len(latencies), p50, p95, p99, maximum))
    assert p99 < 45.0, "healthy sync write P99 %.3f ms exceeds 45 ms" % p99


def test_one_shot_submit_p99_is_below_45_ms(store):
    latencies = _submit_latencies(store, rounds=300, warmup=50)
    p99 = percentile(latencies, 0.99)
    print("one-shot submit ms: n=%d p50=%.3f p95=%.3f p99=%.3f max=%.3f"
          % (len(latencies), percentile(latencies, 0.50),
             percentile(latencies, 0.95), p99, max(latencies)))
    assert p99 < 45.0, "submit P99 %.3f ms exceeds 45 ms" % p99
