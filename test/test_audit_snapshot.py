"""Tests for plyvel.audit snapshot leases and audit cursors.

These tests cover the lifecycle guarantees behind the offline-queue audit
scenario: frozen reads under concurrent churn, idempotent close and
use-after-close errors, registry draining, LevelDB candidate-file retention
while a cursor is alive, deterministic reclamation after drain, and the
naive early-snapshot-release drift counterexample.
"""

import os
import time

import pytest

import plyvel
from plyvel import audit


AUDIT_PREFIX = b"audit:"
AUDIT_N = 400
AUDIT_VALUE_WIDTH = 200


def g0_value(index: int) -> bytes:
    return b"g0-%06d-" % index + b"a" * AUDIT_VALUE_WIDTH


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "audit-db")


@pytest.fixture
def db(db_path):
    database = plyvel.DB(
        db_path,
        create_if_missing=True,
        write_buffer_size=64 * 1024,
        max_file_size=128 * 1024,
        compression=None,
    )
    try:
        yield database
    finally:
        database.close()


def seed_audit(database, count=AUDIT_N, value_fn=g0_value, sync=False):
    for index in range(count):
        database.put(AUDIT_PREFIX + b"%06d" % index, value_fn(index), sync=sync)
    database.compact_range(start=AUDIT_PREFIX, stop=audit.byte_increment(AUDIT_PREFIX))


def test_prefix_bounds_and_byte_increment():
    assert audit.byte_increment(b"audit:") == b"audit;"
    assert audit.byte_increment(b"abc\xff") == b"abd"
    assert audit.byte_increment(b"\xff") is None
    assert audit.prefix_bounds(b"queue:msg:") == (
        b"queue:msg:",
        b"queue:msg;",
    )


def test_leased_cursor_sees_frozen_snapshot_under_churn(db):
    seed_audit(db)
    registry = audit.LeaseRegistry("test")
    lease = audit.SnapshotLease(db, label="freeze", registry=registry)
    cursor = audit.AuditCursor(lease, prefix=AUDIT_PREFIX, label="scan")

    # Read a warm prefix before the churn starts.
    warm = [next(cursor) for _ in range(25)]
    assert len(warm) == 25
    assert all(value == g0_value(int(key[len(AUDIT_PREFIX):])) for key, value in warm)

    # Background-style churn: overwrite every key and delete half of them.
    for index in range(AUDIT_N):
        db.put(AUDIT_PREFIX + b"%06d" % index, b"g1-" + b"b" * 300)
    for index in range(0, AUDIT_N, 2):
        db.delete(AUDIT_PREFIX + b"%06d" % index)
    db.compact_range(start=AUDIT_PREFIX, stop=audit.byte_increment(AUDIT_PREFIX))

    rows = list(cursor)
    cursor.close()
    lease.close()

    assert len(warm) + len(rows) == AUDIT_N
    all_rows = warm + rows
    assert len({key for key, _ in all_rows}) == AUDIT_N
    anomalies = [
        (key, value[:8])
        for key, value in all_rows
        if value != g0_value(int(key[len(AUDIT_PREFIX):]))
    ]
    assert anomalies == []
    assert registry.active_count() == 0


def test_close_is_idempotent_and_use_after_close_raises(db):
    seed_audit(db, count=20)
    lease = audit.SnapshotLease(db, label="close-test")
    cursor = audit.AuditCursor(lease, prefix=AUDIT_PREFIX, label="close-cursor")
    next(cursor)

    assert cursor.close() is True
    assert cursor.close() is False
    assert cursor.closed is True
    with pytest.raises(RuntimeError):
        next(cursor)

    assert lease.close() is True
    assert lease.close() is False
    assert lease.closed is True
    with pytest.raises(RuntimeError):
        lease.get(AUDIT_PREFIX + b"000000")

    # Context managers are safe and close everything.
    with audit.audit_scan(db, prefix=AUDIT_PREFIX) as scan:
        assert scan.closed is False
        assert next(scan)[0].startswith(AUDIT_PREFIX)
    assert scan.closed is True


def test_lease_close_closes_child_cursor_and_registry_drains(db):
    seed_audit(db, count=20)
    registry = audit.LeaseRegistry("lifecycle")
    lease = audit.SnapshotLease(db, label="parent", registry=registry)
    cursor = audit.AuditCursor(lease, prefix=AUDIT_PREFIX, label="child")
    assert registry.active_count() == 1
    assert registry.wait_drained(timeout=0.1) is False

    # Closing the lease must close the still-open child cursor first.
    assert lease.close() is True
    assert cursor.closed is True
    assert registry.active_count() == 0
    assert registry.wait_drained(timeout=0.1) is True
    assert lease.close() is False


def test_registry_tracks_multiple_leases(db):
    seed_audit(db, count=10)
    registry = audit.LeaseRegistry("multi")
    first = audit.SnapshotLease(db, registry=registry)
    second = audit.SnapshotLease(db, registry=registry)
    assert registry.active_count() == 2
    first.close()
    assert registry.active_count() == 1
    assert registry.active_labels() == [second.label]
    second.close()
    assert registry.active_count() == 0


def test_candidate_files_retained_while_cursor_alive_then_reclaimed(db, db_path):
    wide_value = lambda index: b"g0-%06d-" % index + b"a" * 900
    seed_audit(db, count=900, value_fn=wide_value)
    candidates = [
        os.path.basename(path) for path in audit.list_table_files(db_path)
    ]
    assert len(candidates) >= 8, candidates

    registry = audit.LeaseRegistry("reclaim")
    lease = audit.SnapshotLease(db, label="pin", registry=registry)
    cursor = audit.AuditCursor(lease, prefix=AUDIT_PREFIX, label="pin-cursor")
    for _ in range(30):
        next(cursor)

    # New generation + compaction makes the captured files obsolete in the
    # current version, but the live cursor pins the old Version.
    for index in range(900):
        db.put(AUDIT_PREFIX + b"%06d" % index, b"g2-" + b"c" * 900)
    db.compact_range(start=AUDIT_PREFIX, stop=audit.byte_increment(AUDIT_PREFIX))

    present_after_compaction = {
        os.path.basename(path) for path in audit.list_table_files(db_path)
    }
    retained = [name for name in candidates if name in present_after_compaction]
    assert len(retained) == len(candidates), (
        "old candidates must stay on disk while the cursor is alive: "
        "retained %d/%d" % (len(retained), len(candidates))
    )

    cursor.close()
    lease.close()
    assert registry.wait_drained(timeout=1.0)

    # Closing alone does not run LevelDB's obsolete-file sweep: the files
    # remain for a short idle window (the reported "long residence").
    deadline = time.monotonic() + 0.25
    while time.monotonic() < deadline:
        present = {os.path.basename(path) for path in audit.list_table_files(db_path)}
        if not (set(candidates) & present):
            break
        time.sleep(0.02)
    present = {os.path.basename(path) for path in audit.list_table_files(db_path)}
    assert set(candidates) & present, "candidates should linger without a sweep"

    result = audit.reclaim_candidates(
        db,
        db_path,
        candidates,
        ranges=[audit.prefix_bounds(AUDIT_PREFIX)],
        timeout=2.0,
    )
    assert result.release_seconds <= 2.0
    present = {os.path.basename(path) for path in audit.list_table_files(db_path)}
    assert not (set(candidates) & present)


def test_naive_early_snapshot_release_can_observe_new_values(db):
    # Reproduces the production counterexample: a paged cursor releases the
    # snapshot handle early and later reads go through the live DB.
    page_prefix = b"page:"
    for index in range(100):
        db.put(page_prefix + b"%06d" % index, b"v0-%06d" % index)
    db.compact_range(start=page_prefix, stop=audit.byte_increment(page_prefix))

    snapshot = db.snapshot()
    first_page = snapshot.iterator(
        start=page_prefix, stop=audit.byte_increment(page_prefix)
    )
    first_rows = [next(first_page) for _ in range(5)]
    first_page.close()
    # The application "returns" and closes the snapshot handle while the
    # audit cursor still has pages left.
    snapshot.close()

    for index in range(100):
        db.put(page_prefix + b"%06d" % index, b"v1-NEW-%06d" % index)

    # The next page is created from the live DB instead of the old lease.
    fresh_page = db.iterator(
        start=page_prefix, stop=audit.byte_increment(page_prefix)
    )
    _, drifted_value = next(fresh_page)
    fresh_page.close()

    assert all(value.startswith(b"v0-") for _, value in first_rows)
    assert drifted_value.startswith(b"v1-NEW-")


def test_hot_read_path_overhead_is_small(db):
    hot = b"queue:hot"
    db.put(hot, b"hot-value" * 16)
    for index in range(500):
        db.put(b"noise:%05d" % index, b"n" * 128)

    lease = audit.SnapshotLease(db, label="perf")
    try:
        for _ in range(500):
            db.get(hot)
            lease.get(hot)

        raw = audit.LatencyRecorder()
        leased = audit.LatencyRecorder()
        for _ in range(3000):
            raw.time(lambda: db.get(hot))
        for _ in range(3000):
            leased.time(lambda: lease.get(hot))

        raw_p99 = raw.summary()["p99_us"]
        lease_p99 = leased.summary()["p99_us"]
        assert raw_p99 > 0
        # Loose functional bound for the unit suite; the acceptance runner
        # enforces the <=25% criterion with more samples and repeated rounds.
        assert lease_p99 <= raw_p99 * 1.5
    finally:
        lease.close()


def test_queue_helper_and_open_handle_probe(db):
    queue = audit.OfflineAuditQueue(db)
    key = queue.write_confirmed(0, 1, b"confirmed-payload", sync=True)
    assert db.get(key) == b"confirmed-payload"
    queue.set_hot(b"hot")
    assert queue.hot_get() == b"hot"
    lease, cursor = queue.audit_cursor(prefix=queue.CONFIRMED_PREFIX)
    try:
        rows = list(cursor)
        assert rows == [(key, b"confirmed-payload")]
    finally:
        cursor.close()
        lease.close()

    holders = audit.find_open_table_files(str(db.name))
    assert isinstance(holders, dict)
