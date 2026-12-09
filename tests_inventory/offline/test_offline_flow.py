"""Database-free tests exercising classification, idempotency and sweep.

They patch ``ConnectionPool`` with an in-memory fake that implements the same
SQL semantics the real PostgreSQL schema relies on.
"""

from __future__ import annotations

import itertools
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from inventory import store as store_module
from inventory.batch import Batch, BatchRejected
from inventory.dualwrite import CutoverState, DualWriter
from inventory.reconcile import sweep
from inventory.store import InventoryStore, WriterUnavailable
from tests_inventory.offline.fake_pool import FakePool


@pytest.fixture
def patched_pool(monkeypatch):
    created: list[FakePool] = []

    def factory(conninfo: str, **kwargs):
        pool = FakePool(conninfo, **kwargs)
        created.append(pool)
        return pool

    factory.check_connection = FakePool.check_connection
    monkeypatch.setattr(store_module, "ConnectionPool", factory)
    return created


@pytest.fixture
def stores(patched_pool):
    old = InventoryStore("old", "dbname=old", min_size=2, max_size=4)
    new = InventoryStore("new", "dbname=new", min_size=2, max_size=4)
    old.deploy_schema()
    new.deploy_schema()
    old.reset()
    new.reset()
    yield old, new
    old.close()
    new.close()


@pytest.fixture
def ids():
    # High, monotonically unique base so batches never collide across tests.
    base = 10_000 + 1_000 * next(_global_test_counter)
    return itertools.count(base)


_global_test_counter = itertools.count()


def _batch(seq, n: int = 30) -> Batch:
    bid = next(seq)
    return Batch(bid, 5000, tuple(f"p-{i}" for i in range(1, n + 1)))


def test_happy_path_commits_on_both(stores, ids):
    old, new = stores
    writer = DualWriter(old, new, CutoverState.DUAL)
    batch = _batch(ids)

    report = writer.submit_batch(batch)
    assert report.complete is True
    assert set(report.committed_authorities) == {"old", "new"}
    for store in stores:
        assert store.is_committed(batch.batch_id)
        assert store.visible_item_count(batch.batch_id) == 30
        assert store.find_orphans() == []


def test_missing_parent_rejected_and_invisible(stores, ids):
    old, _ = stores
    batch = _batch(ids, 2)

    with pytest.raises(BatchRejected) as caught:
        old.write_batch_without_parent(batch)
    assert caught.value.sqlstate == "23503"

    assert old.visible_item_count(batch.batch_id) == 0
    assert old.find_orphans() == []
    with old.pool.connection() as conn:
        assert conn.execute(
            "SELECT outcome FROM batch_ledger WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone() == ("rejected",)

    # Retry with the parent now present supersedes the rejection.
    outcome = old.write_batch(batch)
    assert outcome.committed is True
    assert old.visible_item_count(batch.batch_id) == 2


def test_idempotent_replay_does_not_duplicate(stores, ids):
    old, _ = stores
    batch = _batch(ids, 5)
    first = old.write_batch(batch)
    second = old.write_batch(batch)

    assert first.reused is False
    assert second.reused is True
    assert old.visible_item_count(batch.batch_id) == 5
    assert old.pool.db.batches[batch.batch_id]["item_count"] == 5


def test_unknown_then_reconcile_converges(stores, ids, monkeypatch):
    old, new = stores
    writer = DualWriter(old, new, CutoverState.DUAL)
    batch = _batch(ids, 4)

    old.write_batch(batch)

    def unavailable_connection(*args, **kwargs):
        raise ConnectionRefusedError("target down")

    monkeypatch.setattr(new.pool, "connection", unavailable_connection)
    report = writer.submit_batch(batch)
    assert report.complete is False
    assert report.unknown_authorities == ["new"]

    monkeypatch.undo()
    assert new.visible_item_count(batch.batch_id) == 0
    healed = writer.reconcile_batch(batch)
    assert healed.complete is True
    assert set(healed.committed_authorities) == {"old", "new"}


def test_sweep_removes_orphans_and_reports_incomplete(stores, ids):
    old, new = stores
    good = _batch(ids, 10)
    new.write_batch(good)

    # Seed orphans directly, as a mid-transaction crash would leave them.
    # Replica role disables the FK so parent-less rows can be committed.
    with new.pool.connection() as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute(
            "INSERT INTO device_item (batch_id, line_no, payload) "
            "SELECT %s, line_no, 'orphan' FROM unnest(%s::integer[], "
            "%s::text[]) AS t(line_no, payload)",
            (999_999, [1, 2], ["orphan-1", "orphan-2"]),
        )
        conn.commit()
        conn.execute("SET session_replication_role = origin")
        conn.commit()

    report = sweep(new)
    assert report.orphan_rows_deleted == 2
    assert report.healthy is True
    assert new.visible_item_count(good.batch_id) == 10


def test_pool_return_rolls_back_provisional_rows(stores, ids):
    old, _ = stores
    batch = _batch(ids, 6)

    conn = old.pool.getconn()
    InventoryStore._insert_items(conn, batch)
    assert conn.execute(
        "SELECT count(*) FROM device_item WHERE batch_id = %s",
        (batch.batch_id,),
    ).fetchone()[0] == 6
    old.pool.putconn(conn)  # rollback on return

    assert old.visible_item_count(batch.batch_id) == 0
    assert old.find_orphans() == []


def test_commit_drop_is_unknown_and_retry_succeeds(stores, ids, monkeypatch):
    old, new = stores
    writer = DualWriter(old, new, CutoverState.DUAL)
    batch = _batch(ids, 3)
    old.write_batch(batch)

    real_getconn = new.pool.getconn

    def dropping_getconn(*args, **kwargs):
        conn = real_getconn(*args, **kwargs)
        conn._drop_on_commit = True
        return conn

    monkeypatch.setattr(new.pool, "getconn", dropping_getconn)
    with pytest.raises(WriterUnavailable):
        new.write_batch(batch)
    assert new.is_committed(batch.batch_id) is False

    monkeypatch.undo()
    assert writer.reconcile_batch(batch).complete is True
    assert new.visible_item_count(batch.batch_id) == 3


def test_cutover_states_target_required_authorities(stores, ids):
    old, new = stores
    writer = DualWriter(old, new, CutoverState.OLD_ONLY)
    batch = _batch(ids, 2)
    report = writer.submit_batch(batch)
    assert report.committed_authorities == ["old"]
    assert new.is_committed(batch.batch_id) is False

    writer.set_state(CutoverState.NEW_ONLY)
    batch2 = _batch(ids, 2)
    report2 = writer.submit_batch(batch2)
    assert report2.committed_authorities == ["new"]
    assert old.is_committed(batch2.batch_id) is False


def test_concurrent_customers_never_lose_a_batch(stores, ids):
    old, new = stores
    writer = DualWriter(old, new, CutoverState.DUAL)
    per_customer = 20
    customers = 3
    seen: list[int] = []
    lock = threading.Lock()

    def customer(customer_id: int):
        local = []
        for _ in range(per_customer):
            batch = _batch(ids, 3)
            report = writer.submit_batch(batch)
            assert report.complete is True
            local.append(batch.batch_id)
        with lock:
            seen.extend(local)

    with ThreadPoolExecutor(max_workers=customers) as pool:
        futures = [
            pool.submit(customer, 6000 + idx) for idx in range(customers)
        ]
        for future in futures:
            future.result()

    expected = customers * per_customer
    assert len(seen) == expected
    assert len(set(seen)) == expected  # no duplicated batch ids
    for store in (old, new):
        assert sweep(store).healthy is True
        for batch_id in seen:
            assert store.is_committed(batch_id)
            assert store.visible_item_count(batch_id) == 3
