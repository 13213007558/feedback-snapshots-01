"""Connection fallback must never convert an unknown outcome into success."""

from __future__ import annotations

from unittest import mock

import pytest

from inventory.batch import Batch
from inventory.dualwrite import CutoverState
from inventory.store import InventoryStore, WriterUnavailable
from inventory.reconcile import sweep


def _batch(seq, n: int = 6) -> Batch:
    bid = next(seq)
    return Batch(
        batch_id=bid,
        customer_id=9300,
        items=tuple(f"f-{i}" for i in range(1, n + 1)),
    )


def test_connection_failure_is_unknown_not_success(
    new_store: InventoryStore, batch_id_seq
):
    batch = _batch(batch_id_seq)

    # Every checkout fails: the authority answer is genuinely unknown.
    with mock.patch.object(
        new_store.pool, "connection", side_effect=ConnectionRefusedError("reset")
    ):
        with pytest.raises(WriterUnavailable):
            new_store.write_batch(batch)

    assert new_store.is_committed(batch.batch_id) is False
    assert new_store.visible_item_count(batch.batch_id) == 0
    assert new_store.find_orphans() == []


def test_mid_commit_drop_then_reconcile(
    writer, old_store: InventoryStore, new_store: InventoryStore, batch_id_seq
):
    batch = _batch(batch_id_seq)

    # Old side commits; new side loses the connection right at commit time.
    old_store.write_batch(batch)
    real_getconn = new_store.pool.getconn

    def dropping_getconn(*args, **kwargs):
        conn = real_getconn(*args, **kwargs)

        def dropping_commit():
            raise ConnectionResetError("connection closed during commit")

        conn.commit = dropping_commit
        return conn

    with mock.patch.object(new_store.pool, "getconn", dropping_getconn):
        with pytest.raises(WriterUnavailable):
            new_store.write_batch(batch)

    # The application must not report success; reconciliation drives it home.
    assert new_store.is_committed(batch.batch_id) is False
    report = writer.reconcile_batch(batch)
    assert report.complete is True
    assert set(report.committed_authorities) == {"old", "new"}
    for store in (old_store, new_store):
        assert store.visible_item_count(batch.batch_id) == batch.item_count
        assert sweep(store).healthy is True


def test_pool_rolls_back_connection_returned_mid_transaction(
    new_store: InventoryStore, batch_id_seq
):
    batch = _batch(batch_id_seq)

    # Borrow a connection, write provisional children, then return it without
    # committing. The pool must roll the transaction back on return so the
    # next borrower never sees provisional rows.
    conn = new_store.pool.getconn()
    try:
        InventoryStore._insert_items(conn, batch)
        in_flight = conn.execute(
            "SELECT count(*) FROM device_item WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone()[0]
        assert in_flight == batch.item_count
    finally:
        new_store.pool.putconn(conn)

    assert new_store.visible_item_count(batch.batch_id) == 0
    assert new_store.find_orphans() == []
    # And the connection is reusable for a normal write afterwards.
    outcome = new_store.write_batch(batch)
    assert outcome.committed is True


def test_partial_report_is_not_success(
    writer, old_store: InventoryStore, new_store: InventoryStore, batch_id_seq
):
    batch = _batch(batch_id_seq)
    old_store.write_batch(batch)

    with mock.patch.object(
        new_store.pool, "connection", side_effect=ConnectionRefusedError("down")
    ):
        report = writer.submit_batch(batch)

    assert report.complete is False
    assert report.committed_authorities == ["old"]
    assert report.unknown_authorities == ["new"]
    # No premature success: the new authority has nothing visible.
    assert new_store.visible_item_count(batch.batch_id) == 0
    assert writer.reconcile_batch(batch).complete is True
    assert writer.state is CutoverState.DUAL
