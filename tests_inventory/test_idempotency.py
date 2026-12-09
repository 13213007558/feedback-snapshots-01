"""Idempotent replays on one authority and across both."""

from __future__ import annotations

from inventory.batch import Batch
from inventory.dualwrite import CutoverState
from inventory.store import InventoryStore


def _batch(seq, n: int = 5) -> Batch:
    bid = next(seq)
    return Batch(
        batch_id=bid,
        customer_id=8002,
        items=tuple(f"payload-{i}" for i in range(1, n + 1)),
    )


def test_repeated_write_reuses_ledger(old_store: InventoryStore, batch_id_seq):
    batch = _batch(batch_id_seq)

    first = old_store.write_batch(batch)
    second = old_store.write_batch(batch)
    third = old_store.write_batch(batch)

    assert first.reused is False
    assert second.reused is True
    assert third.reused is True
    assert old_store.visible_item_count(batch.batch_id) == batch.item_count

    with old_store.pool.connection() as conn:
        parent_rows = conn.execute(
            "SELECT count(*) FROM device_batch WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone()[0]
        item_rows = conn.execute(
            "SELECT count(*) FROM device_item WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone()[0]
    assert parent_rows == 1
    assert item_rows == batch.item_count


def test_reconcile_replays_unknown_side(writer, old_store, new_store, batch_id_seq):
    batch = _batch(batch_id_seq, n=4)

    first = writer.submit_batch(batch)
    assert set(first.committed_authorities) == {"old", "new"}

    # Simulate an application retry after a lost response: reconcile must not
    # duplicate anything and must confirm both sides again.
    second = writer.reconcile_batch(batch)
    assert second.complete is True
    assert set(second.committed_authorities) == {"old", "new"}
    assert all(out.reused for out in second.outcomes)

    for store in (old_store, new_store):
        assert store.visible_item_count(batch.batch_id) == 4


def test_reconcile_after_partial_commit(writer, old_store, new_store, batch_id_seq):
    batch = _batch(batch_id_seq)

    # Only the old side commits first (target answer lost in the real incident).
    old_store.write_batch(batch)
    assert new_store.is_committed(batch.batch_id) is False

    report = writer.reconcile_batch(batch)
    assert report.complete is True
    assert set(report.committed_authorities) == {"old", "new"}
    for store in (old_store, new_store):
        assert store.visible_item_count(batch.batch_id) == batch.item_count
        assert store.find_orphans() == []


def test_writer_state_restricts_authorities(
    writer, old_store, new_store, batch_id_seq
):
    batch = _batch(batch_id_seq)
    writer.set_state(CutoverState.NEW_ONLY)
    report = writer.submit_batch(batch)
    assert report.committed_authorities == ["new"]
    assert old_store.is_committed(batch.batch_id) is False
    assert new_store.is_committed(batch.batch_id) is True
