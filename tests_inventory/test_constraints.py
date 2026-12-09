"""Deferred constraint: child-first ordering and atomic rejection."""

from __future__ import annotations

import itertools

import pytest

from inventory.batch import Batch, BatchRejected
from inventory.store import InventoryStore


def make_batch(seq: itertools.count, n_items: int = 3) -> Batch:
    bid = next(seq)
    return Batch(
        batch_id=bid,
        customer_id=7001,
        items=tuple(f"item-{bid}-{i}" for i in range(1, n_items + 1)),
    )


def test_children_first_then_parent_commits(
    old_store: InventoryStore, batch_id_seq
) -> None:
    batch = make_batch(batch_id_seq)
    outcome = old_store.write_batch(batch)

    assert outcome.committed is True
    assert old_store.is_committed(batch.batch_id)
    assert old_store.visible_item_count(batch.batch_id) == batch.item_count
    rows = old_store.find_orphans()
    assert all(row["batch_id"] != batch.batch_id for row in rows)


def test_missing_parent_is_rejected_and_invisible(
    old_store: InventoryStore, batch_id_seq
) -> None:
    batch = make_batch(batch_id_seq)

    with pytest.raises(BatchRejected) as caught:
        old_store.write_batch_without_parent(batch)

    assert caught.value.sqlstate == "23503"  # foreign_key_violation
    # Nothing of the rejected batch is visible.
    assert old_store.is_committed(batch.batch_id) is False
    assert old_store.visible_item_count(batch.batch_id) == 0
    orphans = [
        row
        for row in old_store.find_orphans()
        if row["batch_id"] == batch.batch_id
    ]
    assert orphans == []


def test_rejected_retry_with_parent_then_commits(
    old_store: InventoryStore, batch_id_seq
) -> None:
    batch = make_batch(batch_id_seq)

    with pytest.raises(BatchRejected):
        old_store.write_batch_without_parent(batch)

    outcome = old_store.write_batch(batch)
    assert outcome.committed is True
    assert old_store.visible_item_count(batch.batch_id) == batch.item_count
    assert old_store.find_orphans() == []


def test_rejection_audit_marker(old_store: InventoryStore, batch_id_seq) -> None:
    batch = make_batch(batch_id_seq)
    with pytest.raises(BatchRejected):
        old_store.write_batch_without_parent(batch)

    with old_store.pool.connection() as conn:
        row = conn.execute(
            "SELECT outcome FROM batch_ledger WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone()
    assert row == ("rejected",)

    # A later valid attempt supersedes the rejection audit instead of being
    # blocked by it.
    old_store.write_batch(batch)
    with old_store.pool.connection() as conn:
        row = conn.execute(
            "SELECT outcome FROM batch_ledger WHERE batch_id = %s",
            (batch.batch_id,),
        ).fetchone()
    assert row == ("committed",)
    assert old_store.visible_item_count(batch.batch_id) == batch.item_count
