"""Orphan detection and sweep, including the 30-item incident shape."""

from __future__ import annotations

from inventory.batch import Batch, BatchRejected
from inventory.reconcile import sweep
from inventory.store import InventoryStore


def _inject_orphans(store: InventoryStore, batch_id: int, line_nos: list[int]):
    """Insert child rows with no parent, bypassing the FK for test seeding."""
    with store.pool.connection() as conn:
        conn.execute("SET session_replication_role = replica")
        try:
            conn.execute(
                """
                INSERT INTO device_item (batch_id, line_no, payload)
                SELECT %s, line_no, 'orphan'
                FROM unnest(%s::integer[]) AS t(line_no)
                """,
                (batch_id, line_nos),
            )
            conn.commit()
        finally:
            conn.execute("SET session_replication_role = origin")
            conn.commit()


def test_sweep_removes_orphans_and_keeps_confirmed(
    new_store: InventoryStore, batch_id_seq
):
    good = Batch(
        batch_id=next(batch_id_seq),
        customer_id=9003,
        items=tuple(f"good-{i}" for i in range(10)),
    )
    new_store.write_batch(good)

    orphan_id = next(batch_id_seq)
    _inject_orphans(new_store, orphan_id, [1, 2])

    found = [r for r in new_store.find_orphans() if r["batch_id"] == orphan_id]
    assert len(found) == 1
    assert found[0]["orphan_items"] == 2

    report = sweep(new_store)
    assert report.orphan_rows_deleted == 2
    assert new_store.find_orphans() == []
    assert new_store.visible_item_count(good.batch_id) == good.item_count
    assert new_store.is_committed(good.batch_id)


def test_incident_shape_thirty_items_two_orphans(
    writer, old_store: InventoryStore, new_store: InventoryStore, batch_id_seq
):
    # Three consecutive customers; the last batch has 30 related items and its
    # parent registration arrives late, exactly like the incident.
    batches = [
        Batch(
            batch_id=next(batch_id_seq),
            customer_id=9100 + idx,
            items=tuple(f"c{idx}-item-{i}" for i in range(1, size + 1)),
        )
        for idx, size in enumerate((5, 12, 30))
    ]
    for batch in batches:
        report = writer.submit_batch(batch)
        assert report.complete is True

    last = batches[-1]
    assert last.item_count == 30
    for store in (old_store, new_store):
        assert store.visible_item_count(last.batch_id) == 30
        assert store.find_orphans() == []

    # Reproduce the fallback leftover: two provisional child rows on the new
    # authority without a parent (e.g. outer txn lost after target validation).
    stray_id = next(batch_id_seq)
    _inject_orphans(new_store, stray_id, [1, 2])
    assert any(
        row["batch_id"] == stray_id for row in new_store.find_orphans()
    )

    report = sweep(new_store)
    assert report.healthy is True
    assert report.orphan_rows_deleted == 2

    # Confirmed batches remain complete on every authoritative exit.
    for store in (old_store, new_store):
        for batch in batches:
            assert store.is_committed(batch.batch_id)
            assert store.visible_item_count(batch.batch_id) == batch.item_count
        assert store.find_orphans() == []


def test_rejected_batch_leaves_nothing(writer, old_store, new_store, batch_id_seq):
    batch = Batch(
        batch_id=next(batch_id_seq),
        customer_id=9200,
        items=tuple("x" for _ in range(7)),
    )
    for store in (old_store, new_store):
        try:
            store.write_batch_without_parent(batch)
        except BatchRejected:
            pass
        else:  # pragma: no cover - must reject
            raise AssertionError("deferred FK should have rejected the commit")

    for store in (old_store, new_store):
        assert store.is_committed(batch.batch_id) is False
        assert store.visible_item_count(batch.batch_id) == 0
        assert sweep(store).healthy is True
