"""Exercise the demo's narrative steps against the in-memory backend."""

from __future__ import annotations

import itertools

import pytest

from inventory import store as store_module
from inventory.batch import Batch, BatchRejected
from inventory.dualwrite import CutoverState, DualWriter
from inventory.reconcile import sweep
from inventory.store import InventoryStore
from tests_inventory.offline.fake_pool import FakePool


@pytest.fixture
def env(monkeypatch):
    def factory(conninfo, **kwargs):
        return FakePool(conninfo, **kwargs)

    factory.check_connection = FakePool.check_connection
    monkeypatch.setattr(store_module, "ConnectionPool", factory)
    old = InventoryStore("old", "dbname=old", min_size=2, max_size=4)
    new = InventoryStore("new", "dbname=new", min_size=2, max_size=4)
    old.deploy_schema()
    new.deploy_schema()
    old.reset()
    new.reset()
    yield old, new, DualWriter(old, new, CutoverState.DUAL)
    old.close()
    new.close()


def test_full_incident_narrative(env):
    old, new, writer = env
    ids = itertools.count(50_000)

    # 1. Normal 30-item batch, child-first ordering, commits atomically.
    first = Batch(next(ids), 7100, tuple(f"a-{i}" for i in range(30)))
    assert new.write_batch(first).committed
    assert new.visible_item_count(first.batch_id) == 30
    assert new.find_orphans() == []

    # 2. Missing parent rejected, nothing visible, audit row present.
    bad = Batch(next(ids), 7101, ("s1", "s2"))
    with pytest.raises(BatchRejected) as caught:
        old.write_batch_without_parent(bad)
    assert caught.value.sqlstate == "23503"
    assert old.visible_item_count(bad.batch_id) == 0
    assert old.find_orphans() == []

    # 3. Three consecutive customers (5/12/30 items) all dual-write complete.
    batches = [
        Batch(
            next(ids),
            7200 + idx,
            tuple(f"c{idx}-{i}" for i in range(1, size + 1)),
        )
        for idx, size in enumerate((5, 12, 30))
    ]
    for batch in batches:
        report = writer.submit_batch(batch)
        assert report.complete
        assert set(report.committed_authorities) == {"old", "new"}
    assert writer.old.visible_item_count(batches[-1].batch_id) == 30
    assert writer.new.visible_item_count(batches[-1].batch_id) == 30

    # 4. Two orphan rows on new (fallback leftover) are swept away.
    stray = next(ids)
    with new.pool.connection() as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute(
            "INSERT INTO device_item (batch_id, line_no, payload) "
            "SELECT %s, line_no, payload FROM unnest("
            "%s::integer[], %s::text[]) AS t(line_no, payload)",
            (stray, [1, 2], ["o1", "o2"]),
        )
        conn.commit()
        conn.execute("SET session_replication_role = origin")
        conn.commit()
    assert any(r["batch_id"] == stray for r in new.find_orphans())
    result = sweep(new)
    assert result.orphan_rows_deleted == 2
    assert result.healthy

    # 5. Rejected batch retried with parent now succeeds.
    fixed = old.write_batch(bad)
    assert fixed.committed
    assert old.visible_item_count(bad.batch_id) == 2

    # 6. Both authorities end healthy with no orphans.
    for store in (old, new):
        assert sweep(store).healthy
        assert store.find_orphans() == []
