"""End-to-end demonstration of the inventory dual-write protocol.

Run inside the lab:

    python3 .feedback/lab.py -- python .feedback/work/demo.py
"""

from __future__ import annotations

import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from inventory.batch import Batch, BatchRejected  # noqa: E402
from inventory.dualwrite import CutoverState, DualWriter  # noqa: E402
from inventory.reconcile import sweep  # noqa: E402
from inventory.schema import dsn_from_env  # noqa: E402
from inventory.store import InventoryStore  # noqa: E402


def heading(text: str) -> None:
    print(f"\n=== {text} ===")


def main() -> int:
    old = InventoryStore("old", dsn_from_env("OLD"), min_size=4, max_size=8)
    new = InventoryStore("new", dsn_from_env("NEW"), min_size=4, max_size=8)
    writer = DualWriter(old, new, CutoverState.DUAL)
    writer.deploy_schema()
    writer.reset()
    next_id = iter(range(1, 1_000_000))

    heading("1. Child-first write with a deferred foreign key commits atomically")
    batch = Batch(next(next_id), 7100, tuple(f"asset-{i}" for i in range(1, 31)))
    outcome = new.write_batch(batch)
    print(
        f"batch {batch.batch_id}: committed={outcome.committed} "
        f"items={new.visible_item_count(batch.batch_id)} "
        f"orphans={new.find_orphans()}"
    )

    heading("2. Missing parent is rejected at commit and leaves nothing visible")
    bad = Batch(next(next_id), 7101, ("stray-1", "stray-2"))
    try:
        old.write_batch_without_parent(bad)
    except BatchRejected as exc:
        print(f"rejected sqlstate={exc.sqlstate}: {exc.message[:60]}")
    print(f"visible items after rejection: {old.visible_item_count(bad.batch_id)}")
    print(f"ledger: {_ledger(old, bad.batch_id)}")

    heading("3. Three consecutive customers, last one 30 items, dual write")
    batches = [
        Batch(
            next(next_id),
            7200 + idx,
            tuple(f"c{idx}-{i}" for i in range(1, size + 1)),
        )
        for idx, size in enumerate((5, 12, 30))
    ]
    for b in batches:
        report = writer.submit_batch(b)
        print(
            f"batch {b.batch_id} ({b.item_count} items) -> "
            f"committed on {report.committed_authorities}, "
            f"complete={report.complete}"
        )

    heading("4. Simulated fallback leaves two orphan rows; sweep removes them")
    stray_id = next(next_id)
    _inject_orphan(new, stray_id, [1, 2])
    before = [r for r in new.find_orphans() if r["batch_id"] == stray_id]
    report = sweep(new)
    print(f"orphans detected before sweep: {before}")
    print(f"sweep deleted {report.orphan_rows_deleted} rows; healthy={report.healthy}")

    heading("5. Latency of independent 30-item batches (dual write, n=200)")
    writer.old.pool.check()
    writer.new.pool.check()
    latencies = []
    for _ in range(200):
        b = Batch(next(next_id), 7300, tuple(f"lat-{i}" for i in range(1, 31)))
        t0 = time.monotonic()
        r = writer.submit_batch(b)
        latencies.append((time.monotonic() - t0) * 1000.0)
        assert r.complete
    p50 = statistics.median(latencies)
    p99 = statistics.quantiles(latencies, n=100, method="inclusive")[98]
    print(f"p50={p50:.2f}ms  p99={p99:.2f}ms  max={max(latencies):.2f}ms")
    assert p99 < 100.0, f"p99 {p99:.2f}ms >= 100ms"

    heading("6. Final invariant check on both authorities")
    for store in (old, new):
        result = sweep(store)
        print(f"{store.authority}: healthy={result.healthy} "
              f"incomplete={result.incomplete_committed}")
        assert result.healthy

    print("\nALL CHECKS PASSED")
    old.close()
    new.close()
    return 0


def _ledger(store: InventoryStore, batch_id: int):
    with store.pool.connection() as conn:
        return conn.execute(
            "SELECT outcome FROM batch_ledger WHERE batch_id = %s", (batch_id,)
        ).fetchone()


def _inject_orphan(store: InventoryStore, batch_id: int, lines):
    payloads = [f"orphan-{line}" for line in lines]
    with store.pool.connection() as conn:
        conn.execute("SET session_replication_role = replica")
        conn.execute(
            "INSERT INTO device_item (batch_id, line_no, payload) "
            "SELECT %s, line_no, payload FROM unnest("
            "%s::integer[], %s::text[]) AS t(line_no, payload)",
            (batch_id, lines, payloads),
        )
        conn.commit()
        conn.execute("SET session_replication_role = origin")
        conn.commit()


if __name__ == "__main__":
    raise SystemExit(main())
