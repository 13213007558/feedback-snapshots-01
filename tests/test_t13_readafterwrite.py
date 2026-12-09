"""T13 acceptance tests: confirmed-write read visibility across two PGs.

Layers
------
* pure version-gate / routing-state tests (no database);
* gateway tests against the in-memory twin store (full cutover semantics);
* live dual-PostgreSQL tests, enabled by ``T13_OLD_DSN``/``T13_NEW_DSN`` or the
  official lab ``LAB_OLD_HOST``/``LAB_NEW_HOST`` variables.

The probe ``python -m readafterwrite.experiment`` is the end-to-end drill;
these tests pin the individual invariants the drill relies on.
"""

from __future__ import annotations

import asyncio
import math
import os
from pathlib import Path
import sys
import time

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from readafterwrite import (  # noqa: E402
    GateStatus,
    ReadAfterWriteGateway,
    Receipt,
    Side,
    SideView,
    WaitReason,
    decide_gate,
    resolve_dsn,
)
from readafterwrite.experiment import main as experiment_main  # noqa: E402
from readafterwrite.store import SideStore  # noqa: E402


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Pure protocol
# ---------------------------------------------------------------------------

def _view(side=Side.NEW, present=True, version=1):
    return SideView(side=side, present=present, version=version if present else None)


def test_gate_absent_is_explicit_waiting_not_empty():
    decision = decide_gate(
        number="N", target=Side.NEW, required_version=3,
        view=_view(present=False),
    )
    assert decision.status is GateStatus.WAITING
    assert decision.reason is WaitReason.ABSENT
    assert decision.observed_version is None
    assert decision.row is None


def test_gate_older_generation_is_waiting_and_keeps_stale_row():
    stale_row = {"number": "N", "version": 1, "payload": "old"}
    decision = decide_gate(
        number="N", target=Side.NEW, required_version=2,
        view=_view(version=1), row=stale_row,
    )
    assert decision.status is GateStatus.WAITING
    assert decision.reason is WaitReason.BEHIND
    assert decision.observed_version == 1
    # The stale row is retained as evidence but must not be the answer.
    assert decision.row["payload"] == "old"


def test_gate_equal_or_newer_is_ready():
    for observed in (2, 5):
        decision = decide_gate(
            number="N", target=Side.NEW, required_version=2,
            view=_view(version=observed),
        )
        assert decision.status is GateStatus.READY
        assert decision.reason is WaitReason.VISIBLE


def test_cutover_state_bumps_generation_and_moves_both_pointers():
    state = ReadAfterWriteGateway.memory().state
    assert state.write_side is Side.OLD and state.read_side is Side.OLD
    generation = state.switch(Side.NEW, note="cut")
    assert generation == 1
    assert state.write_side is Side.NEW and state.read_side is Side.NEW
    assert state.history[-1] == (1, "old->new", "cut")
    state.switch(Side.OLD, note="back")
    assert state.generation == 2 and state.write_side is Side.OLD


def test_ledger_remembers_highest_receipt():
    gw = ReadAfterWriteGateway.memory()
    first = Receipt("N", 1, Side.OLD)
    second = Receipt("N", 2, Side.OLD)
    gw.ledger.remember(first)
    gw.ledger.remember(second)
    assert gw.ledger.get("N").version == 2
    run(gw.aclose())


# ---------------------------------------------------------------------------
# Gateway against the in-memory twin
# ---------------------------------------------------------------------------

def test_confirm_then_query_on_origin_is_ready():
    gw = ReadAfterWriteGateway.memory()
    receipt = run(gw.confirm("C-1", "payload-1"))
    decision = run(gw.query("C-1"))
    assert receipt.version == 1 and receipt.origin is Side.OLD
    assert decision.is_ready
    assert decision.target is Side.OLD
    assert decision.observed_version == 1
    run(gw.aclose())


def test_confirmed_number_on_other_side_waits_then_copies_to_ready():
    gw = ReadAfterWriteGateway.memory()
    receipt = run(gw.confirm("C-2", "payload-2"))
    waiting = run(gw.query("C-2", target=Side.NEW))
    assert waiting.status is GateStatus.WAITING
    assert waiting.reason is WaitReason.ABSENT

    copied = run(gw.replicate_once(Side.OLD, Side.NEW))
    assert copied == 1
    resolved = run(gw.wait_ready("C-2", target=Side.NEW, timeout=2.0))
    assert resolved.is_ready and resolved.observed_version == 1
    run(gw.aclose())


def test_stale_version_is_blocked_and_dual_status_is_honest():
    gw = ReadAfterWriteGateway.memory()
    stale = "STALE"
    v1 = run(gw.confirm_version(stale, 1, "v1-old", side=Side.OLD))
    run(gw.replicate_once(Side.OLD, Side.NEW))
    assert run(gw.query(stale, target=Side.NEW, required_version=1)).is_ready

    v2 = run(gw.confirm_version(stale, 2, "v2-new", side=Side.OLD))
    blocked = run(gw.query(stale, target=Side.NEW, required_version=2))
    assert blocked.status is GateStatus.WAITING
    assert blocked.reason is WaitReason.BEHIND
    assert blocked.observed_version == 1
    assert blocked.row["payload"] == "v1-old"

    # After the drill cutover the customer read is routed to NEW.
    gw.state.route_reads_to(Side.NEW)
    strict = run(gw.customer_read(stale, allow_origin_fallback=False))
    assert not strict.delivered and strict.status is GateStatus.WAITING

    fallback = run(gw.customer_read(stale, allow_origin_fallback=True))
    assert fallback.delivered
    assert fallback.served_side is Side.OLD
    assert fallback.routed.reason is WaitReason.BEHIND

    views = run(gw.inspect(stale))
    assert views[Side.OLD].version == 2
    assert views[Side.NEW].version == 1

    run(gw.replicate_once(Side.OLD, Side.NEW))
    ready = run(gw.wait_ready(stale, target=Side.NEW, required_version=2, timeout=2))
    assert ready.is_ready and ready.row["payload"] == "v2-new"
    run(gw.aclose())


def test_cutover_expires_pool_generations_on_both_stores():
    gw = ReadAfterWriteGateway.memory()
    generation = run(gw.cutover(Side.NEW, note="drill"))
    assert generation == 1
    assert gw.state.read_side is Side.NEW
    assert gw.stores[Side.OLD].expire_calls == 1
    assert gw.stores[Side.NEW].expire_calls == 1
    run(gw.aclose())


def test_switch_back_with_bidirectional_copy_satisfies_all():
    gw = ReadAfterWriteGateway.memory()
    old_receipt = run(gw.confirm("O-1", "old-write", side=Side.OLD))
    run(gw.cutover(Side.NEW))
    new_receipt = run(gw.confirm("N-1", "new-write", side=Side.NEW))

    run(gw.replicate_once(Side.OLD, Side.NEW))
    run(gw.replicate_once(Side.NEW, Side.OLD))

    assert run(gw.query(old_receipt.number, target=Side.NEW,
                        required_version=old_receipt.version)).is_ready
    assert run(gw.query(new_receipt.number, target=Side.OLD,
                        required_version=new_receipt.version)).is_ready

    run(gw.cutover(Side.OLD))
    assert run(gw.wait_ready(new_receipt.number, target=Side.OLD,
                             required_version=new_receipt.version, timeout=2)).is_ready
    run(gw.aclose())


def test_experiment_memory_drill_exits_zero():
    exit_code = experiment_main([
        "--backend", "memory", "--quick",
        "--sample-settle", "0.1",
        "--pressure-lanes", "2", "--readers", "2",
    ])
    assert exit_code == 0


# ---------------------------------------------------------------------------
# Live dual PostgreSQL (official lab or explicit DSNs)
# ---------------------------------------------------------------------------

def _live_dsns():
    if not (os.environ.get("T13_OLD_DSN") or os.environ.get("LAB_OLD_HOST")):
        return None, None
    return resolve_dsn(Side.OLD), resolve_dsn(Side.NEW)


LIVE_OLD_DSN, LIVE_NEW_DSN = _live_dsns()
requires_live_pg = pytest.mark.skipif(
    LIVE_OLD_DSN is None or LIVE_NEW_DSN is None,
    reason="set T13_OLD_DSN/T13_NEW_DSN or LAB_OLD_HOST/LAB_NEW_HOST for live PG tests",
)


@requires_live_pg
def test_live_dual_pg_visibility_gate_cutover_and_p99():
    async def scenario():
        old_store = await SideStore(Side.OLD, LIVE_OLD_DSN, min_size=1, max_size=8).connect()
        new_store = await SideStore(Side.NEW, LIVE_NEW_DSN, min_size=1, max_size=8).connect()
        gw = ReadAfterWriteGateway(old_store, new_store)
        await gw.install_schema()
        run_id = f"pytest-{os.getpid()}-{int(time.time() * 1000)}"
        try:
            receipt = await gw.confirm(f"{run_id}-ok", "live-payload")
            own = await gw.query(receipt.number)
            assert own.is_ready and own.target is Side.OLD

            missing = await gw.query(receipt.number, target=Side.NEW)
            assert missing.status is GateStatus.WAITING
            assert missing.reason is WaitReason.ABSENT

            assert await gw.replicate_once(Side.OLD, Side.NEW) >= 1
            resolved = await gw.wait_ready(
                receipt.number, target=Side.NEW, timeout=15.0
            )
            assert resolved.is_ready and resolved.observed_version >= 1

            # Stale-generation gate on real PostgreSQL.
            stale = f"{run_id}-stale"
            await gw.confirm_version(stale, 1, "v1", side=Side.OLD)
            await gw.replicate_once(Side.OLD, Side.NEW)
            await gw.confirm_version(stale, 2, "v2", side=Side.OLD)
            blocked = await gw.query(stale, target=Side.NEW, required_version=2)
            assert blocked.status is GateStatus.WAITING
            assert blocked.reason is WaitReason.BEHIND
            await gw.replicate_once(Side.OLD, Side.NEW)
            ready = await gw.wait_ready(stale, target=Side.NEW,
                                        required_version=2, timeout=15.0)
            assert ready.is_ready and ready.row["payload"] == "v2"

            # Small-query P99 under concurrent confirming writers.
            latencies = []

            async def writer():
                for i in range(40):
                    await gw.confirm(f"{run_id}-load-{i}", f"load-{i}")
                    await asyncio.sleep(0.002)

            writer_task = asyncio.create_task(writer())
            numbers = [f"{run_id}-ok", stale] + [f"{run_id}-load-{i}" for i in range(40)]
            for _ in range(300):
                number = numbers[_ % len(numbers)]
                start = time.perf_counter()
                decision = await gw.query(number)
                latencies.append((time.perf_counter() - start) * 1000.0)
                assert decision.status in (GateStatus.READY, GateStatus.WAITING)
            await writer_task
            await gw.replicate_once(Side.OLD, Side.NEW)

            ordered = sorted(latencies)
            p99 = ordered[math.ceil(len(ordered) * 0.99) - 1]
            print(f"\nT13_LIVE_P99 samples={len(latencies)} p99_ms={p99:.3f}")
            assert p99 < 65.0, f"small-query P99 {p99:.2f}ms >= 65ms"
        finally:
            await gw.aclose()

    asyncio.run(scenario())

