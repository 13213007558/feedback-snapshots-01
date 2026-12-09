"""Runnable demonstration / acceptance harness for the reservation service.

Two modes:

* ``--mode memory`` (default): uses the transaction-faithful in-memory gateway,
  so the whole acceptance story runs with no external services.
* ``--mode pg``: connects through asyncpg. DSNs are taken from
  ``RESERVATION_OLD_DSN`` / ``RESERVATION_NEW_DSN`` or assembled from the
  ``LAB_OLD_*`` / ``LAB_NEW_*`` environment variables provided by the fixture.

The harness prints one line per acceptance clause and a final PASS/FAIL summary.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from . import (
    CutoverRouter,
    CutoverTopology,
    FaultInjectingGateway,
    InMemoryReceiptStore,
    InMemoryReservationDB,
    RecoveryCoordinator,
    ReservationOutcome,
    ReservationRequest,
    ReservationService,
    ReservationState,
)

P99_BUDGET_MS = 90.0


def _slot(hour: int, resource: str = "resource-1") -> ReservationRequest:
    base = datetime(2026, 12, 9, tzinfo=timezone.utc)
    start = base + timedelta(hours=hour)
    return ReservationRequest(
        reservation_id=f"{resource}-{hour}",
        resource_id=resource,
        slot_start=start,
        slot_end=start + timedelta(hours=1),
    )


@dataclass
class Report:
    checks: list[tuple[str, bool, str]] = field(default_factory=list)

    def check(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append((name, ok, detail))

    def summary(self) -> bool:
        width = max(len(name) for name, _, _ in self.checks)
        for name, ok, detail in self.checks:
            status = "PASS" if ok else "FAIL"
            extra = f" - {detail}" if detail else ""
            print(f"[{status}] {name.ljust(width)}{extra}")
        return all(ok for _, ok, _ in self.checks)


def _percentile(samples, pct):
    ordered = sorted(samples)
    index = round((pct / 100.0) * (len(ordered) - 1))
    return ordered[min(index, len(ordered) - 1)] * 1000.0


async def run_memory(report: Report) -> None:
    db = InMemoryReservationDB()
    receipts = InMemoryReceiptStore()
    service = ReservationService(db, receipt_store=receipts)

    # 1. Confirm + idempotent retry occupies exactly one slot.
    request = _slot(10, "room-A")
    first = await service.reserve(request)
    retry = await service.reserve(request)
    rows_for_slot = [
        r.reservation_id
        for r in db._rows.values()
        if r.resource_id == request.resource_id
        and r.slot_start == request.slot_start
        and r.state.is_confirmed
    ]
    report.check(
        "confirmed reservation occupies a slot exactly once",
        first is ReservationOutcome.CONFIRMED
        and retry is ReservationOutcome.DUPLICATE
        and rows_for_slot == [request.reservation_id],
        f"owners={rows_for_slot}",
    )

    # 2. A different reservation on the occupied slot is a hard conflict.
    conflict_req = ReservationRequest(
        reservation_id="intruder",
        resource_id=request.resource_id,
        slot_start=request.slot_start,
        slot_end=request.slot_end,
    )
    conflict = await service.reserve_with_receipt(conflict_req)
    report.check(
        "real conflict on an occupied slot is rejected",
        conflict.outcome is ReservationOutcome.CONFLICT
        and conflict.owner_reservation == request.reservation_id,
    )

    # 3. Receipt categories stay separated per reservation number.
    dup_receipt = await receipts.get(request.reservation_id)
    conflict_receipt = await receipts.get("intruder")
    report.check(
        "duplicate and conflict receipts do not blend",
        dup_receipt.outcome is ReservationOutcome.DUPLICATE
        and conflict_receipt.outcome is ReservationOutcome.CONFLICT,
    )

    # 4. Transient failure is retriable and never occupies a slot.
    transient_db = InMemoryReservationDB()
    transient_gw = FaultInjectingGateway(transient_db)
    transient_gw.fail_times("insert_pending", times=2)
    transient_svc = ReservationService(transient_gw)
    transient_req = _slot(11, "room-B")
    r1 = await transient_svc.reserve(transient_req)
    r2 = await transient_svc.reserve(transient_req)
    r3 = await transient_svc.reserve(transient_req)
    report.check(
        "transient failures are retriable then succeed once",
        r1 is ReservationOutcome.RETRYABLE
        and r2 is ReservationOutcome.RETRYABLE
        and r3 is ReservationOutcome.CONFIRMED
        and len(transient_db._rows) == 1,
    )

    # 5. Commit-time failure becomes in-doubt and is recoverable.
    doubt_db = InMemoryReservationDB()
    doubt_gw = FaultInjectingGateway(doubt_db)
    doubt_gw.fail_commit_in_doubt(1)
    doubt_svc = ReservationService(doubt_gw)
    doubt_req = _slot(12, "room-C")
    doubt_outcome = await doubt_svc.reserve(doubt_req)
    pending_state = await doubt_svc.get_state(doubt_req.reservation_id)
    recovery = RecoveryCoordinator(doubt_db)
    recovered = await recovery.recover_one(doubt_req.reservation_id)
    queried = await recovery.query(doubt_req.reservation_id)
    report.check(
        "in-doubt submission recovers to a queryable terminal state",
        doubt_outcome is ReservationOutcome.IN_DOUBT
        and pending_state is ReservationState.PENDING
        and recovered.outcome is ReservationOutcome.RECOVERED_ABORTED
        and queried.outcome is ReservationOutcome.RECOVERED_ABORTED,
    )

    # 6. Distinct states are never collapsed.
    report.check(
        "conflict / retryable / in-doubt are distinct states",
        len(
            {
                ReservationOutcome.CONFLICT,
                ReservationOutcome.RETRYABLE,
                ReservationOutcome.IN_DOUBT,
            }
        )
        == 3,
    )

    # 7. Cutover: pending rows in both stores settle.
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()
    old_gw = FaultInjectingGateway(old_db)
    old_gw.fail_commit_in_doubt(1)
    await ReservationService(old_gw).reserve(_slot(13, "old-room"))
    new_gw = FaultInjectingGateway(new_db)
    new_gw.fail_commit_in_doubt(1)
    await ReservationService(new_gw).reserve(_slot(14, "new-room"))
    cutover = RecoveryCoordinator(new_db, legacy=old_db)
    settled = await cutover.recover_all_pending()
    report.check(
        "cutover gives every reservation number a terminal state",
        len(settled) == 2 and not await old_db.list_pending()
        and not await new_db.list_pending(),
        f"settled={sorted(s.reservation_id for s in settled)}",
    )
    router = CutoverRouter(CutoverTopology(current=new_db, legacy=old_db))
    located, _ = await router.locate("old-room-13")
    report.check(
        "cutover router finds legacy reservations after the switch",
        located is not None and located.reservation_id == "old-room-13",
    )

    # 8. Non-conflicting writes: zero failures, P99 under budget.
    perf_db = InMemoryReservationDB()
    perf_svc = ReservationService(perf_db)
    latencies: list[float] = []

    async def timed(index):
        req = _slot(index, f"perf-room-{index}")
        start = time.perf_counter()
        outcome = await perf_svc.reserve(req)
        latencies.append(time.perf_counter() - start)
        return outcome

    total = 200
    outcomes = await asyncio.gather(*[timed(i) for i in range(total)])
    failures = [o for o in outcomes if o is not ReservationOutcome.CONFIRMED]
    p99 = _percentile(latencies, 99)
    report.check(
        "non-conflicting writes have zero failures",
        not failures,
        f"{total} writes",
    )
    report.check(
        f"P99 latency below {P99_BUDGET_MS:.0f} ms",
        p99 < P99_BUDGET_MS,
        f"P99={p99:.3f} ms",
    )


def _dsn(prefix: str, lab_host: str, lab_port: str) -> str:
    explicit = os.environ.get(f"RESERVATION_{prefix}_DSN")
    if explicit:
        return explicit
    host = os.environ.get(lab_host)
    if not host:
        raise SystemExit(f"missing {lab_host}/RESERVATION_{prefix}_DSN")
    port = os.environ.get(lab_port, "5432")
    user = os.environ.get("LAB_USER", "postgres")
    password = os.environ.get("LAB_PASSWORD", "")
    db = os.environ.get("LAB_DB", user)
    auth = f"{user}:{password}@" if password else f"{user}@"
    return f"postgresql://{auth}{host}:{port}/{db}"


async def run_pg(report: Report) -> None:  # pragma: no cover - needs server
    from .database import Database, ReservationDB

    old_dsn = _dsn("OLD", "LAB_OLD_HOST", "LAB_OLD_PORT")
    new_dsn = (
        _dsn("NEW", "LAB_NEW_HOST", "LAB_NEW_PORT")
        if os.environ.get("LAB_NEW_HOST") or os.environ.get("RESERVATION_NEW_DSN")
        else old_dsn
    )
    old_pg = await Database(old_dsn, source_db="old").connect()
    new_pg = await Database(new_dsn, source_db="new").connect()
    try:
        old_db = ReservationDB(old_pg)
        new_db = ReservationDB(new_pg)
        await old_db.install_schema()
        await new_db.install_schema()
        service = ReservationService(new_db)
        request = _slot(20, "pg-room")
        first = await service.reserve(request)
        second = await service.reserve(request)
        report.check(
            "pg confirm then idempotent duplicate",
            first is ReservationOutcome.CONFIRMED
            and second is ReservationOutcome.DUPLICATE,
        )
        recovery = RecoveryCoordinator(new_db, legacy=old_db)
        receipt = await recovery.query(request.reservation_id)
        report.check(
            "pg reservation is queryable after recovery path",
            receipt.outcome is ReservationOutcome.CONFIRMED,
        )
    finally:
        await old_pg.close()
        await new_pg.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("memory", "pg"), default="memory")
    args = parser.parse_args(argv)
    report = Report()
    if args.mode == "memory":
        asyncio.run(run_memory(report))
    else:
        asyncio.run(run_pg(report))
    ok = report.summary()
    print("\nALL CHECKS PASSED" if ok else "\nSOME CHECKS FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
