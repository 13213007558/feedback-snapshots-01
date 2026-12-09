"""Cross-database cutover: every reservation number reaches a terminal state."""

from __future__ import annotations

from reservation import (
    CutoverRouter,
    CutoverTopology,
    FaultInjectingGateway,
    InMemoryReservationDB,
    InMemoryReceiptStore,
    RecoveryCoordinator,
    ReservationOutcome,
    ReservationService,
)

from .conftest import make_request


async def test_router_writes_new_and_falls_back_to_legacy():
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()
    router = CutoverRouter(CutoverTopology(current=new_db, legacy=old_db))

    old_service = ReservationService(old_db)
    await old_service.reserve(make_request("OLD-1", resource_id="r"))
    await new_db_confirmed(new_db, "NEW-1")

    found_old, gateway_old = await router.locate("OLD-1")
    found_new, gateway_new = await router.locate("NEW-1")
    assert found_old.reservation_id == "OLD-1" and gateway_old is old_db
    assert found_new.reservation_id == "NEW-1" and gateway_new is new_db
    missing, missing_gw = await router.locate("MISSING")
    assert missing is None and missing_gw is None
    assert router.write_store is new_db


async def new_db_confirmed(db, reservation_id):
    service = ReservationService(db)
    await service.reserve(make_request(reservation_id, resource_id="r", hour=2))


async def test_cutover_recovery_settles_pending_in_both_stores():
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()

    old_gateway = FaultInjectingGateway(old_db)
    old_gateway.fail_commit_in_doubt(1)
    await ReservationService(old_gateway).reserve(
        make_request("OLD-DOUBT", hour=3)
    )

    new_gateway = FaultInjectingGateway(new_db)
    new_gateway.fail_commit_in_doubt(1)
    await ReservationService(new_gateway).reserve(
        make_request("NEW-DOUBT", hour=4)
    )

    receipts = InMemoryReceiptStore()
    recovery = RecoveryCoordinator(
        new_db, legacy=old_db, receipt_sink=receipts
    )
    results = await recovery.recover_all_pending()
    ids = {r.reservation_id for r in results}
    assert ids == {"OLD-DOUBT", "NEW-DOUBT"}
    assert all(
        r.outcome is ReservationOutcome.RECOVERED_ABORTED for r in results
    )

    # Both numbers are now queryable and terminal through one coordinator.
    for rid in ids:
        receipt = await recovery.query(rid)
        assert receipt.outcome is ReservationOutcome.RECOVERED_ABORTED
    assert not await old_db.list_pending()
    assert not await new_db.list_pending()


async def test_cutover_legacy_commit_landed_is_recovered_confirmed():
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(old_db)
    gateway.fail_commit_in_doubt(1)
    service = ReservationService(gateway)
    request = make_request("OLD-LANDED", hour=5)
    await service.reserve(request)
    # The legacy server actually committed before the client lost connection.
    await old_db.confirm("OLD-LANDED")

    recovery = RecoveryCoordinator(new_db, legacy=old_db)
    result = await recovery.recover_one("OLD-LANDED")
    assert result.outcome is ReservationOutcome.RECOVERED_CONFIRMED
    receipt = await recovery.query("OLD-LANDED")
    assert receipt.outcome is ReservationOutcome.RECOVERED_CONFIRMED
    assert await old_db.confirmed_owner(
        request.resource_id, request.slot_start
    ) == "OLD-LANDED"


async def test_receipts_never_blend_across_databases():
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()
    receipts = InMemoryReceiptStore()

    old_service = ReservationService(old_db, receipt_store=receipts)
    new_service = ReservationService(new_db, receipt_store=receipts)

    await old_service.reserve(make_request("A", hour=6))
    conflict_request = make_request("B", hour=6)
    await old_service.reserve(conflict_request)  # conflict in old store
    await new_service.reserve(make_request("C", hour=7))

    receipt_a = await receipts.get("A")
    receipt_b = await receipts.get("B")
    receipt_c = await receipts.get("C")
    assert receipt_a.outcome is ReservationOutcome.CONFIRMED
    assert receipt_b.outcome is ReservationOutcome.CONFLICT
    assert receipt_c.outcome is ReservationOutcome.CONFIRMED
    # Each reservation number maps to exactly one receipt category.
    assert len({r.reservation_id for r in receipts.all().values()}) == 3


async def test_terminal_state_holds_across_repeated_recovery():
    new_db = InMemoryReservationDB()
    old_db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(old_db)
    gateway.fail_commit_in_doubt(1)
    await ReservationService(gateway).reserve(make_request("STABLE", hour=8))

    recovery = RecoveryCoordinator(new_db, legacy=old_db)
    first = await recovery.recover_one("STABLE")
    second = await recovery.recover_one("STABLE")
    assert first.outcome is second.outcome
    state = await ReservationService(old_db).get_state("STABLE")
    assert state.is_terminal
