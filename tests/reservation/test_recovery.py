"""Retriable failures, in-doubt submissions and recovery."""

from __future__ import annotations

import pytest

from reservation import (
    FaultInjectingGateway,
    InMemoryReservationDB,
    InMemoryReceiptStore,
    RecoveryCoordinator,
    ReservationOutcome,
    ReservationService,
    ReservationState,
    TransientConnectionError,
    UnknownReservationError,
)

from .conftest import make_request


async def test_transient_failure_is_retriable_and_commits_on_retry():
    db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(db)
    gateway.fail_once("insert_pending", TransientConnectionError("timeout"))
    service = ReservationService(gateway)

    request = make_request("T1")
    first = await service.reserve(request)
    assert first is ReservationOutcome.RETRYABLE
    # Nothing was committed, so the slot is still free.
    assert await db.confirmed_owner(
        request.resource_id, request.slot_start
    ) is None

    second = await service.reserve(request)
    assert second is ReservationOutcome.CONFIRMED
    assert await service.get_state("T1") is ReservationState.CONFIRMED


async def test_repeated_transient_failures_never_occupy_slot():
    db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(db)
    gateway.fail_times("insert_pending", times=3)
    service = ReservationService(gateway)
    request = make_request("T2")

    for _ in range(3):
        outcome = await service.reserve(request)
        assert outcome is ReservationOutcome.RETRYABLE
    assert gateway.pending_faults == 0
    assert await service.reserve(request) is ReservationOutcome.CONFIRMED
    assert len(db._rows) == 1


async def test_commit_time_failure_becomes_in_doubt():
    db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(1)
    service = ReservationService(gateway)
    request = make_request("D1")

    outcome = await service.reserve(request)
    assert outcome is ReservationOutcome.IN_DOUBT
    assert await service.get_state("D1") is ReservationState.PENDING
    # The pending row exists but does not count as a slot occupant.
    assert await db.confirmed_owner(
        request.resource_id, request.slot_start
    ) is None


async def test_in_doubt_retry_does_not_open_second_slot():
    db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(1)
    service = ReservationService(gateway)
    request = make_request("D2")

    await service.reserve(request)
    # While unresolved, repeated submissions report in-doubt, never a new slot.
    again = await service.reserve(request)
    assert again is ReservationOutcome.IN_DOUBT
    assert len(db._rows) == 1


async def test_recovery_marks_uncommitted_in_doubt_as_aborted():
    db = InMemoryReservationDB()
    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(1)
    service = ReservationService(gateway)
    receipts = InMemoryReceiptStore()
    recovery = RecoveryCoordinator(db, receipt_sink=receipts)

    await service.reserve(make_request("D3"))
    result = await recovery.recover_one("D3")
    assert result.outcome is ReservationOutcome.RECOVERED_ABORTED
    assert result.previous_state is ReservationState.PENDING
    assert await service.get_state("D3") is (
        ReservationState.RECOVERED_ABORTED
    )
    # Recovery produces a fresh, distinctly-categorised receipt.
    receipt = await receipts.get("D3")
    assert receipt.outcome is ReservationOutcome.RECOVERED_ABORTED


async def test_recovery_recognises_commit_that_actually_landed(db):
    # Simulate the server committing even though the client saw a failure:
    # mark the pending reservation confirmed out-of-band, then recover.
    service = ReservationService(db)
    receipts = InMemoryReceiptStore()
    recovery = RecoveryCoordinator(db, receipt_sink=receipts)

    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(1)
    failing_service = ReservationService(gateway)
    request = make_request("D4")
    await failing_service.reserve(request)

    # Server side actually applied the commit before the connection dropped.
    await db.confirm("D4")
    result = await recovery.recover_one("D4")
    assert result.outcome is ReservationOutcome.RECOVERED_CONFIRMED
    assert await service.get_state("D4") is (
        ReservationState.RECOVERED_CONFIRMED
    )
    assert await db.confirmed_owner(
        request.resource_id, request.slot_start
    ) == "D4"


async def test_query_resolves_pending_on_demand(db):
    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(1)
    await ReservationService(gateway).reserve(make_request("D5"))
    recovery = RecoveryCoordinator(db)

    receipt = await recovery.query("D5")
    assert receipt.outcome is ReservationOutcome.RECOVERED_ABORTED
    # A second query is stable and terminal.
    again = await recovery.query("D5")
    assert again.outcome is receipt.outcome


async def test_recover_all_pending_settles_every_number(db):
    gateway = FaultInjectingGateway(db)
    gateway.fail_commit_in_doubt(5)
    service = ReservationService(gateway)
    for i in range(5):
        out = await service.reserve(make_request(f"P{i}", hour=i))
        assert out is ReservationOutcome.IN_DOUBT

    recovery = RecoveryCoordinator(db)
    results = await recovery.recover_all_pending()
    assert len(results) == 5
    assert all(
        r.outcome is ReservationOutcome.RECOVERED_ABORTED for r in results
    )
    assert not await db.list_pending()


async def test_unknown_reservation_raises(db):
    recovery = RecoveryCoordinator(db)
    with pytest.raises(UnknownReservationError):
        await recovery.query("nope")
    with pytest.raises(UnknownReservationError):
        await ReservationService(db).get_state("nope")


async def test_each_state_is_distinct_and_terminal():
    assert ReservationState.PENDING.is_terminal is False
    for state in (
        ReservationState.CONFIRMED,
        ReservationState.REJECTED,
        ReservationState.RECOVERED_CONFIRMED,
        ReservationState.RECOVERED_ABORTED,
    ):
        assert state.is_terminal
    # The three feedback categories never compare equal.
    values = {
        ReservationOutcome.CONFLICT,
        ReservationOutcome.RETRYABLE,
        ReservationOutcome.IN_DOUBT,
    }
    assert len(values) == 3
