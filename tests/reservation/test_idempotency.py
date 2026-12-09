"""Exactly-once occupancy and idempotent retries."""

from __future__ import annotations

import asyncio

import pytest

from reservation import (
    ReservationOutcome,
    ReservationState,
)

from .conftest import make_request


async def test_first_reservation_confirms(service, db):
    outcome = await service.reserve(make_request("R1"))
    assert outcome is ReservationOutcome.CONFIRMED
    assert await service.get_state("R1") is ReservationState.CONFIRMED


async def test_retry_same_id_is_duplicate_and_occupies_once(service, db):
    request = make_request("R1")
    first = await service.reserve(request)
    second = await service.reserve(request)
    third = await service.reserve(request)

    assert first is ReservationOutcome.CONFIRMED
    assert second is ReservationOutcome.DUPLICATE
    assert third is ReservationOutcome.DUPLICATE

    # Exactly one row, occupying the slot a single time.
    rows = [r for r in db._rows.values() if r.reservation_id == "R1"]
    assert len(rows) == 1
    owners = await db.confirmed_owner(request.resource_id, request.slot_start)
    assert owners == "R1"


async def test_duplicate_does_not_take_second_time_slot(service):
    request = make_request("R1", hour=10)
    await service.reserve(request)
    # A retry carrying the same id must never open another slot.
    await service.reserve(request)
    other = make_request("R99", hour=11)
    await service.reserve(other)

    confirmed = [r for r in service._db._rows.values() if r.state.is_confirmed]
    by_slot = {(r.resource_id, r.slot_start): r.reservation_id for r in confirmed}
    assert by_slot[(request.resource_id, request.slot_start)] == "R1"
    assert by_slot[(other.resource_id, other.slot_start)] == "R99"


async def test_different_id_same_slot_is_hard_conflict(service, receipts):
    await service.reserve(make_request("R1"))
    conflict = await service.reserve_with_receipt(make_request("R2"))

    assert conflict.outcome is ReservationOutcome.CONFLICT
    assert conflict.owner_reservation == "R1"
    # The losing reservation must not create a second occupancy.
    assert await service.get_state("R1") is ReservationState.CONFIRMED


async def test_conflict_and_duplicate_keep_distinct_receipts(service, receipts):
    await service.reserve(make_request("R1"))
    duplicate = await service.reserve_with_receipt(make_request("R1"))
    conflict = await service.reserve_with_receipt(make_request("R2"))

    assert duplicate.outcome is ReservationOutcome.DUPLICATE
    assert conflict.outcome is ReservationOutcome.CONFLICT
    # Stored receipts stay separated by reservation number.
    assert (await receipts.get("R1")).outcome is ReservationOutcome.DUPLICATE
    assert (await receipts.get("R2")).outcome is ReservationOutcome.CONFLICT


async def test_non_conflicting_writes_all_succeed(service):
    outcomes = await asyncio.gather(
        *[
            service.reserve(make_request(f"R{i}", hour=i))
            for i in range(20)
        ]
    )
    assert all(o is ReservationOutcome.CONFIRMED for o in outcomes)


@pytest.mark.parametrize("writers", [8, 32, 64])
async def test_concurrent_same_id_single_occupancy(service, db, writers):
    request = make_request("HOT-1")
    outcomes = await asyncio.gather(
        *[service.reserve(request) for _ in range(writers)]
    )

    confirmed = sum(o is ReservationOutcome.CONFIRMED for o in outcomes)
    duplicates = sum(o is ReservationOutcome.DUPLICATE for o in outcomes)
    assert confirmed == 1
    assert duplicates == writers - 1
    # One physical row and one slot owner.
    assert len(db._rows) == 1
    assert await db.confirmed_owner(
        request.resource_id, request.slot_start
    ) == "HOT-1"


async def test_concurrent_distinct_ids_one_slot_one_winner(service, db):
    request_kwargs = [
        (f"C{i}", "shared-resource", 15) for i in range(50)
    ]
    outcomes = await asyncio.gather(
        *[
            service.reserve(make_request(rid, resource_id=res, hour=hour))
            for rid, res, hour in request_kwargs
        ]
    )
    confirmed = [o for o in outcomes if o is ReservationOutcome.CONFIRMED]
    conflicts = [o for o in outcomes if o is ReservationOutcome.CONFLICT]
    assert len(confirmed) == 1
    assert len(conflicts) == 49
