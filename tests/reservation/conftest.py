"""Dependency-free asyncio support plus shared fixtures.

The repository has no pytest-asyncio dependency, so ``pytest_pyfunc_call`` runs
each ``async def`` test on a fresh event loop. All fixtures here are ordinary
sync objects whose async methods the tests await themselves.
"""

from __future__ import annotations

import asyncio
import inspect
from datetime import datetime, timedelta, timezone

import pytest

from reservation import (
    InMemoryReceiptStore,
    InMemoryReservationDB,
    ReservationRequest,
    ReservationService,
)


@pytest.fixture
def db():
    return InMemoryReservationDB()


@pytest.fixture
def receipts():
    return InMemoryReceiptStore()


@pytest.fixture
def service(db, receipts):
    return ReservationService(db, receipt_store=receipts)


def make_request(
    reservation_id: str,
    *,
    resource_id: str = "resource-1",
    hour: int = 10,
) -> ReservationRequest:
    base = datetime(2026, 12, 9, tzinfo=timezone.utc)
    start = base + timedelta(hours=hour)
    return ReservationRequest(
        reservation_id=reservation_id,
        resource_id=resource_id,
        slot_start=start,
        slot_end=start + timedelta(hours=1),
    )


def pytest_pyfunc_call(pyfuncitem):
    test_func = pyfuncitem.obj
    if not inspect.iscoroutinefunction(test_func):
        return None

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        sig = inspect.signature(test_func)
        kwargs = {
            name: value
            for name, value in pyfuncitem.funcargs.items()
            if name in sig.parameters
        }
        loop.run_until_complete(test_func(**kwargs))
    finally:
        loop.close()
    return True
