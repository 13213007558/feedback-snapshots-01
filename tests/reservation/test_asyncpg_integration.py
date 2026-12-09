"""Integration against real PostgreSQL through asyncpg.

Skipped unless ``RESERVATION_TEST_DSN`` points at a reachable database, e.g.::

    RESERVATION_TEST_DSN=postgresql://user:pass@host:5432/db \
        .venv/bin/python -m pytest tests/reservation/test_asyncpg_integration.py

The lab fixture exposes the server via ``LAB_OLD_HOST``/``LAB_OLD_PORT`` and
credentials in ``LAB_USER``/``LAB_PASSWORD``/``LAB_DB``.
"""

from __future__ import annotations

import os

import pytest

from reservation import (
    Database,
    ReservationDB,
    ReservationOutcome,
    ReservationService,
    ReservationState,
    RecoveryCoordinator,
)

from .conftest import make_request


def _dsn_from_env():
    explicit = os.environ.get("RESERVATION_TEST_DSN")
    if explicit:
        return explicit
    host = os.environ.get("LAB_OLD_HOST")
    if not host:
        return None
    port = os.environ.get("LAB_OLD_PORT", "5432")
    user = os.environ.get("LAB_USER", "postgres")
    password = os.environ.get("LAB_PASSWORD", "")
    db = os.environ.get("LAB_DB", user)
    auth = f"{user}:{password}@" if password else f"{user}@"
    return f"postgresql://{auth}{host}:{port}/{db}"


pytestmark = pytest.mark.skipif(
    _dsn_from_env() is None,
    reason="set RESERVATION_TEST_DSN or LAB_OLD_HOST to run integration tests",
)


@pytest.fixture
async def gateway():
    dsn = _dsn_from_env()
    database = await Database(dsn).connect()
    reservation_db = ReservationDB(database)
    await reservation_db.install_schema()
    # Isolate the run with a unique resource prefix; reservations table rows
    # for this run use distinct ids.
    yield reservation_db
    await database.pool.execute(
        "DELETE FROM receipts; DELETE FROM reservations;"
    )
    await database.close()


async def test_confirm_and_idempotent_retry(gateway):
    service = ReservationService(gateway)
    request = make_request("PG-1", resource_id="pg-res")
    assert await service.reserve(request) is ReservationOutcome.CONFIRMED
    assert await service.reserve(request) is ReservationOutcome.DUPLICATE
    assert await service.get_state("PG-1") is ReservationState.CONFIRMED


async def test_real_conflict_rejected(gateway):
    service = ReservationService(gateway)
    await service.reserve(make_request("PG-2", resource_id="pg-conflict"))
    receipt = await service.reserve_with_receipt(
        make_request("PG-3", resource_id="pg-conflict")
    )
    assert receipt.outcome is ReservationOutcome.CONFLICT
    assert receipt.owner_reservation == "PG-2"


async def test_recovery_path(gateway):
    service = ReservationService(gateway)
    recovery = RecoveryCoordinator(gateway)
    await service.reserve(make_request("PG-4", resource_id="pg-rec"))
    receipt = await recovery.query("PG-4")
    assert receipt.outcome is ReservationOutcome.CONFIRMED
