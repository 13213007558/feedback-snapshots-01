from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import create_async_engine

from apscheduler import ConflictPolicy, Schedule
from apscheduler.abc import DataStore
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.datastores.sqlalchemy import SQLAlchemyDataStore
from apscheduler.eventbrokers.local import LocalEventBroker
from apscheduler.triggers.date import DateTrigger

pytestmark = pytest.mark.anyio


@pytest.fixture(params=["memory", "sqlite"])
def managed_store(request, tmp_path: Path):
    if request.param == "memory":
        yield MemoryDataStore()
    else:
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/managed.db")
        try:
            yield SQLAlchemyDataStore(engine, start_from_scratch=True)
        finally:
            engine.sync_engine.dispose()


async def _make_schedule(
    schedule_id: str, *, managed_by: str | None = None, override: str | None = None
) -> Schedule:
    trigger = DateTrigger(datetime.now(UTC))
    schedule = Schedule(
        id=schedule_id,
        task_id="shared-task",
        trigger=trigger,
        job_executor="threadpool",
        managed_by=managed_by,
        managed_executor_override=override,
    )
    schedule.next_fire_time = trigger.next()
    return schedule


@pytest.fixture
async def active_store(
    managed_store: DataStore, local_broker: LocalEventBroker
) -> DataStore:
    import logging
    from contextlib import AsyncExitStack

    async with AsyncExitStack() as exit_stack:
        await local_broker.start(exit_stack, logging.getLogger("test"))
        await managed_store.start(exit_stack, local_broker, logging.getLogger("test"))
        yield managed_store


async def test_managed_schedule_fields_round_trip(active_store: DataStore) -> None:
    schedule = await _make_schedule(
        "managed", managed_by="archive", override="threadpool"
    )
    await active_store.add_schedule(schedule, ConflictPolicy.exception)

    [stored] = await active_store.get_schedules()
    assert stored.managed_by == "archive"
    assert stored.managed_executor_override == "threadpool"


async def test_ordinary_schedule_has_no_managed_marker(active_store: DataStore) -> None:
    schedule = await _make_schedule("ordinary")
    await active_store.add_schedule(schedule, ConflictPolicy.exception)
    [stored] = await active_store.get_schedules()
    assert stored.managed_by is None
    assert stored.managed_executor_override is None


async def test_sqlalchemy_upgrades_existing_schedule_table(tmp_path: Path) -> None:
    """
    A data store created before managed scheduling existed must gain the new
    columns on startup, without losing existing schedule rows.
    """
    from contextlib import AsyncExitStack

    from sqlalchemy import text

    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/upgrade.db")
    broker = LocalEventBroker()
    try:
        async with AsyncExitStack() as exit_stack:
            await broker.start(exit_stack, __import__("logging").getLogger("test"))
            initial = SQLAlchemyDataStore(engine, start_from_scratch=True)
            await initial.start(
                exit_stack, broker, __import__("logging").getLogger("test")
            )

            # Simulate a schema predating managed scheduling.
            async with engine.begin() as conn:
                await conn.execute(
                    text("ALTER TABLE schedules DROP COLUMN managed_by")
                )
                await conn.execute(
                    text("ALTER TABLE schedules DROP COLUMN managed_executor_override")
                )

            upgraded = SQLAlchemyDataStore(engine)
            await upgraded.start(
                exit_stack, broker, __import__("logging").getLogger("test")
            )

            schedule = await _make_schedule("managed", managed_by="archive")
            await upgraded.add_schedule(schedule, ConflictPolicy.exception)
            [stored] = await upgraded.get_schedules()
            assert stored.managed_by == "archive"
    finally:
        await engine.dispose()
