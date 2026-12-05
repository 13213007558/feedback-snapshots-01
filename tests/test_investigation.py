import asyncio
import functools
import typing

import pytest

from databases import Database
from databases.investigation import (
    AuthorizationCancelled,
    AuthorizationExpired,
    FixedClock,
    InvestigationGrant,
    InvestigationScanner,
    WaitPoint,
)


def async_adapter(wrapped_func):
    """Decorator used to run async test cases, matching the project convention."""

    @functools.wraps(wrapped_func)
    def run_sync(*args, **kwargs):
        loop = asyncio.new_event_loop()
        task = wrapped_func(*args, **kwargs)
        return loop.run_until_complete(task)

    return run_sync


@pytest.fixture
def database_url(tmp_path: typing.Any) -> str:
    return f"sqlite:///{tmp_path / 'investigation.db'}"


async def _seed(database: Database, count: int = 5) -> None:
    await database.execute(
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, text VARCHAR(100))"
    )
    await database.execute_many(
        query="INSERT INTO notes (id, text) VALUES (:id, :text)",
        values=[
            {"id": index, "text": f"note {index}"}
            for index in range(1, count + 1)
        ],
    )


async def _wait_for_round(wait_point: WaitPoint, expected_round: int) -> None:
    for _ in range(1000):
        if wait_point.round >= expected_round:
            return
        await asyncio.sleep(0)
    raise AssertionError(f"Wait point never reached round {expected_round}")


@async_adapter
async def test_streaming_keeps_rows_delivered_before_expiry(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            # Rows one and two are still allowed; the third must be withheld.
            scanner.hooks.row_loaded.arm(3)
            delivered: typing.List[int] = []

            async def consume() -> None:
                try:
                    async for record in scanner.iterate(
                        "SELECT id FROM notes ORDER BY id"
                    ):
                        delivered.append(record["id"])
                except AuthorizationExpired:
                    pass

            task = asyncio.create_task(consume())
            await _wait_for_round(scanner.hooks.row_loaded, 3)
            clock.advance(10)
            scanner.hooks.row_loaded.release(3)
            await task

            assert delivered == [1, 2]
            assert grant.is_valid() is False
            assert scanner.lease is not None
            assert scanner.lease.acquired is True
            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_expiry_while_iterator_open_before_first_row(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            scanner.hooks.iterator_opened.arm(1)

            async def consume() -> None:
                with pytest.raises(AuthorizationExpired):
                    async for _ in scanner.iterate(
                        "SELECT id FROM notes ORDER BY id"
                    ):
                        pass

            task = asyncio.create_task(consume())
            await _wait_for_round(scanner.hooks.iterator_opened, 1)
            assert scanner.lease is not None and scanner.lease.acquired is True
            clock.advance(10)
            scanner.hooks.iterator_opened.release(1)
            await task

            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_fetch_all_expires_at_return_boundary(database_url: str) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            # All rows have been collected, but the grant is checked once more
            # at the return boundary before the ordinary result is handed back.
            scanner.hooks.before_return.arm(1)

            async def fetch() -> None:
                with pytest.raises(AuthorizationExpired):
                    await scanner.fetch_all("SELECT id FROM notes ORDER BY id")

            task = asyncio.create_task(fetch())
            await _wait_for_round(scanner.hooks.before_return, 1)
            clock.advance(10)
            scanner.hooks.before_return.release(1)
            await task

            assert scanner.lease is not None
            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_fetch_all_returns_everything_while_grant_valid(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            records = await scanner.fetch_all("SELECT id FROM notes ORDER BY id")

            assert [record["id"] for record in records] == [1, 2, 3, 4, 5]
            assert scanner.lease is not None
            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_caller_break_closes_cursor_and_releases_lease(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            delivered: typing.List[int] = []
            iterator = scanner.iterate("SELECT id FROM notes ORDER BY id")
            async for record in iterator:
                delivered.append(record["id"])
                if record["id"] == 2:
                    break
            # The caller ends the scan early, so it closes the iterator while
            # the connection is still open.
            await iterator.aclose()

            assert scanner.lease is not None
            assert scanner.lease.released is True
            assert len(close_events) == 1
            assert grant.is_valid() is True
            # Rows already in hand are retained; the scan simply stopped early.
            assert delivered == [1, 2]


@async_adapter
async def test_task_cancellation_releases_lease(database_url: str) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            scanner.hooks.row_loaded.arm(1)

            async def consume() -> None:
                async for _ in scanner.iterate("SELECT id FROM notes ORDER BY id"):
                    await asyncio.sleep(0)

            task = asyncio.create_task(consume())
            await _wait_for_round(scanner.hooks.row_loaded, 1)
            task.cancel()

            with pytest.raises(asyncio.CancelledError):
                await task

            assert scanner.lease is not None
            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_grant_cancellation_stops_delivery(database_url: str) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=100)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)
            scanner.hooks.row_loaded.arm(3)
            delivered: typing.List[int] = []

            async def consume() -> None:
                with pytest.raises(AuthorizationCancelled):
                    async for record in scanner.iterate(
                        "SELECT id FROM notes ORDER BY id"
                    ):
                        delivered.append(record["id"])

            task = asyncio.create_task(consume())
            await _wait_for_round(scanner.hooks.row_loaded, 3)
            grant.cancel()
            scanner.hooks.row_loaded.release(3)
            await task

            assert delivered == [1, 2]
            assert scanner.lease is not None
            assert scanner.lease.released is True
            assert len(close_events) == 1


@async_adapter
async def test_expired_grant_before_start_never_acquires_a_lease(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)
    clock.advance(10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)

            with pytest.raises(AuthorizationExpired):
                await scanner.fetch_all("SELECT id FROM notes ORDER BY id")

            assert scanner.lease is not None
            assert scanner.lease.acquired is False
            assert scanner.lease.released is True
            assert close_events == []

            # The connection was never disturbed and stays fully usable.
            rows = await connection.fetch_all("SELECT id FROM notes ORDER BY id")
            assert [record["id"] for record in rows] == [1, 2, 3, 4, 5]


@async_adapter
async def test_cancelled_grant_before_start_never_acquires_a_lease(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)
    grant.cancel()

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.connection() as connection:
            scanner = InvestigationScanner(connection, grant, close_events)

            with pytest.raises(AuthorizationCancelled):
                await scanner.fetch_all("SELECT id FROM notes ORDER BY id")

            assert scanner.lease is not None
            assert scanner.lease.acquired is False
            assert scanner.lease.released is True
            assert close_events == []


@async_adapter
async def test_legitimate_query_continues_in_same_transaction(
    database_url: str,
) -> None:
    clock = FixedClock()
    grant = InvestigationGrant(clock, expires_at=10)

    async with Database(database_url) as database:
        await _seed(database)
        close_events: typing.List[typing.Any] = []

        async with database.transaction():
            async with database.connection() as connection:
                scanner = InvestigationScanner(connection, grant, close_events)
                scanner.hooks.row_loaded.arm(2)

                async def consume() -> None:
                    with pytest.raises(AuthorizationExpired):
                        async for _ in scanner.iterate(
                            "SELECT id FROM notes ORDER BY id"
                        ):
                            pass

                task = asyncio.create_task(consume())
                await _wait_for_round(scanner.hooks.row_loaded, 2)
                clock.advance(10)
                scanner.hooks.row_loaded.release(2)
                await task

                # A separate, legitimate query on the same connection and
                # transaction still works after the scan was cut short.
                remaining = await connection.fetch_all(
                    "SELECT id FROM notes WHERE id > :id ORDER BY id",
                    values={"id": 2},
                )
                assert [record["id"] for record in remaining] == [3, 4, 5]

                await connection.execute(
                    "INSERT INTO notes (id, text) VALUES (:id, :text)",
                    values={"id": 6, "text": "note 6"},
                )

            rows = await database.fetch_all("SELECT id FROM notes ORDER BY id")
            assert [record["id"] for record in rows] == [1, 2, 3, 4, 5, 6]
