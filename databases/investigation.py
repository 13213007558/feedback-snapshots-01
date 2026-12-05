"""Temporary investigation tooling with short-lived, clock-bound authorization.

An :class:`InvestigationGrant` represents the investigator's short-term
authorization.  It is checked against a fixed, controllable clock while query
rows are streamed, so tests can advance time at precise wait points.

The :class:`InvestigationScanner` wires the same grant into both streaming
iteration and the ordinary "fetch all" result.  Rows that were legitimately
delivered before the grant expires stay with the caller; once the grant has
expired or been cancelled no further rows are delivered, the open cursor is
closed and the lease it actually obtained is released.

The scanner runs on an already acquired :class:`~databases.core.Connection`,
so a separate, legitimate query issued on the same connection (and the same
transaction) keeps working after an investigation scan is cut short.
"""

import asyncio
import contextlib
import typing

if typing.TYPE_CHECKING:  # pragma: no cover
    from databases.core import Connection


class AuthorizationError(RuntimeError):
    """Base class for failures of a short-lived investigation grant."""


class AuthorizationExpired(AuthorizationError):
    """Raised when the grant's fixed clock has reached its expiry time."""


class AuthorizationCancelled(AuthorizationError):
    """Raised when the grant is cancelled before it naturally expires."""


class FixedClock:
    """A manually advanced clock, independent of wall-clock time."""

    def __init__(self, initial: int = 0) -> None:
        self._now = initial

    def now(self) -> int:
        return self._now

    def advance(self, seconds: int = 1) -> None:
        if seconds < 0:
            raise ValueError("The fixed clock can only move forward")
        self._now += seconds


class InvestigationGrant:
    """A short-lived authorization bound to a fixed clock."""

    def __init__(self, clock: FixedClock, expires_at: int) -> None:
        self._clock = clock
        self._expires_at = expires_at
        self._cancelled = False

    @property
    def expires_at(self) -> int:
        return self._expires_at

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def is_valid(self) -> bool:
        return not self._cancelled and self._clock.now() < self._expires_at

    def check(self) -> None:
        if self._cancelled:
            raise AuthorizationCancelled("The investigation grant was cancelled")
        if self._clock.now() >= self._expires_at:
            raise AuthorizationExpired("The investigation grant has expired")

    def cancel(self) -> None:
        self._cancelled = True


class WaitPoint:
    """A reusable synchronization point used to pause an in-flight scan.

    Each pass through the wait point bumps ``round``.  A test pauses the scan
    by arming a round with :meth:`arm` and later calling :meth:`release`; the
    scan blocks at an armed round until it is released.  Wait points that are
    never armed are plain no-ops.
    """

    def __init__(self) -> None:
        self.round = 0
        self._released: typing.Dict[int, asyncio.Event] = {}

    def arm(self, round_number: typing.Optional[int] = None) -> None:
        if round_number is None:
            round_number = self.round + 1
        self._released.setdefault(round_number, asyncio.Event())

    def release(self, round_number: typing.Optional[int] = None) -> None:
        if round_number is None:
            round_number = self.round
        event = self._released.get(round_number)
        if event is not None:
            event.set()

    async def reached(self) -> None:
        self.round += 1
        current_round = self.round
        event = self._released.get(current_round)
        if event is not None:
            await event.wait()


class ScanHooks:
    """Wait points bracketing the meaningful moments of a single scan."""

    def __init__(self) -> None:
        self.iterator_opened = WaitPoint()
        self.row_loaded = WaitPoint()
        self.before_return = WaitPoint()


class _CursorLease:
    """Tracks the single cursor a scan actually obtains.

    Releasing the lease closes that cursor exactly once and reports the driver
    level close event.  If the grant fails before any cursor is obtained,
    releasing the lease does nothing because nothing was rented.
    """

    def __init__(self, close_events: typing.List[typing.Any]) -> None:
        self._cursor: typing.Any = None
        self._acquired = False
        self._released = False
        self._close_events = close_events

    @property
    def acquired(self) -> bool:
        return self._acquired

    @property
    def released(self) -> bool:
        return self._released

    def attach(self, cursor: typing.Any) -> None:
        if self._released:
            raise RuntimeError("Cannot attach a cursor to a released lease")
        self._cursor = cursor
        self._acquired = True

    async def release(self) -> None:
        if self._released:
            return
        self._released = True
        if self._cursor is not None and not getattr(
            self._cursor, "_investigation_closed", False
        ):
            await self._cursor.close()


class _TrackedCursor:
    """Wraps an async driver cursor so closes are observable to the lease."""

    def __init__(
        self,
        cursor: typing.Any,
        lease: _CursorLease,
        close_events: typing.List[typing.Any],
    ) -> None:
        self._cursor = cursor
        self._close_events = close_events
        self._investigation_closed = False
        lease.attach(self)

    async def close(self) -> None:
        if self._investigation_closed:
            return
        self._investigation_closed = True
        await self._cursor.close()
        self._close_events.append(self)

    def __aiter__(self) -> typing.Any:
        return self._cursor.__aiter__()

    async def __aenter__(self) -> "_TrackedCursor":
        await self._cursor.__aenter__()
        return self

    async def __aexit__(
        self,
        exc_type: typing.Optional[typing.Type[BaseException]],
        exc_value: typing.Optional[BaseException],
        traceback: typing.Optional[typing.Any],
    ) -> None:
        await self.close()

    def __getattr__(self, name: str) -> typing.Any:
        return getattr(self._cursor, name)


class _TrackedExecute:
    """Mimics a driver's awaitable async-context-manager ``execute`` result."""

    def __init__(
        self,
        awaitable: typing.Awaitable[typing.Any],
        lease: _CursorLease,
        close_events: typing.List[typing.Any],
    ) -> None:
        self._awaitable = awaitable
        self._lease = lease
        self._close_events = close_events
        self._tracked: typing.Optional[_TrackedCursor] = None

    def __await__(self) -> typing.Generator[typing.Any, None, "_TrackedCursor"]:
        cursor = yield from self._awaitable.__await__()
        self._tracked = _TrackedCursor(cursor, self._lease, self._close_events)
        return self._tracked

    async def __aenter__(self) -> "_TrackedCursor":
        cursor = await self._awaitable
        self._tracked = _TrackedCursor(cursor, self._lease, self._close_events)
        return self._tracked

    async def __aexit__(
        self,
        exc_type: typing.Optional[typing.Type[BaseException]],
        exc_value: typing.Optional[BaseException],
        traceback: typing.Optional[typing.Any],
    ) -> None:
        assert self._tracked is not None
        if not self._tracked._investigation_closed:
            await self._tracked.close()


def instrument_connection(
    raw_connection: typing.Any,
    lease: _CursorLease,
    close_events: typing.List[typing.Any],
) -> typing.Callable[[], None]:
    """Track the cursor a scan obtains; return a callable that restores it."""

    original_execute = raw_connection.execute
    original_cursor = raw_connection.cursor

    def tracked_execute(*args: typing.Any, **kwargs: typing.Any) -> _TrackedExecute:
        return _TrackedExecute(
            original_execute(*args, **kwargs), lease, close_events
        )

    @contextlib.asynccontextmanager
    async def tracked_cursor(
        *args: typing.Any, **kwargs: typing.Any
    ) -> typing.AsyncIterator[typing.Any]:
        async with original_cursor(*args, **kwargs) as cursor:
            yield _TrackedCursor(cursor, lease, close_events)

    raw_connection.execute = tracked_execute
    raw_connection.cursor = tracked_cursor

    def restore() -> None:
        raw_connection.execute = original_execute
        raw_connection.cursor = original_cursor

    return restore


class InvestigationScanner:
    """Runs investigation queries while a grant remains valid."""

    def __init__(
        self,
        connection: "Connection",
        grant: InvestigationGrant,
        close_events: typing.Optional[typing.List[typing.Any]] = None,
    ) -> None:
        self._connection = connection
        self._grant = grant
        self._close_events = close_events if close_events is not None else []
        self.lease: typing.Optional[_CursorLease] = None
        self.hooks = ScanHooks()

    @property
    def close_events(self) -> typing.List[typing.Any]:
        return self._close_events

    async def iterate(
        self,
        query: typing.Any,
        values: typing.Optional[dict] = None,
    ) -> typing.AsyncIterator[typing.Any]:
        built_query = self._connection._build_query(query, values)
        backend_connection = self._connection._connection
        lease = _CursorLease(self._close_events)
        self.lease = lease
        hooks = self.hooks
        grant = self._grant

        restore = instrument_connection(
            self._connection.raw_connection, lease, self._close_events
        )

        inner = backend_connection.iterate(built_query)
        opened = False
        try:
            async with self._connection._query_lock:
                grant.check()
                while True:
                    try:
                        record = await inner.__anext__()
                    except StopAsyncIteration:
                        break
                    if not opened:
                        opened = True
                        await hooks.iterator_opened.reached()
                    await hooks.row_loaded.reached()
                    grant.check()
                    yield record
                await hooks.before_return.reached()
                grant.check()
        finally:
            # Release the lease first so its close wins; ``inner.aclose()`` then
            # runs the driver cursor's own context-manager exit, which is a
            # no-op on the already closed cursor.
            await lease.release()
            await inner.aclose()
            restore()

    async def fetch_all(
        self,
        query: typing.Any,
        values: typing.Optional[dict] = None,
    ) -> typing.List[typing.Any]:
        delivered: typing.List[typing.Any] = []
        iterator = self.iterate(query, values)
        try:
            async for record in iterator:
                delivered.append(record)
        except BaseException:
            # The grant failed at a boundary; finish cursor/lease cleanup now
            # rather than waiting for the suspended generator to be collected.
            await iterator.aclose()
            raise
        return delivered
