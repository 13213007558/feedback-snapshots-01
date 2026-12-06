from __future__ import annotations

import errno
from functools import partial
from typing import TYPE_CHECKING, NoReturn, cast

import attrs
import pytest

import trio
from trio import Nursery, StapledStream, TaskStatus
from trio.testing import (
    MemoryReceiveStream,
    MemorySendStream,
    MockClock,
    memory_stream_pair,
    wait_all_tasks_blocked,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from trio._channel import MemoryReceiveChannel, MemorySendChannel
    from trio.abc import Stream

# types are somewhat tentative - I just bruteforced them until I got something that didn't
# give errors
StapledMemoryStream = StapledStream[MemorySendStream, MemoryReceiveStream]


@attrs.define(eq=False, slots=False)
class MemoryListener(trio.abc.Listener[StapledMemoryStream]):
    closed: bool = False
    accepted_streams: list[trio.abc.Stream] = attrs.Factory(list)
    queued_streams: tuple[
        MemorySendChannel[StapledMemoryStream],
        MemoryReceiveChannel[StapledMemoryStream],
    ] = attrs.Factory(lambda: trio.open_memory_channel[StapledMemoryStream](1))
    accept_hook: Callable[[], Awaitable[object]] | None = None

    async def connect(self) -> StapledMemoryStream:
        assert not self.closed
        client, server = memory_stream_pair()
        await self.queued_streams[0].send(server)
        return client

    async def accept(self) -> StapledMemoryStream:
        await trio.lowlevel.checkpoint()
        assert not self.closed
        if self.accept_hook is not None:
            await self.accept_hook()
        stream = await self.queued_streams[1].receive()
        self.accepted_streams.append(stream)
        return stream

    async def aclose(self) -> None:
        self.closed = True
        await trio.lowlevel.checkpoint()


async def test_serve_listeners_basic() -> None:
    listeners = [MemoryListener(), MemoryListener()]

    record = []

    def close_hook() -> None:
        # Make sure this is a forceful close
        assert trio.current_effective_deadline() == float("-inf")
        record.append("closed")

    async def handler(stream: StapledMemoryStream) -> None:
        await stream.send_all(b"123")
        assert await stream.receive_some(10) == b"456"
        stream.send_stream.close_hook = close_hook
        stream.receive_stream.close_hook = close_hook

    async def client(listener: MemoryListener) -> None:
        s = await listener.connect()
        assert await s.receive_some(10) == b"123"
        await s.send_all(b"456")

    async def do_tests(parent_nursery: Nursery) -> None:
        async with trio.open_nursery() as nursery:
            for listener in listeners:
                for _ in range(3):
                    nursery.start_soon(client, listener)

        await wait_all_tasks_blocked()

        # verifies that all 6 streams x 2 directions each were closed ok
        assert len(record) == 12

        parent_nursery.cancel_scope.cancel()

    async with trio.open_nursery() as nursery:
        value = await nursery.start(
            trio.serve_listeners,
            handler,
            listeners,
        )
        assert isinstance(value, list)
        l2 = cast("list[MemoryListener]", value)
        assert l2 == listeners
        # This is just split into another function because gh-136 isn't
        # implemented yet
        nursery.start_soon(do_tests, nursery)

    for listener in listeners:
        assert listener.closed


async def test_serve_listeners_accept_unrecognized_error() -> None:
    for error in [KeyError(), OSError(errno.ECONNABORTED, "ECONNABORTED")]:
        listener = MemoryListener()

        async def raise_error() -> NoReturn:
            raise error  # noqa: B023  # Set from loop

        def check_error(e: BaseException) -> bool:
            return e is error  # noqa: B023

        listener.accept_hook = raise_error

        with pytest.RaisesGroup(pytest.RaisesExc(check=check_error)):
            await trio.serve_listeners(None, [listener])  # type: ignore[arg-type]


async def test_serve_listeners_accept_capacity_error(
    autojump_clock: MockClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    listener = MemoryListener()

    async def raise_EMFILE() -> NoReturn:
        raise OSError(errno.EMFILE, "out of file descriptors")

    listener.accept_hook = raise_EMFILE

    # It retries every 100 ms, so in 950 ms it will retry at 0, 100, ..., 900
    # = 10 times total
    with trio.move_on_after(0.950):
        await trio.serve_listeners(None, [listener])  # type: ignore[arg-type]

    assert len(caplog.records) == 10
    for record in caplog.records:
        assert "retrying" in record.msg
        assert record.exc_info is not None
        assert isinstance(record.exc_info[1], OSError)
        assert record.exc_info[1].errno == errno.EMFILE


async def test_serve_listeners_connection_nursery(autojump_clock: MockClock) -> None:
    listener = MemoryListener()

    async def handler(stream: Stream) -> None:
        await trio.sleep(1)

    class Done(Exception):
        pass

    async def connection_watcher(
        *,
        task_status: TaskStatus[Nursery] = trio.TASK_STATUS_IGNORED,
    ) -> NoReturn:
        async with trio.open_nursery() as nursery:
            task_status.started(nursery)
            await wait_all_tasks_blocked()
            assert len(nursery.child_tasks) == 10
            raise Done

    # the exception is wrapped twice because we open two nested nurseries
    with pytest.RaisesGroup(pytest.RaisesGroup(Done)):
        async with trio.open_nursery() as nursery:
            value = await nursery.start(connection_watcher)
            assert isinstance(value, trio.Nursery)
            handler_nursery: trio.Nursery = value
            await nursery.start(
                partial(
                    trio.serve_listeners,
                    handler,
                    [listener],
                    handler_nursery=handler_nursery,
                ),
            )
            for _ in range(10):
                nursery.start_soon(listener.connect)


###############################################################################
# Optional admission checks
###############################################################################


@attrs.define
class CloseCounts:
    """Close-call counters for the two halves of one accepted stream."""

    send: int = 0
    receive: int = 0


@attrs.define(eq=False, slots=False)
class CountingMemoryListener(trio.abc.Listener[StapledMemoryStream]):
    """A network-free listener double.

    Like :class:`MemoryListener` it hands out in-memory stream pairs, but it
    records the connection id of every accepted stream and counts how often
    each half's ``close`` hook runs (preserving the default pump so that the
    peer still observes EOF). It also counts ``aclose`` calls on the listener
    itself.
    """

    name: str
    closed_count: int = 0
    accepted: list[StapledMemoryStream] = attrs.Factory(list)
    servers: dict[str, StapledMemoryStream] = attrs.Factory(dict)
    close_counts: dict[StapledMemoryStream, CloseCounts] = attrs.Factory(dict)
    queued_streams: tuple[
        MemorySendChannel[StapledMemoryStream],
        MemoryReceiveChannel[StapledMemoryStream],
    ] = attrs.Factory(lambda: trio.open_memory_channel[StapledMemoryStream](16))

    async def connect(self, conn_id: str) -> StapledMemoryStream:
        client, server = memory_stream_pair()
        counts = CloseCounts()
        self.servers[conn_id] = server
        self.close_counts[server] = counts

        original_send_hook = server.send_stream.close_hook
        original_receive_hook = server.receive_stream.close_hook

        def count_send_close() -> None:
            counts.send += 1
            if original_send_hook is not None:
                original_send_hook()

        def count_receive_close() -> None:
            counts.receive += 1
            if original_receive_hook is not None:
                original_receive_hook()

        server.send_stream.close_hook = count_send_close
        server.receive_stream.close_hook = count_receive_close

        await self.queued_streams[0].send(server)
        return client

    async def accept(self) -> StapledMemoryStream:
        await trio.lowlevel.checkpoint()
        stream = await self.queued_streams[1].receive()
        self.accepted.append(stream)
        return stream

    async def aclose(self) -> None:
        self.closed_count += 1
        await trio.lowlevel.checkpoint()


class TaskLifecycleInstrument(trio.abc.Instrument):
    """Records which admission/handler tasks are alive and their totals."""

    def __init__(self) -> None:
        self._live: dict[str, int] = {}
        self.admission_spawned = 0
        self.admission_exited = 0
        self.handler_spawned = 0
        self.handler_exited = 0

    @staticmethod
    def _name(task: trio.lowlevel.Task) -> str:
        return task.name if isinstance(task.name, str) else repr(task.name)

    def task_spawned(self, task: trio.lowlevel.Task) -> None:
        name = self._name(task)
        self._live[name] = self._live.get(name, 0) + 1
        if "_run_admission_check" in name:
            self.admission_spawned += 1
        if "._run_handler" in name:
            self.handler_spawned += 1

    def task_exited(self, task: trio.lowlevel.Task) -> None:
        name = self._name(task)
        remaining = self._live.get(name, 0) - 1
        if remaining > 0:
            self._live[name] = remaining
        else:
            self._live.pop(name, None)
        if "_run_admission_check" in name:
            self.admission_exited += 1
        if "._run_handler" in name:
            self.handler_exited += 1

    def live_matching(self, fragment: str) -> list[str]:
        return [
            name for name, count in self._live.items() if fragment in name and count > 0
        ]


def _connection_id(
    listeners: list[CountingMemoryListener],
    stream: StapledMemoryStream,
) -> str:
    for listener in listeners:
        for conn_id, server in listener.servers.items():
            if server is stream:
                return conn_id
    raise AssertionError(f"unexpected stream: {stream!r}")


async def test_serve_listeners_admission_check_three_connections() -> None:
    """One admitted, one cancelled at the check-return narrow window, one
    rejected. Verifies handler calls, per-resource close counts, listener
    closes, and that no check/handler task is left after shutdown."""
    listener_allowed = CountingMemoryListener(name="allowed")
    listener_race = CountingMemoryListener(name="race")
    listeners = [listener_allowed, listener_race]

    handler_calls: list[str] = []
    handler_streams: list[StapledMemoryStream] = []
    check_calls: list[str] = []

    async def handler(stream: StapledMemoryStream) -> None:
        conn_id = _connection_id(listeners, stream)
        handler_calls.append(conn_id)
        handler_streams.append(stream)
        data = await stream.receive_some(128)
        assert data == b"ping"
        await stream.send_all(b"pong")

    race_gate = trio.Event()
    race_check_entered = trio.Event()

    async def admission_check(stream: StapledMemoryStream) -> bool:
        conn_id = _connection_id(listeners, stream)
        check_calls.append(conn_id)
        if conn_id == "race":
            # Park immediately before returning the approval decision.
            race_check_entered.set()
            await race_gate.wait()
            return True
        return conn_id == "allowed"

    instrument = TaskLifecycleInstrument()
    trio.lowlevel.add_instrument(instrument)
    serve_scope = trio.CancelScope()
    serve_finished = trio.Event()

    async def serve_main() -> None:
        try:
            with serve_scope:
                await trio.serve_listeners(
                    handler,
                    listeners,
                    admission_check=admission_check,
                )
        finally:
            serve_finished.set()

    try:
        async with trio.open_nursery() as nursery:
            nursery.start_soon(serve_main, name="admission-scenario-serve")
            await wait_all_tasks_blocked()

            # Connection 1: admission completes and the real handler serves it.
            client_allowed = await listener_allowed.connect("allowed")
            await client_allowed.send_all(b"ping")
            assert await client_allowed.receive_some(128) == b"pong"
            # The handler's _run_handler cleanup closes the server side and
            # the peer observes EOF.
            assert await client_allowed.receive_some(128) == b""

            assert handler_calls == ["allowed"]
            assert handler_streams[0] is listener_allowed.servers["allowed"]
            assert check_calls == ["allowed"]
            assert listener_allowed.close_counts[
                listener_allowed.servers["allowed"]
            ] == CloseCounts(send=1, receive=1)

            # Connection 3: the check normally rejects it; no handler runs
            # and the admission owner closes the connection exactly once.
            client_rejected = await listener_allowed.connect("rejected")
            assert await client_rejected.receive_some(128) == b""
            await wait_all_tasks_blocked()

            assert handler_calls == ["allowed"]
            assert check_calls == ["allowed", "rejected"]
            assert listener_allowed.close_counts[
                listener_allowed.servers["rejected"]
            ] == CloseCounts(send=1, receive=1)

            # Connection 2: the check is parked at its final checkpoint. We
            # cancel listener shutdown first and release the gate in the same
            # scheduling step, so cancellation aborts the parked check before
            # its approval result can be consumed.
            client_race = await listener_race.connect("race")
            await race_check_entered.wait()
            await wait_all_tasks_blocked()

            serve_scope.cancel(reason="listener shutdown races check return")
            race_gate.set()

            # The connection that never reached a handler is closed by the
            # admission cleanup; the peer observes EOF.
            assert await client_race.receive_some(128) == b""
            await serve_finished.wait()
            await wait_all_tasks_blocked()

            assert handler_calls == ["allowed"]
            assert check_calls == ["allowed", "rejected", "race"]
            assert listener_race.close_counts[
                listener_race.servers["race"]
            ] == CloseCounts(send=1, receive=1)

            # Both listener doubles were closed exactly once.
            assert listener_allowed.closed_count == 1
            assert listener_race.closed_count == 1

            # Every admission task ran and exited; the one handler task ran
            # and exited; nothing remains live.
            assert instrument.live_matching("_run_admission_check") == []
            assert instrument.live_matching("_run_handler") == []
            assert instrument.admission_spawned == 3
            assert instrument.admission_exited == 3
            assert instrument.handler_spawned == 1
            assert instrument.handler_exited == 1

        assert nursery.child_tasks == frozenset()
    finally:
        trio.lowlevel.remove_instrument(instrument)


async def _run_narrow_window_iteration(order: int, iteration: int) -> None:
    """Run one deterministic admission-return vs shutdown-cancel race."""
    listener = CountingMemoryListener(name=f"window-{order}-{iteration}")
    handler_calls: list[int] = []
    gate = trio.Event()
    check_entered = trio.Event()

    async def admission_check(stream: StapledMemoryStream) -> bool:
        check_entered.set()
        await gate.wait()
        return True

    async def handler(stream: StapledMemoryStream) -> None:
        handler_calls.append(1)
        await trio.sleep_forever()

    serve_scope = trio.CancelScope()
    serve_finished = trio.Event()

    async def serve_main() -> None:
        try:
            with serve_scope:
                await trio.serve_listeners(
                    handler,
                    [listener],
                    admission_check=admission_check,
                )
        finally:
            serve_finished.set()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(serve_main, name="window-serve")
        await wait_all_tasks_blocked()

        client = await listener.connect("race")
        await check_entered.wait()
        await wait_all_tasks_blocked()

        if order == 0:
            # Cancellation delivery aborts the parked check first.
            serve_scope.cancel()
            gate.set()
            expected_handler_calls = 0
        elif order == 1:
            # Wake the check and cancel back-to-back with no checkpoint
            # between: the wake reschedules the check and clears its abort
            # hook, so the approval handoff wins.
            gate.set()
            serve_scope.cancel()
            expected_handler_calls = 1
        else:
            # Let the check run the approval handoff to completion, then
            # shut the serving nursery down.
            gate.set()
            await wait_all_tasks_blocked()
            serve_scope.cancel()
            expected_handler_calls = 1

        # Either the admission cleanup or the handed-over handler's cleanup
        # closes the server side; the client observes EOF.
        assert await client.receive_some(128) == b""
        await serve_finished.wait()
        await wait_all_tasks_blocked()

        server = listener.servers["race"]
        assert listener.close_counts[server] == CloseCounts(send=1, receive=1)
        assert listener.closed_count == 1
        assert len(handler_calls) == expected_handler_calls

    assert nursery.child_tasks == frozenset()


@pytest.mark.parametrize("order", [0, 1, 2])
async def test_serve_listeners_admission_cancel_narrow_window(order: int) -> None:
    """Hammer the window where the check's approval return races shutdown
    cancellation, across the deterministic linearizations.

    The invariant is independent of which side wins: the accepted stream is
    closed exactly once per half, the listener is closed once, and the number
    of handler calls is consistent with the transfer.
    """
    instrument = TaskLifecycleInstrument()
    trio.lowlevel.add_instrument(instrument)
    try:
        for iteration in range(20):
            await _run_narrow_window_iteration(order, iteration)

        assert instrument.live_matching("_run_admission_check") == []
        assert instrument.live_matching("_run_handler") == []
        assert instrument.admission_spawned == 20
        assert instrument.admission_exited == 20
        # Order 0 cancels the check before transfer (no handler); orders 1
        # and 2 win the narrow window and hand the connection to a handler.
        expected_handler_tasks = 0 if order == 0 else 20
        assert instrument.handler_spawned == expected_handler_tasks
        assert instrument.handler_exited == expected_handler_tasks
    finally:
        trio.lowlevel.remove_instrument(instrument)


async def test_serve_listeners_admission_external_handler_nursery_lifecycle() -> None:
    """A connection already handed to an external handler nursery keeps its
    lifecycle when only the listener/serve side shuts down; a connection
    still in admission is closed by the serve side."""
    listener = CountingMemoryListener(name="external-handler-nursery")
    handler_started = trio.Event()
    handler_calls: list[StapledMemoryStream] = []

    async def handler(stream: StapledMemoryStream) -> None:
        handler_calls.append(stream)
        handler_started.set()
        await trio.sleep_forever()

    pending_gate = trio.Event()
    pending_check_entered = trio.Event()

    async def admission_check(stream: StapledMemoryStream) -> bool:
        conn_id = _connection_id([listener], stream)
        if conn_id == "pending":
            pending_check_entered.set()
            await pending_gate.wait()
        return True

    async def handler_nursery_watcher(
        *,
        task_status: TaskStatus[Nursery] = trio.TASK_STATUS_IGNORED,
    ) -> NoReturn:
        async with trio.open_nursery() as handler_nursery:
            task_status.started(handler_nursery)
            await trio.sleep_forever()

    serve_scope = trio.CancelScope()
    serve_finished = trio.Event()

    async def serve_main(handler_nursery: Nursery) -> None:
        try:
            with serve_scope:
                await trio.serve_listeners(
                    handler,
                    [listener],
                    handler_nursery=handler_nursery,
                    admission_check=admission_check,
                )
        finally:
            serve_finished.set()

    async with trio.open_nursery() as outer_nursery:
        handler_nursery = await outer_nursery.start(handler_nursery_watcher)
        outer_nursery.start_soon(serve_main, handler_nursery, name="ext-hn-serve")
        await wait_all_tasks_blocked()

        client_taken = await listener.connect("taken")
        await handler_started.wait()
        await wait_all_tasks_blocked()
        taken_server = listener.servers["taken"]

        # The taken-over connection is still open and its handler task lives
        # in the caller-owned nursery.
        assert listener.close_counts[taken_server] == CloseCounts(0, 0)
        assert any("._run_handler" in task.name for task in handler_nursery.child_tasks)

        client_pending = await listener.connect("pending")
        await pending_check_entered.wait()
        await wait_all_tasks_blocked()
        pending_server = listener.servers["pending"]

        # Shut down only the serve/listener side.
        serve_scope.cancel()
        pending_gate.set()
        assert await client_pending.receive_some(128) == b""
        await serve_finished.wait()
        await wait_all_tasks_blocked()

        # The un-handed connection is closed exactly once by admission...
        assert listener.close_counts[pending_server] == CloseCounts(1, 1)
        assert listener.closed_count == 1
        # ...while the handed-over connection is untouched by serve shutdown
        # and its handler is still running in the external nursery.
        assert listener.close_counts[taken_server] == CloseCounts(0, 0)
        assert handler_calls == [taken_server]
        assert any("._run_handler" in task.name for task in handler_nursery.child_tasks)

        # The taken-over connection finishes its own lifecycle when the
        # handler nursery is cancelled.
        handler_nursery.cancel_scope.cancel()
        assert await client_taken.receive_some(128) == b""
        await wait_all_tasks_blocked()
        assert listener.close_counts[taken_server] == CloseCounts(1, 1)


async def test_serve_listeners_admission_check_exception_closes_stream() -> None:
    """If the admission check raises, the stream is closed by the admission
    owner and the error propagates through the serve nursery."""
    listener = CountingMemoryListener(name="broken-check")

    async def broken_check(stream: StapledMemoryStream) -> bool:
        raise RuntimeError("admission check failed")

    async def handler(stream: StapledMemoryStream) -> None:  # pragma: no cover
        raise AssertionError("handler must not be called after check failure")

    async with trio.open_nursery() as nursery:
        nursery.start_soon(listener.connect, "doomed")
        with pytest.RaisesGroup(
            pytest.RaisesExc(RuntimeError, match="admission check failed"),
        ):
            await trio.serve_listeners(
                handler,
                [listener],
                admission_check=broken_check,
            )

    assert listener.closed_count == 1
    server = listener.servers["doomed"]
    assert listener.close_counts[server] == CloseCounts(send=1, receive=1)


async def test_serve_listeners_admission_check_with_nursery_start() -> None:
    """The new parameter works with the documented ``nursery.start`` startup
    pattern and ``task_status`` returning the listeners."""
    listener = CountingMemoryListener(name="start-pattern")
    handled: list[str] = []

    async def handler(stream: StapledMemoryStream) -> None:
        handled.append(_connection_id([listener], stream))
        await stream.send_all(b"ok")

    async def admission_check(stream: StapledMemoryStream) -> bool:
        return _connection_id([listener], stream) == "only"

    async def drive(parent_nursery: Nursery) -> None:
        client = await listener.connect("only")
        assert await client.receive_some(16) == b"ok"
        assert await client.receive_some(16) == b""
        parent_nursery.cancel_scope.cancel()

    async with trio.open_nursery() as nursery:
        started_listeners = await nursery.start(
            partial(
                trio.serve_listeners,
                handler,
                [listener],
                admission_check=admission_check,
            ),
        )
        assert started_listeners == [listener]
        nursery.start_soon(drive, nursery)

    assert listener.closed_count == 1
    assert handled == ["only"]
    assert listener.close_counts[listener.servers["only"]] == CloseCounts(1, 1)
