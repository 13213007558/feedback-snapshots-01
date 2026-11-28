import asyncio
import contextlib
from collections.abc import AsyncGenerator, Callable, Sequence
from typing import Literal, cast

from taskiq.abc.broker import AckableMessage, AsyncBroker
from taskiq.abc.middleware import TaskiqMiddleware
from taskiq.message import BrokerMessage, TaskiqMessage
from taskiq.result import TaskiqResult


class ReceiverLifecycleError(RuntimeError):
    """Marker error for listener lifecycle failures."""


class ObservedSemaphore(asyncio.Semaphore):
    """Semaphore that exposes when a Receiver starts waiting for capacity."""

    def __init__(self, value: int) -> None:
        super().__init__(value)
        self.acquire_started = asyncio.Event()
        self.acquire_attempts: asyncio.Queue[int] = asyncio.Queue()
        self._acquire_count = 0

    async def acquire(self) -> Literal[True]:
        """Record the wait before delegating to asyncio.Semaphore."""
        self._acquire_count += 1
        self.acquire_attempts.put_nowait(self._acquire_count)
        self.acquire_started.set()
        return await super().acquire()


class ControlledBroker(AsyncBroker):
    """Queue-backed broker with deterministic read and close barriers."""

    def __init__(self) -> None:
        super().__init__()
        self.incoming: asyncio.Queue[bytes | BaseException] = asyncio.Queue()
        self.read_started: asyncio.Queue[int] = asyncio.Queue()
        self.closed = asyncio.Event()
        self.listen_calls = 0
        self._read_count = 0

    async def kick(self, message: BrokerMessage) -> None:
        """Put one encoded message into the controlled listener queue."""
        await self.incoming.put(message.message)

    def listen(self) -> AsyncGenerator[bytes | AckableMessage, None]:
        """Create a new controlled listener."""
        self.listen_calls += 1
        return self._listen()

    async def _listen(self) -> AsyncGenerator[bytes | AckableMessage, None]:
        try:
            while True:
                self._read_count += 1
                await self.read_started.put(self._read_count)
                item = await self.incoming.get()
                if isinstance(item, BaseException):
                    raise item
                yield item
        finally:
            self.closed.set()


class ListenerBroker(AsyncBroker):
    """Broker backed by a test-specific async-generator factory."""

    def __init__(
        self,
        listener_factory: Callable[
            [],
            AsyncGenerator[bytes | AckableMessage, None],
        ],
    ) -> None:
        super().__init__()
        self.listener_factory = listener_factory

    async def kick(self, message: BrokerMessage) -> None:
        """Ignore sends in listener-only tests."""

    def listen(self) -> AsyncGenerator[bytes | AckableMessage, None]:
        """Return a fresh listener from the configured factory."""
        return self.listener_factory()


def encoded_message(broker: AsyncBroker, task_name: str) -> bytes:
    """Build one valid transport payload for a registered task."""
    return broker.formatter.dumps(
        TaskiqMessage(
            task_id="receiver-listener-task",
            task_name=task_name,
            labels={},
            args=[],
            kwargs={},
        ),
    ).message


def contains_exception(error: BaseException, expected: BaseException) -> bool:
    """Return whether an error or a cross-version exception group contains a cause."""
    if error is expected:
        return True
    nested = cast(
        Sequence[BaseException],
        getattr(error, "exceptions", ()),
    )
    return any(contains_exception(item, expected) for item in nested)


async def assert_semaphore_capacity(
    semaphore: asyncio.Semaphore,
    expected_capacity: int,
) -> None:
    """Assert exact available capacity using only semaphore operations."""
    acquired = 0
    try:
        for _ in range(expected_capacity):
            await asyncio.wait_for(semaphore.acquire(), timeout=1)
            acquired += 1
        assert semaphore.locked()
    finally:
        for _ in range(acquired):
            semaphore.release()


class ReconnectableBroker(AsyncBroker):
    """Queue-backed broker whose listener can be interrupted and resumed.

    The broker keeps an internal asyncio.Queue of encoded messages.
    ``interrupt()`` closes the active listener like a dropped connection;
    the next ``listen()`` call after ``reconnect()`` drains the same
    queue again without losing queued messages.
    """

    def __init__(self) -> None:
        super().__init__()
        self.incoming: asyncio.Queue[bytes] = asyncio.Queue()
        self.connected = asyncio.Event()
        self.connected.set()
        self.listen_calls = 0
        self.closed_listeners = 0
        self.read_started: asyncio.Queue[int] = asyncio.Queue()
        self._read_count = 0
        self._generation = 0
        # One fresh retirement event per connection generation. A new event on
        # reconnect avoids a missed wakeup when the old one stays set.
        self._retirement_events: dict[int, asyncio.Event] = {
            0: asyncio.Event(),
        }
        self._active_interrupts: list[asyncio.Event] = []

    async def kick(self, message: BrokerMessage) -> None:
        """Enqueue one encoded message for the listener to drain."""
        await self.incoming.put(message.message)

    def interrupt(self) -> None:
        """Simulate the source dropping its connection.

        Active listeners are torn down whether they are blocked on a read
        or suspended between reads (prefetch paused on saturated capacity),
        mirroring a transport that cancels its consumer on disconnect.
        """
        self.connected.clear()
        self._retirement_events[self._generation].set()
        for signal in list(self._active_interrupts):
            signal.set()

    def reconnect(self) -> None:
        """Allow a fresh listener to start draining the same queue."""
        self._generation += 1
        self._retirement_events[self._generation] = asyncio.Event()
        self.connected.set()

    def listen(self) -> AsyncGenerator[bytes, None]:
        """Create a new listener bound to the current connection state."""
        self.listen_calls += 1
        return self._listen(self._generation)

    def retirement_event(self) -> asyncio.Event:
        """Expose the retirement event for the current connection generation."""
        return self._retirement_events[self._generation]

    async def _listen(self, generation: int) -> AsyncGenerator[bytes, None]:
        # This event fires on interrupt even while the generator is suspended
        # at a yield, so a connection drop is not delayed until the next read.
        dropped = asyncio.Event()
        self._active_interrupts.append(dropped)
        interrupt_waiter = asyncio.create_task(
            self._retirement_events[generation].wait(),
        )
        drop_waiter = asyncio.create_task(dropped.wait())
        item_task: asyncio.Task[bytes] | None = None
        try:
            while self.connected.is_set() and generation == self._generation:
                self._read_count += 1
                await self.read_started.put(self._read_count)
                item_task = asyncio.create_task(self.incoming.get())
                done, _ = await asyncio.wait(
                    {item_task, interrupt_waiter, drop_waiter},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if interrupt_waiter in done or drop_waiter in done:
                    item_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await item_task
                    raise ConnectionError("source interrupted")
                yield item_task.result()
                item_task = None
        finally:
            # Cancel an in-flight queue read so a closed listener cannot keep
            # a zombie getter that would otherwise steal later deliveries.
            if item_task is not None:
                item_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await item_task
            self._active_interrupts.remove(dropped)
            interrupt_waiter.cancel()
            drop_waiter.cancel()
            for waiter in (interrupt_waiter, drop_waiter):
                with contextlib.suppress(asyncio.CancelledError):
                    await waiter
            self.closed_listeners += 1


class EventRecordingMiddleware(TaskiqMiddleware):
    """Record every prefetch-to-callback transition with its source.

    Entries are tuples ``(stage, source_name, task_id)`` where stage is
    one of ``pre_execute`` or ``post_execute``. Combined with the
    broker-level read markers this reconstructs the full path from
    listening, through prefetch, to the actual function call.
    """

    def __init__(self, events: list[tuple[str, str, str]]) -> None:
        self.events = events

    async def pre_execute(
        self,
        message: TaskiqMessage,
    ) -> TaskiqMessage:
        """Record that a prefetched message reached the function call."""
        source = str(message.labels.get("source", "unknown"))
        self.events.append(("pre_execute", source, message.task_id))
        return message

    async def post_execute(
        self,
        message: TaskiqMessage,
        result: TaskiqResult[object],
    ) -> None:
        """Record that the function call finished for the message."""
        source = str(message.labels.get("source", "unknown"))
        self.events.append(("post_execute", source, message.task_id))
