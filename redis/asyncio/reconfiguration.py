"""Async mirror of :mod:`redis.reconfiguration`.

The behavior, cutover semantics, sequence numbers and JSONL journal format are
identical to the synchronous :class:`~redis.reconfiguration.PubSubReconfigurer`.
The differences are mechanical: the single dispatcher is an asyncio task, user
callbacks run in a fixed set of worker tasks, and every redis-py call is
awaited. Reconfiguration creates neither tasks nor connections, so repeated
switches cannot accumulate either.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Optional, cast

from redis._parsers.encoders import Encoder
from redis.asyncio.client import PubSub, Redis
from redis.exceptions import PubSubError
from redis.reconfiguration import (
    ChannelT,
    CutoverRecord,
    DispatchedEvent,
    ReconfigurationJournal,
    SubscriptionPlan,
    _extract_server_seq,
    _Generation,
)


class _AsyncCallbackPool:
    """A fixed set of asyncio worker tasks draining one bounded queue."""

    def __init__(
        self,
        max_workers: int,
        work_queue: "asyncio.Queue[Optional[_AsyncWorkItem]]",
        run_callback: Callable[["_AsyncWorkItem"], Any],
    ):
        self._work_queue = work_queue
        self._run_callback = run_callback
        self._tasks = [
            asyncio.create_task(self._worker(), name=f"pubsub-callback-{index}")
            for index in range(max_workers)
        ]

    async def _worker(self) -> None:
        while True:
            item = await self._work_queue.get()
            try:
                if item is None:
                    return
                await self._run_callback(item)
            finally:
                self._work_queue.task_done()

    async def shutdown(self) -> None:
        for _ in self._tasks:
            await self._work_queue.put(None)
        await asyncio.gather(*self._tasks)

    @property
    def size(self) -> int:
        return len(self._tasks)


class _AsyncWorkItem:
    __slots__ = ("generation", "message", "delivery_seq")

    def __init__(
        self,
        generation: "_Generation",
        message: dict[str, Any],
        delivery_seq: int,
    ):
        self.generation = generation
        self.message = message
        self.delivery_seq = delivery_seq


class PubSubReconfigurer:
    """Async counterpart of the synchronous reconfigurer.

    Args:
        client: Async Redis client used to create the pub/sub connection.
        initial_plan: The first confirmed configuration.
        journal_path: Optional path of a JSONL audit journal, identical in
            format to the synchronous journal.
        callback_workers: Number of asyncio tasks running user callbacks.
            Created once and never resized by reconfiguration.
        poll_timeout: Seconds each socket poll may wait.
        queue_maxsize: Backpressure bound on messages waiting for a callback.
    """

    def __init__(
        self,
        client: Redis,
        initial_plan: SubscriptionPlan,
        journal_path: Optional[str] = None,
        callback_workers: int = 1,
        poll_timeout: float = 0.05,
        queue_maxsize: int = 1024,
    ):
        if callback_workers < 1:
            raise ValueError("callback_workers must be at least 1")
        self._pubsub = client.pubsub()
        self._journal = ReconfigurationJournal(journal_path) if journal_path else None
        self._poll_timeout = poll_timeout
        self._encoder = cast(Encoder, self._pubsub.encoder)
        self._generation_lock = asyncio.Lock()
        self._control_lock = asyncio.Lock()
        # The dispatcher task is the sole reader of the socket. A
        # reconfiguration is handed to it as a request: while one is pending it
        # keeps reading but counts subscription frames against the request
        # instead of dispatching them. No other coroutine ever reads, so no
        # replies can be stolen.
        self._stopped = asyncio.Event()
        self._pending_request: Optional[dict[str, Any]] = None
        self._delivery_seq = 0
        self._generation_counter = 0
        self._active = _Generation(
            self._next_generation(),
            initial_plan.channels,
            time.time(),
            self._normalize_channel,
        )
        self._work: asyncio.Queue[Optional[_AsyncWorkItem]] = asyncio.Queue(
            maxsize=queue_maxsize
        )
        self._drained = asyncio.Condition()
        self._accepted_count = 0
        self._completed_count = 0
        self._dispatched: list[DispatchedEvent] = []
        self._last_accepted_server_seq: Optional[int] = None
        self._callback_pool: Optional[_AsyncCallbackPool] = None
        self._dispatcher: Optional[asyncio.Task] = None
        self._callback_workers = callback_workers

    def _normalize_channel(self, channel: ChannelT) -> ChannelT:
        return self._encoder.decode(self._encoder.encode(channel))

    def _next_generation(self) -> int:
        self._generation_counter += 1
        return self._generation_counter

    @property
    def generation(self) -> int:
        """Generation of the plan currently confirmed with Redis."""
        return self._active.generation

    @property
    def channels(self) -> frozenset[ChannelT]:
        return self._active.channels

    @property
    def callback_pool_size(self) -> int:
        return self._callback_workers

    async def start(self) -> "PubSubReconfigurer":
        """Subscribe to the initial plan and start the dispatcher task."""
        if self._dispatcher is not None:
            return self
        try:
            if self._active.channels:
                await self._pubsub.subscribe(*self._active.channels)
                await self._collect_acknowledgements(len(self._active.channels))
        except BaseException:
            await self._pubsub.aclose()
            raise
        self._callback_pool = _AsyncCallbackPool(
            self._callback_workers, self._work, self._run_callback
        )
        self._dispatcher = asyncio.create_task(
            self._dispatch_loop(), name="pubsub-reconfigurer"
        )
        return self

    async def __aenter__(self) -> "PubSubReconfigurer":
        return await self.start()

    async def _collect_acknowledgements(
        self, expected: int, timeout: float = 10.0
    ) -> int:
        if expected == 0:
            return 0
        deadline = time.monotonic() + timeout
        seen = 0
        while seen < expected:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PubSubError(
                    f"timed out waiting for {expected - seen} reconfiguration "
                    "acknowledgement(s)"
                )
            message = await self._pubsub.get_message(
                ignore_subscribe_messages=False, timeout=remaining
            )
            if message is None:
                continue
            if message["type"] in PubSub.PUBLISH_MESSAGE_TYPES:
                await self._accept_message(message)
            else:
                seen += 1
        return seen

    async def reconfigure(
        self, plan: SubscriptionPlan, *, timeout: float = 10.0
    ) -> CutoverRecord:
        """Move to a new subscription plan and wait for its confirmation.

        Mirrors :meth:`redis.reconfiguration.PubSubReconfigurer.reconfigure`.
        The socket work is handed to the dispatcher, which remains the only
        reader; this coroutine waits on a future for the acknowledgements and
        then publishes the new generation.
        """
        async with self._control_lock:
            began_at = time.time()
            old_generation = self._active
            candidate = _Generation(0, plan.channels, began_at, self._normalize_channel)
            added = tuple(sorted(candidate.channels - old_generation.channels, key=str))
            removed = tuple(
                sorted(old_generation.channels - candidate.channels, key=str)
            )
            retained = tuple(
                sorted(candidate.channels & old_generation.channels, key=str)
            )
            async with self._generation_lock:
                last_old_delivery_seq = self._delivery_seq
            last_old_server_seq = self._last_accepted_server_seq

            loop = asyncio.get_running_loop()
            added_channels = added
            removed_channels = removed

            async def apply_commands() -> None:
                if added_channels:
                    await self._pubsub.subscribe(*added_channels)
                if removed_channels:
                    await self._pubsub.unsubscribe(*removed_channels)

            request: dict[str, Any] = {
                "apply": apply_commands,
                "commands_sent": False,
                "expected": len(added) + len(removed),
                "seen": 0,
                "deadline": time.monotonic() + timeout,
                "future": loop.create_future(),
            }
            self._pending_request = request
            try:
                acknowledged = await asyncio.wait_for(
                    request["future"], timeout=timeout
                )
            finally:
                self._pending_request = None

            completed_at = time.time()
            async with self._generation_lock:
                candidate.generation = self._next_generation()
                candidate.started_at = completed_at
                self._active = candidate
                record = CutoverRecord(
                    generation=candidate.generation,
                    previous_generation=old_generation.generation,
                    began_at=began_at,
                    completed_at=completed_at,
                    added=added,
                    removed=removed,
                    retained=retained,
                    last_old_delivery_seq=last_old_delivery_seq,
                    last_old_server_seq=last_old_server_seq,
                    expected_acknowledgements=len(added) + len(removed),
                    acknowledged=acknowledged,
                )
            if self._journal is not None:
                self._journal.write("cutover", record.as_dict())
            return record

    async def _dispatch_loop(self) -> None:
        pubsub = self._pubsub
        while not self._stopped.is_set():
            request = self._pending_request
            if request is not None and not request["commands_sent"]:
                await request["apply"]()
                request["commands_sent"] = True
                if request["expected"] == 0:
                    request["future"].set_result(0)
                    continue
            try:
                message = await pubsub.get_message(
                    ignore_subscribe_messages=False, timeout=self._poll_timeout
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if request is not None and not request["future"].done():
                    request["future"].set_exception(exc)
                if self._stopped.is_set():
                    return
                raise
            if message is None:
                if request is not None and time.monotonic() > request["deadline"]:
                    request["future"].set_exception(
                        PubSubError(
                            "timed out waiting for reconfiguration "
                            "acknowledgement(s)"
                        )
                    )
                continue
            if request is not None and message["type"] not in (
                PubSub.PUBLISH_MESSAGE_TYPES
            ):
                request["seen"] += 1
                if (
                    request["seen"] >= request["expected"]
                    and not request["future"].done()
                ):
                    request["future"].set_result(request["seen"])
                continue
            if message["type"] not in PubSub.PUBLISH_MESSAGE_TYPES:
                continue
            await self._accept_message(message)

    async def _accept_message(self, message: dict[str, Any]) -> None:
        async with self._generation_lock:
            generation = self._active
            self._delivery_seq += 1
            delivery_seq = self._delivery_seq
        server_seq = _extract_server_seq(message.get("data"))
        if server_seq is not None:
            self._last_accepted_server_seq = server_seq
        # Bounded put applies backpressure to the dispatcher and therefore to
        # the socket, mirroring the synchronous queue.
        async with self._drained:
            self._accepted_count += 1
            self._drained.notify_all()
        await self._work.put(_AsyncWorkItem(generation, message, delivery_seq))

    async def _run_callback(self, item: _AsyncWorkItem) -> None:
        generation = item.generation
        message = item.message
        received_at = time.time()
        try:
            channel = self._normalize_channel(message["channel"])
            handler = generation.handlers.get(channel)
            handler_name = getattr(handler, "__name__", None)
            if handler is not None:
                result = handler(message)
                if asyncio.iscoroutine(result):
                    await result
            handled_at = time.time()
            event = DispatchedEvent(
                delivery_seq=item.delivery_seq,
                server_seq=_extract_server_seq(message.get("data")),
                generation=generation.generation,
                channel=channel,
                pattern=message.get("pattern"),
                data=message.get("data"),
                received_at=received_at,
                handled_at=handled_at,
                handler_name=handler_name,
            )
            self._dispatched.append(event)
            if self._journal is not None:
                self._journal.write("message", event.as_dict())
        finally:
            async with self._drained:
                self._completed_count += 1
                self._drained.notify_all()

    async def wait_drained(self, timeout: Optional[float] = None) -> bool:
        """Wait until every *accepted* message has finished its callback."""
        async with self._drained:
            try:
                await asyncio.wait_for(
                    self._drained.wait_for(
                        lambda: self._completed_count == self._accepted_count
                    ),
                    timeout=timeout,
                )
                return True
            except asyncio.TimeoutError:
                return False

    async def _wait_until(self, predicate, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        async with self._drained:
            while not predicate():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                try:
                    await asyncio.wait_for(self._drained.wait(), timeout=remaining)
                except asyncio.TimeoutError:
                    # Re-check the predicate instead of trusting the wakeup:
                    # a state change may have happened without a matching
                    # notification while this waiter was not yet scheduled.
                    continue
            return True

    async def wait_for_delivery(self, count: int, timeout: float = 10.0) -> bool:
        """Wait until at least ``count`` messages have completed callbacks."""
        return await self._wait_until(lambda: self._completed_count >= count, timeout)

    async def wait_for_acceptance(self, count: int, timeout: float = 10.0) -> bool:
        """Wait until at least ``count`` messages have left the socket."""
        return await self._wait_until(lambda: self._accepted_count >= count, timeout)

    def events(self) -> tuple[DispatchedEvent, ...]:
        """Snapshot of every message handled since startup, in delivery order."""
        return tuple(self._dispatched)

    def cutovers(self) -> list[dict[str, Any]]:
        if self._journal is None:
            return []
        return self._journal.cutovers()

    async def aclose(
        self, *, drain: bool = True, timeout: Optional[float] = 10.0
    ) -> None:
        """Cancel the dispatcher and release the pub/sub connection."""
        if self._stopped.is_set():
            return
        if drain and not await self.wait_drained(timeout):
            raise PubSubError("timed out draining in-flight callbacks during close")
        self._stopped.set()
        if self._dispatcher is not None:
            self._dispatcher.cancel()
            try:
                await self._dispatcher
            except asyncio.CancelledError:
                pass
        if self._callback_pool is not None:
            await self._callback_pool.shutdown()
        await self._pubsub.aclose()

    async def close(
        self, *, drain: bool = True, timeout: Optional[float] = 10.0
    ) -> None:
        """Alias of :meth:`aclose`."""
        await self.aclose(drain=drain, timeout=timeout)

    async def __aexit__(self, exc_type, exc_value, traceback) -> None:
        await self.aclose()
