"""In-memory AMQP stand-in for cutover state machine tests.

A :class:`FakeBroker` behaves like one RabbitMQ vhost: workers consume
requests from named method queues and every endpoint owns an exclusive
temporary reply queue.  Two broker instances are fully isolated, exactly
like two real RabbitMQ servers, so a reply published on the old one can
never appear on the new one.

The fake transport adds knobs a real broker does not expose: replies can be
delayed, reordered or held back until a test explicitly releases them, which
is what lets us reproduce the "late reply with a reused correlation id"
race deterministically.
"""

from __future__ import annotations

import asyncio
import itertools
from typing import Any, Awaitable, Callable, Dict, List, Optional

from aio_pika.patterns.cutover import (
    CORRELATION_HEADER,
    EPOCH_HEADER,
    CallEnvelope,
    Endpoint,
    ReplyEnvelope,
    ReplyHandler,
)


class FakeBroker:
    def __init__(self, name: str) -> None:
        self.name = name
        self._method_queues: Dict[str, "asyncio.Queue[CallEnvelope]"] = {}
        self._reply_queues: Dict[str, "asyncio.Queue[ReplyEnvelope]"] = {}
        self._worker_tasks: List["asyncio.Task[None]"] = []
        self._seq = itertools.count(1)

    def method_queue(self, method: str) -> "asyncio.Queue[CallEnvelope]":
        return self._method_queues.setdefault(method, asyncio.Queue())

    def add_worker(
        self,
        method: str,
        handler: Callable[..., Awaitable[Any]],
        *,
        delay: float = 0.0,
    ) -> "asyncio.Task[None]":
        queue = self.method_queue(method)

        async def worker() -> None:
            while True:
                call = await queue.get()
                if delay:
                    await asyncio.sleep(delay)
                try:
                    result = await handler(**call.payload)
                    reply = ReplyEnvelope(
                        correlation_id=call.correlation_id,
                        epoch=call.epoch,
                        result=result,
                    )
                except Exception as exc:
                    reply = ReplyEnvelope(
                        correlation_id=call.correlation_id,
                        epoch=call.epoch,
                        error=exc,
                    )
                target = self._reply_queues.get(call.reply_to)
                if target is not None:
                    target.put_nowait(reply)

        task = asyncio.create_task(worker(), name=f"{self.name}:{method}")
        self._worker_tasks.append(task)
        return task

    async def shutdown(self) -> None:
        for task in self._worker_tasks:
            task.cancel()
        for task in self._worker_tasks:
            await asyncio.gather(task, return_exceptions=True)
        self._worker_tasks.clear()
        self._reply_queues.clear()
        self._method_queues.clear()


class FakeEndpoint:
    """:class:`Endpoint` implementation talking to a :class:`FakeBroker`."""

    def __init__(
        self,
        broker: FakeBroker,
        epoch: int,
        *,
        correlation_ids: Optional[List[str]] = None,
        relay_delay: float = 0.0,
    ) -> None:
        self.broker = broker
        self.epoch = epoch
        self.reply_queue = f"reply-{broker.name}-epoch{epoch}-{id(self)}"
        self._queue: "asyncio.Queue[ReplyEnvelope]" = asyncio.Queue()
        self._consumer: Optional["asyncio.Task[None]"] = None
        self._on_reply: Optional[ReplyHandler] = None
        self._closed = False
        self._relay_delay = relay_delay
        # Tests may force a repeating correlation id (e.g. a sequence number
        # that restarts at 1 on the new broker).
        self._correlation_ids = list(correlation_ids or [])
        self.published: List[CallEnvelope] = []

    async def start(self, on_reply: ReplyHandler) -> None:
        self._on_reply = on_reply
        self.broker._reply_queues[self.reply_queue] = self._queue

        async def consume() -> None:
            while True:
                reply = await self._queue.get()
                if self._relay_delay:
                    await asyncio.sleep(self._relay_delay)
                if self._on_reply is not None:
                    self._on_reply(reply)

        self._consumer = asyncio.create_task(
            consume(),
            name=f"consumer-{self.reply_queue}",
        )

    def next_correlation_id(self, default: str) -> str:
        if self._correlation_ids:
            return self._correlation_ids.pop(0)
        return default

    async def publish_call(self, call: CallEnvelope) -> None:
        self.published.append(call)
        self.broker.method_queue(call.method).put_nowait(call)

    async def deliver_reply(self, reply: ReplyEnvelope) -> None:
        """Test helper: inject a reply straight into this endpoint.

        After close the real temporary reply queue is being torn down, but a
        broker may still relay a message that was already in flight.  Deliver
        those directly to the handler so the client's discard logic runs.
        """
        if self._closed:
            if self._on_reply is not None:
                self._on_reply(reply)
            return
        self._queue.put_nowait(reply)

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._consumer is not None:
            self._consumer.cancel()
            await asyncio.gather(self._consumer, return_exceptions=True)
        self.broker._reply_queues.pop(self.reply_queue, None)


# Re-exported for test assertions on header constants.
__all__ = (
    "CORRELATION_HEADER",
    "EPOCH_HEADER",
    "Endpoint",
    "FakeBroker",
    "FakeEndpoint",
)
