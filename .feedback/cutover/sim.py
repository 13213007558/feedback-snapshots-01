"""Deterministic in-process broker simulator for offline end-to-end checks.

It models the AMQP semantics the T21 invariant depends on: per-channel delivery
tags that start at one, per-channel unacked sets, ``basic.nack`` multiple
range semantics, requeue with a redelivered flag and fresh tags on redelivery,
and channel close returning unacked messages to the queue. It shares the real
:class:`~cutover.settlement.ConsumerSession` and engine code with the live
pika transport; only the socket-facing channel is replaced.
"""
from __future__ import annotations

import asyncio
import itertools
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from model import OLD, NEW


@dataclass
class SimMessage:
    body: bytes
    headers: dict[str, Any] = field(default_factory=dict)
    message_id: Optional[str] = None
    redelivered: bool = False


class SimMethod:
    def __init__(self, delivery_tag: int, redelivered: bool, consumer_tag: str):
        self.delivery_tag = delivery_tag
        self.redelivered = redelivered
        self.consumer_tag = consumer_tag


class SimProperties:
    def __init__(self, headers: Optional[dict[str, Any]] = None,
                 message_id: Optional[str] = None):
        self.headers = headers or {}
        self.message_id = message_id


class SimChannel:
    channel_number_counter = itertools.count(1)

    def __init__(self, broker: 'SimBroker', loop: asyncio.AbstractEventLoop):
        self.broker = broker
        self.loop = loop
        self.channel_number = next(self.channel_number_counter)
        self.next_tag = 1
        self.unacked: dict[int, tuple[SimMessage, str]] = {}
        self.consumers: dict[str, Callable[..., None]] = {}
        self.prefetch_count = 0
        self.closed = False
        self.close_events: list[str] = []

    def basic_qos(self, prefetch_size: int = 0, prefetch_count: int = 0,
                  global_qos: bool = False, callback: Any = None) -> None:
        self.prefetch_count = int(prefetch_count or 0)

    def basic_consume(self, queue: str, on_message_callback: Callable[..., None],
                      auto_ack: bool = False, exclusive: bool = False,
                      consumer_tag: Optional[str] = None,
                      arguments: Any = None, callback: Any = None) -> str:
        if consumer_tag is None:
            consumer_tag = f'sim-ctag-{self.channel_number}-{len(self.consumers) + 1}'
        self.consumers[consumer_tag] = on_message_callback
        self.broker.register_consumer(queue, self, consumer_tag)
        self.loop.call_soon(self._pump, queue, consumer_tag)
        return consumer_tag

    def basic_ack(self, delivery_tag: int, multiple: bool = False) -> None:
        if multiple:
            tags = [t for t in self.unacked if t <= delivery_tag]
        else:
            tags = [delivery_tag] if delivery_tag in self.unacked else []
        for tag in tags:
            self.unacked.pop(tag, None)

    def basic_nack(self, delivery_tag: int = 0, multiple: bool = False,
                   requeue: bool = True) -> None:
        if multiple:
            tags = sorted(t for t in self.unacked if t <= delivery_tag)
        else:
            tags = [delivery_tag] if delivery_tag in self.unacked else []
        requeued: list[SimMessage] = []
        for tag in tags:
            message, queue = self.unacked.pop(tag)
            if requeue:
                message.redelivered = True
                requeued.append(message)
                # publish_raw kicks this queue's consumers, including this channel.
                self.broker.publish_raw(queue, message, front=True)

    def basic_cancel(self, consumer_tag: str, callback: Any = None) -> None:
        self.consumers.pop(consumer_tag, None)

    def close(self, reply_code: int = 200, reply_text: str = 'Normal shutdown') -> None:
        if self.closed:
            return
        self.closed = True
        self.close_events.append(reply_text)
        for tag, (message, queue) in list(self.unacked.items()):
            message.redelivered = True
            self.broker.publish_raw(queue, message, front=True)
        self.unacked.clear()
        self.broker.deregister_channel(self)

    def _pump(self, queue: str, consumer_tag: str) -> None:
        if self.closed or consumer_tag not in self.consumers:
            return
        callback = self.consumers[consumer_tag]
        while True:
            if self.prefetch_count and len(self.unacked) >= self.prefetch_count:
                return
            message = self.broker.pop(queue)
            if message is None:
                return
            tag = self.next_tag
            self.next_tag += 1
            self.unacked[tag] = (message, queue)
            method = SimMethod(tag, message.redelivered, consumer_tag)
            properties = SimProperties(message.headers, message.message_id)
            callback(self, method, properties, message.body)


class SimBroker:
    def __init__(self, role: str):
        self.role = role
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.queues: dict[str, deque[SimMessage]] = {}
        self.channels: set[SimChannel] = set()
        self._consumers: dict[str, list[tuple[SimChannel, str]]] = {}

    def declare_queue(self, queue: str) -> None:
        self.queues.setdefault(queue, deque())

    def _kick(self, queue: str) -> None:
        """Schedule delivery pumps for every active consumer of the queue."""
        if self.loop is None:
            return
        for channel, consumer_tag in self._consumers.get(queue, []):
            self.loop.call_soon(channel._pump, queue, consumer_tag)

    def publish_raw(self, queue: str, message: SimMessage, front: bool = False) -> None:
        self.declare_queue(queue)
        if front:
            self.queues[queue].appendleft(message)
        else:
            self.queues[queue].append(message)
        self._kick(queue)

    def publish(self, queue: str, body: bytes, headers: dict[str, Any],
                message_id: Optional[str] = None) -> None:
        self.publish_raw(queue, SimMessage(body=body, headers=dict(headers),
                                           message_id=message_id))

    def pop(self, queue: str) -> Optional[SimMessage]:
        q = self.queues.get(queue)
        return q.popleft() if q else None

    def register_channel(self, channel: SimChannel) -> None:
        self.channels.add(channel)

    def deregister_channel(self, channel: SimChannel) -> None:
        self.channels.discard(channel)

    def register_consumer(self, queue: str, channel: SimChannel, tag: str) -> None:
        self._consumers.setdefault(queue, []).append((channel, tag))

    def consumers_for(self, queue: str) -> list[tuple[SimChannel, str]]:
        return self._consumers.get(queue, [])

    def consumer_bindings(self):
        for queue, bindings in self._consumers.items():
            for channel, tag in bindings:
                yield queue, tag

    def census(self) -> dict[str, Any]:
        rows = []
        for channel in sorted(self.channels, key=lambda c: c.channel_number):
            unacked = len(channel.unacked)
            rows.append({
                'name': f'sim-{self.role}-conn/{channel.channel_number}',
                'connection': f'sim-{self.role}',
                'number': channel.channel_number,
                'state': 'closed' if channel.closed else 'running',
                'unacknowledged': unacked,
                'idle': unacked == 0 and not channel.closed,
            })
        return {'available': True, 'simulated': True, 'host': f'sim-{self.role}',
                'channels': rows,
                'idle_channels': sum(1 for row in rows if row['idle']),
                'open_channels': len(rows)}


class SimTransport:
    """Transport implementation backed by two independent SimBrokers."""

    def __init__(self) -> None:
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.brokers = {OLD: SimBroker(OLD), NEW: SimBroker(NEW)}
        self._sessions: dict[str, SimChannel] = {}

    async def declare(self, side: str, names: dict[str, str]) -> None:
        self.brokers[side].declare_queue(names['queue'])

    async def start_session(self, *, side: str, session_id: str, generation: int,
                            queue: str, prefetch: int, sink: Callable[..., None],
                            on_delivery: Callable[..., None]):
        from settlement import ConsumerSession
        loop = asyncio.get_running_loop()
        self.loop = loop
        for broker in self.brokers.values():
            broker.loop = loop
        broker = self.brokers[side]
        channel = SimChannel(broker, loop)
        broker.register_channel(channel)
        session = ConsumerSession(session_id, side, generation, channel,
                                  clock=loop.time, sink=sink)

        def deliver(ch, method, properties, body):
            on_delivery(session, method.delivery_tag, method.redelivered,
                        body, properties.headers)

        channel.basic_qos(prefetch_count=prefetch)
        channel.basic_consume(queue, deliver, consumer_tag=f'{session_id}-ctag')
        self._sessions[session_id] = channel
        return session

    async def publish(self, side: str, names: dict[str, str], payload: dict[str, Any],
                      headers: Optional[dict[str, Any]] = None) -> None:
        import json
        hdrs = dict(headers or {})
        hdrs.setdefault('x-experiment', payload.get('experiment'))
        self.brokers[side].publish(
            names['queue'], json.dumps(payload, separators=(',', ':')).encode('utf-8'),
            headers=hdrs, message_id=payload.get('business_id'))

    async def census(self, side: str) -> dict[str, Any]:
        return self.brokers[side].census()

    async def close_session(self, session) -> None:
        channel = self._sessions.pop(session.session_id, None)
        session.mark_close_started()
        if channel is not None:
            channel.close()
        session.mark_closed()

    async def aclose(self) -> None:
        for channel in list(self._sessions.values()):
            channel.close()
        self._sessions.clear()
