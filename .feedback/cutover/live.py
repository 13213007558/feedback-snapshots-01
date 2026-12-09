"""Live pika transport: real AsyncioConnection per consumer session.

Each consumer generation gets its own connection and channel, matching the
two overlapping consumer connections in the task. Settlement still goes
through :class:`~cutover.settlement.ConsumerSession`, so a late old-session
nack is serialized on the old channel only.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Optional

import pika
from pika.adapters.asyncio_connection import AsyncioConnection

import topology
from model import NEW, OLD
from settlement import ConsumerSession


class _PikaConnection:
    def __init__(self, conn: AsyncioConnection, close_future: asyncio.Future):
        self.conn = conn
        self.close_future = close_future


class LiveTransport:
    def __init__(self) -> None:
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self._pub: dict[str, _PikaConnection] = {}
        self._pub_channel: dict[str, Any] = {}
        self._sessions: dict[str, _PikaConnection] = {}

    async def connect(self) -> None:
        self.loop = asyncio.get_running_loop()
        for side in (OLD, NEW):
            connection = await self._open_connection(side, tag=f'publisher-{side}')
            channel = await self._open_channel(connection.conn)
            self._pub[side] = connection
            self._pub_channel[side] = channel

    async def _open_connection(self, side: str, *, tag: str) -> _PikaConnection:
        loop = asyncio.get_running_loop()
        open_future: asyncio.Future = loop.create_future()
        close_future: asyncio.Future = loop.create_future()

        def on_open(conn: AsyncioConnection) -> None:
            if not open_future.done():
                open_future.set_result(conn)

        def on_open_error(_conn: AsyncioConnection, exc: BaseException) -> None:
            if not open_future.done():
                open_future.set_exception(exc if isinstance(exc, Exception)
                                          else RuntimeError(str(exc)))

        def on_close(_conn: AsyncioConnection, exc: Optional[BaseException]) -> None:
            if not close_future.done():
                close_future.set_result(exc)

        params = topology.connection_parameters(side)
        AsyncioConnection(parameters=params, on_open_callback=on_open,
                          on_open_error_callback=on_open_error,
                          on_close_callback=on_close)
        try:
            conn = await asyncio.wait_for(open_future, timeout=20)
        except Exception:
            raise RuntimeError(f'could not open {tag} connection to {side} broker')
        return _PikaConnection(conn, close_future)

    async def _open_channel(self, conn: AsyncioConnection) -> Any:
        loop = asyncio.get_running_loop()
        channel_future: asyncio.Future = loop.create_future()

        def on_channel_open(channel: Any) -> None:
            if not channel_future.done():
                channel_future.set_result(channel)

        conn.channel(on_open_callback=on_channel_open)
        return await asyncio.wait_for(channel_future, timeout=15)

    async def _rpc(self, channel: Any, method_name: str, **kwargs: Any) -> Any:
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        kwargs['callback'] = lambda frame: (
            future.set_result(frame) if not future.done() else None)
        getattr(channel, method_name)(**kwargs)
        return await asyncio.wait_for(future, timeout=10)

    async def declare(self, side: str, names: dict[str, str]) -> None:
        channel = self._pub_channel[side]
        await self._rpc(channel, 'exchange_declare',
                        exchange=names['exchange'], exchange_type='direct',
                        durable=True)
        await self._rpc(channel, 'queue_declare', queue=names['queue'], durable=True)
        await self._rpc(channel, 'queue_bind', queue=names['queue'],
                        exchange=names['exchange'], routing_key=names['routing_key'])

    async def start_session(self, *, side: str, session_id: str, generation: int,
                            queue: str, prefetch: int, sink: Callable[..., None],
                            on_delivery: Callable[..., None]) -> ConsumerSession:
        connection = await self._open_connection(side, tag=session_id)
        channel = await self._open_channel(connection.conn)
        await self._rpc(channel, 'basic_qos', prefetch_count=prefetch)
        session = ConsumerSession(session_id, side, generation, channel,
                                  clock=asyncio.get_running_loop().time, sink=sink)

        def on_message(message_channel: Any, method: Any, properties: Any,
                       body: bytes) -> None:
            headers = dict(getattr(properties, 'headers', None) or {})
            on_delivery(session, method.delivery_tag, bool(method.redelivered),
                        body, headers)

        channel.basic_consume(queue=queue, on_message_callback=on_message,
                              auto_ack=False, consumer_tag=f'{session_id}-ctag')
        self._sessions[session_id] = connection
        return session

    async def publish(self, side: str, names: dict[str, str], payload: dict[str, Any],
                      headers: Optional[dict[str, Any]] = None) -> None:
        channel = self._pub_channel[side]
        body = json.dumps(payload, separators=(',', ':')).encode('utf-8')
        properties = pika.BasicProperties(
            content_type='application/json',
            message_id=str(payload.get('business_id') or payload.get('batch_id')),
            headers=dict(headers or {}))
        channel.basic_publish(exchange=names['exchange'],
                              routing_key=names['routing_key'],
                              body=body, properties=properties, mandatory=False)

    async def census(self, side: str) -> dict[str, Any]:
        return await asyncio.to_thread(topology.channel_census, side)

    async def close_session(self, session: ConsumerSession) -> None:
        holder = self._sessions.pop(session.session_id, None)
        session.mark_close_started()
        if holder is None:
            session.mark_closed()
            return
        try:
            holder.conn.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(holder.close_future, timeout=3.0)
        except asyncio.TimeoutError:
            pass
        session.mark_closed()

    async def aclose(self) -> None:
        for session_id, holder in list(self._sessions.items()):
            try:
                holder.conn.close()
            except Exception:
                pass
        self._sessions.clear()
        for side, holder in list(self._pub.items()):
            try:
                holder.conn.close()
            except Exception:
                pass
        self._pub.clear()
        self._pub_channel.clear()
