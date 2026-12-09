"""Broker cutover safe RPC client.

The default :class:`~aio_pika.patterns.RPC` helper matches a reply to the
waiting coroutine through the message ``correlation_id`` alone.  During the
few tens of seconds while traffic is moved from one broker to another two
brokers and several business streams are live at the same time, and a
correlation id that repeats across the two sides (a monotonic sequence
number, a timestamp based id, etc.) lets a late reply from the old broker be
delivered to a *different* request issued against the new broker.  The
customer then observes answers attached to the wrong requests.

This module adds an explicit broker generation, called an *epoch*, to every
in-flight call.  Pending calls are keyed by the ``(epoch, correlation_id)``
pair and every reply is accepted only when it carries the same epoch.  A
reply that arrives after its call finished, or whose epoch is no longer
known, can never resolve another call: it is counted and discarded.

Typical lifecycle::

    old_endpoint = AioPikaEndpoint(old_connection, ...)
    new_endpoint = AioPikaEndpoint(new_connection, ...)

    client = CutoverRPCClient(old_endpoint)
    await client.start()

    # new broker is already reachable, traffic is still on the old one
    result = await client.cutover(new_endpoint, drain_timeout=2.0)

    # every pre-cutover call got its reply or an explicit timeout, the old
    # temporary reply queue is empty and the old endpoint is closed
    assert result.drain.elapsed <= 2.0

    await client.close()

The coordination logic is intentionally independent of the AMQP transport.
Anything implementing :class:`Endpoint` can be used, which keeps the whole
cutover state machine testable without a running RabbitMQ.
"""

from __future__ import annotations

import asyncio
import contextlib
import pickle
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Optional, Protocol, Tuple

from aio_pika.abc import AbstractConnection, AbstractIncomingMessage
from aio_pika.exchange import ExchangeType
from aio_pika.message import Message


# Headers used on the wire.  The epoch travels alongside the AMQP
# correlation_id so both sides can validate the broker generation.
EPOCH_HEADER = "x-rpc-epoch"
CORRELATION_HEADER = "x-rpc-correlation-id"
DEFAULT_DRAIN_TIMEOUT = 2.0

# Sentinel meaning "use the client level call_timeout default".
_USE_DEFAULT: object = object()


class CutoverError(RuntimeError):
    """Raised when a cutover client is used in an invalid state."""


@dataclass(frozen=True)
class CallEnvelope:
    """A request handed to an :class:`Endpoint` for delivery."""

    method: str
    payload: Dict[str, Any]
    correlation_id: str
    epoch: int
    reply_to: str
    timeout: Optional[float] = None


@dataclass(frozen=True)
class ReplyEnvelope:
    """A response delivered back from an :class:`Endpoint`."""

    correlation_id: str
    epoch: int
    result: Any = None
    error: Optional[BaseException] = None

    @property
    def is_error(self) -> bool:
        return self.error is not None


# An endpoint pushes every reply it observes through this callback.  The
# callback is synchronous: it must never await, so a slow consumer cannot
# block the AMQP consumer loop.
ReplyHandler = Callable[[ReplyEnvelope], None]


class Endpoint(Protocol):
    """One broker side of an RPC conversation.

    An endpoint owns a single temporary reply queue.  Two endpoints created
    against two different brokers never share a reply queue, therefore a
    reply produced on the old broker can never be delivered on the new one.
    """

    epoch: int
    reply_queue: str

    async def start(self, on_reply: ReplyHandler) -> None:
        """Declare the reply queue and begin consuming replies."""

    async def publish_call(self, call: CallEnvelope) -> None:
        """Publish a request to the broker."""

    async def close(self) -> None:
        """Cancel the consumer and delete the temporary reply queue."""


@dataclass
class _Pending:
    future: "asyncio.Future[Any]"
    epoch: int
    correlation_id: str
    method: str
    created_at: float


@dataclass
class DrainReport:
    """Outcome of draining an old endpoint.

    :param epoch: broker generation that was drained
    :param elapsed: wall clock seconds spent draining
    :param timed_out: calls still without a reply when the deadline elapsed
    :param dropped_replies: replies without a matching pending call
    """

    epoch: int
    elapsed: float
    timed_out: int = 0
    timed_out_calls: Tuple[str, ...] = field(default_factory=tuple)
    dropped_replies: int = 0


@dataclass
class CutoverResult:
    """Summary returned by :meth:`CutoverRPCClient.cutover`."""

    old_epoch: int
    new_epoch: int
    drain: DrainReport


class CutoverRPCClient:
    """Coordinates RPC calls across an old and a new broker.

    :param initial: endpoint attached to the broker that serves traffic now
    :param call_timeout: default per-call timeout in seconds.  ``None`` means
        the caller manages timeouts itself; a value gives every call an
        explicit deadline instead of waiting forever for a lost reply.
    :param drain_timeout: default drain window in seconds for
        :meth:`cutover`
    """

    def __init__(
        self,
        initial: Endpoint,
        *,
        call_timeout: Optional[float] = None,
        drain_timeout: float = DEFAULT_DRAIN_TIMEOUT,
    ) -> None:
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._call_timeout = call_timeout
        self._drain_timeout = drain_timeout

        self._active: Optional[Endpoint] = initial
        self._draining: Optional[Endpoint] = None
        self._closed = False
        self._started = False

        self._pending: Dict[Tuple[int, str], _Pending] = {}
        self._dropped_replies: Dict[int, int] = {}
        self._epoch = initial.epoch

    @property
    def active_epoch(self) -> int:
        """Broker generation that receives newly issued calls."""
        return self._epoch

    @property
    def pending(self) -> Tuple[Tuple[int, str], ...]:
        """``(epoch, correlation_id)`` keys of all unfinished calls."""
        return tuple(self._pending)

    def dropped_replies(self, epoch: Optional[int] = None) -> int:
        """Number of unmatched replies, optionally for one epoch."""
        if epoch is None:
            return sum(self._dropped_replies.values())
        return self._dropped_replies.get(epoch, 0)

    async def start(self) -> None:
        if self._started:
            raise CutoverError("client already started")
        if self._active is None:
            raise CutoverError("no active endpoint")
        self._loop = asyncio.get_running_loop()
        await self._active.start(self._on_reply)
        self._started = True

    def _new_correlation_id(self) -> str:
        # A random uuid4 is globally unique, but the epoch in the composite
        # key is what makes a reused sequence number safe across brokers.
        return str(uuid.uuid4())

    async def call(
        self,
        method: str,
        kwargs: Optional[Dict[str, Any]] = None,
        *,
        timeout: object = _USE_DEFAULT,
    ) -> Any:
        """Invoke ``method`` on the active broker and await its reply.

        A timeout raises :class:`asyncio.TimeoutError`; transport or routing
        failures propagate as their original exception.  Either way the
        pending entry is removed, so a late reply can never touch another
        call.
        """
        if self._closed:
            raise CutoverError("client is closed")
        if not self._started or self._active is None:
            raise CutoverError("client is not started")
        effective_timeout = (
            self._call_timeout if timeout is _USE_DEFAULT else timeout
        )

        endpoint = self._active
        epoch = endpoint.epoch
        correlation_id = self._new_correlation_id()
        key = (epoch, correlation_id)

        assert self._loop is not None
        future = self._loop.create_future()
        self._pending[key] = _Pending(
            future=future,
            epoch=epoch,
            correlation_id=correlation_id,
            method=method,
            created_at=time.monotonic(),
        )

        envelope = CallEnvelope(
            method=method,
            payload=dict(kwargs or {}),
            correlation_id=correlation_id,
            epoch=epoch,
            reply_to=endpoint.reply_queue,
            timeout=effective_timeout,
        )

        try:
            await endpoint.publish_call(envelope)
            if effective_timeout is None:
                return await future
            return await asyncio.wait_for(
                future,
                timeout=effective_timeout,
            )
        finally:
            self._pending.pop(key, None)

    def _on_reply(self, reply: ReplyEnvelope) -> None:
        key = (reply.epoch, reply.correlation_id)
        pending = self._pending.get(key)

        if pending is None or pending.future.done():
            # Unknown epoch, already timed out, or cancelled.  This reply is
            # dead and must never be routed to a different request.
            self._dropped_replies[reply.epoch] = (
                self._dropped_replies.get(reply.epoch, 0) + 1
            )
            return

        if reply.is_error:
            pending.future.set_exception(
                reply.error
                or CutoverError("error reply without an exception"),
            )
        else:
            pending.future.set_result(reply.result)

    async def cutover(
        self,
        new_endpoint: Endpoint,
        *,
        drain_timeout: Optional[float] = None,
        start_new: bool = True,
        close_old: bool = True,
    ) -> CutoverResult:
        """Move new traffic onto ``new_endpoint`` and drain the old one.

        :param new_endpoint: endpoint attached to the target broker; it must
            already be able to receive work
        :param drain_timeout: maximum seconds to wait for pre-cutover calls;
            defaults to the client level value
        :param start_new: declare and consume the new reply queue here.  Pass
            ``False`` when the endpoint was started ahead of time.
        :param close_old: close the old endpoint once the drain window ends
        :returns: :class:`CutoverResult` describing the drain.
        """
        if self._closed:
            raise CutoverError("client is closed")
        if not self._started:
            raise CutoverError("client is not started")
        if self._draining is not None:
            raise CutoverError("a cutover is already in progress")
        if self._active is None:
            raise CutoverError("no active endpoint to replace")
        if new_endpoint.epoch == self._active.epoch:
            raise CutoverError("new endpoint must use a distinct epoch")

        old = self._active
        old_epoch = old.epoch
        self._draining = old

        if start_new:
            await new_endpoint.start(self._on_reply)
        # Flip routing first: every call published after this point goes to
        # the new broker while old replies keep flowing into the old queue.
        self._active = new_endpoint
        self._epoch = new_endpoint.epoch

        report = await self._drain(
            old,
            drain_timeout
            if drain_timeout is not None
            else self._drain_timeout,
        )

        if close_old:
            await old.close()
        self._draining = None

        return CutoverResult(
            old_epoch=old_epoch,
            new_epoch=new_endpoint.epoch,
            drain=report,
        )

    async def _drain(
        self,
        endpoint: Endpoint,
        timeout: float,
    ) -> DrainReport:
        epoch = endpoint.epoch
        timeout = max(timeout, 0.0)
        started_at = time.monotonic()
        deadline = started_at + timeout
        timed_out_keys = set()

        while True:
            pending_keys = [
                key
                for key, item in self._pending.items()
                if item.epoch == epoch
            ]
            if not pending_keys:
                break

            now = time.monotonic()
            if now >= deadline:
                timed_out_keys.update(pending_keys)
                break

            await asyncio.sleep(
                min(0.005, deadline - now),
            )

        timed_out_calls = []
        for key in timed_out_keys:
            pending = self._pending.pop(key, None)
            if pending is None or pending.future.done():
                continue
            pending.future.set_exception(
                asyncio.TimeoutError(
                    f"RPC call {pending.method!r} on epoch {epoch} "
                    "did not finish before the cutover drain deadline",
                ),
            )
            timed_out_calls.append(pending.correlation_id)

        return DrainReport(
            epoch=epoch,
            elapsed=time.monotonic() - started_at,
            timed_out=len(timed_out_calls),
            timed_out_calls=tuple(timed_out_calls),
            dropped_replies=self._dropped_replies.get(epoch, 0),
        )

    async def close(self) -> None:
        """Cancel every pending call and close both endpoints."""
        if self._closed:
            return
        self._closed = True

        for pending in self._pending.values():
            if not pending.future.done():
                pending.future.cancel()
        self._pending.clear()

        for endpoint in (self._draining, self._active):
            if endpoint is None:
                continue
            await endpoint.close()
        self._draining = None
        self._active = None


__all__ = (
    "AioPikaEndpoint",
    "CORRELATION_HEADER",
    "CallEnvelope",
    "CutoverError",
    "CutoverResult",
    "CutoverRPCClient",
    "DEFAULT_DRAIN_TIMEOUT",
    "DrainReport",
    "EPOCH_HEADER",
    "Endpoint",
    "ReplyEnvelope",
    "ReplyHandler",
    "register_worker",
)


# ---------------------------------------------------------------------------
# aio-pika transport adapter
# ---------------------------------------------------------------------------


class AioPikaEndpoint:
    """:class:`Endpoint` backed by a real aio-pika channel.

    Each endpoint gets its own exclusive, auto-delete temporary reply queue
    on the broker it is connected to.  Two brokers never share that queue,
    which physically prevents an old-broker reply from reaching the new
    endpoint even when correlation ids repeat.
    """

    def __init__(
        self,
        connection: AbstractConnection,
        epoch: int,
        *,
        rpc_exchange: str = "",
        serializer: Any = None,
        content_type: str = "application/python-pickle",
    ) -> None:
        self._connection = connection
        self.epoch = epoch
        self._rpc_exchange_name = rpc_exchange
        self._serialize = getattr(serializer, "dumps", pickle.dumps)
        self._deserialize = getattr(serializer, "loads", pickle.loads)
        self._content_type = content_type

        self._channel: Any = None
        self._exchange: Any = None
        self._queue: Any = None
        self._consumer_tag: Optional[str] = None
        self._on_reply: Optional[ReplyHandler] = None
        self.reply_queue = ""

    async def start(self, on_reply: ReplyHandler) -> None:
        self._on_reply = on_reply
        self._channel = await self._connection.channel()

        if self._rpc_exchange_name:
            self._exchange = await self._channel.declare_exchange(
                self._rpc_exchange_name,
                ExchangeType.DIRECT,
                auto_delete=True,
            )
        else:
            self._exchange = self._channel.default_exchange

        self._queue = await self._channel.declare_queue(
            None,
            auto_delete=True,
            durable=False,
        )
        self.reply_queue = self._queue.name
        self._consumer_tag = await self._queue.consume(
            self._handle_reply,
            exclusive=True,
            no_ack=True,
        )

    async def _handle_reply(self, message: AbstractIncomingMessage) -> None:
        if self._on_reply is None:
            return
        headers = message.headers or {}
        try:
            epoch = int(headers.get(EPOCH_HEADER, self.epoch))
            correlation_id = (
                headers.get(CORRELATION_HEADER) or message.correlation_id
            )
        except (TypeError, ValueError):
            return
        if correlation_id is None:
            return

        error: Optional[BaseException] = None
        result: Any = None
        try:
            payload = self._deserialize(message.body)
        except Exception as exc:  # pragma: no cover - defensive
            error = exc
        else:
            if message.type == "error":
                error = (
                    payload
                    if isinstance(payload, BaseException)
                    else CutoverError(repr(payload))
                )
            else:
                result = payload

        self._on_reply(
            ReplyEnvelope(
                correlation_id=correlation_id,
                epoch=epoch,
                result=result,
                error=error,
            ),
        )

    async def publish_call(self, call: CallEnvelope) -> None:
        message = Message(
            self._serialize(call.payload),
            content_type=self._content_type,
            correlation_id=call.correlation_id,
            reply_to=call.reply_to,
            type="call",
            expiration=(
                None if call.timeout is None else int(call.timeout * 1000)
            ),
            headers={
                EPOCH_HEADER: call.epoch,
                CORRELATION_HEADER: call.correlation_id,
                "From": call.reply_to,
            },
        )
        await self._exchange.publish(
            message,
            routing_key=call.method,
            mandatory=True,
        )

    async def close(self) -> None:
        if self._channel is None:
            return
        with contextlib.suppress(Exception):
            if self._consumer_tag is not None and self._queue is not None:
                await self._queue.cancel(self._consumer_tag)
        with contextlib.suppress(Exception):
            if self._queue is not None:
                await self._queue.delete()
        with contextlib.suppress(Exception):
            await self._channel.close()
        self._channel = None
        self._exchange = None
        self._queue = None
        self._consumer_tag = None
        self.reply_queue = ""


async def register_worker(
    channel: Any,
    method: str,
    func: Callable[..., Awaitable[Any]],
    *,
    rpc_exchange: str = "",
    serializer: Any = None,
) -> Tuple[Any, str, Any]:
    """Register an RPC worker that echoes epoch and correlation headers.

    The worker answers on the ``reply_to`` queue named by each call and
    copies :data:`EPOCH_HEADER` / :data:`CORRELATION_HEADER` unchanged, so
    the client can validate that the reply belongs to the same broker
    generation and request.
    """
    dumps = getattr(serializer, "dumps", pickle.dumps)
    loads = getattr(serializer, "loads", pickle.loads)
    content_type = getattr(
        serializer,
        "CONTENT_TYPE",
        "application/python-pickle",
    )

    if rpc_exchange:
        exchange = await channel.declare_exchange(
            rpc_exchange,
            ExchangeType.DIRECT,
            auto_delete=True,
        )
        queue = await channel.declare_queue(method, auto_delete=True)
        await queue.bind(exchange, method)
    else:
        exchange = channel.default_exchange
        queue = await channel.declare_queue(method, auto_delete=True)

    async def handle(message: AbstractIncomingMessage) -> None:
        headers = message.headers or {}
        try:
            payload = loads(message.body)
            result = await func(**(payload or {}))
            body = dumps(result)
            message_type = "result"
        except Exception as error:
            body = dumps(error)
            message_type = "error"

        reply = Message(
            body,
            content_type=content_type,
            correlation_id=message.correlation_id,
            type=message_type,
            headers={
                EPOCH_HEADER: headers.get(EPOCH_HEADER),
                CORRELATION_HEADER: headers.get(
                    CORRELATION_HEADER,
                    message.correlation_id,
                ),
            },
        )
        await channel.default_exchange.publish(
            reply,
            routing_key=message.reply_to,
            mandatory=False,
        )
        await message.ack()

    consumer_tag = await queue.consume(handle)
    return queue, consumer_tag, exchange
