"""Wire-format tests for the real aio-pika transport adapter.

No RabbitMQ is involved: lightweight stand-ins record the published
:class:`aio_pika.Message` and feed a crafted reply back through the same
handler the endpoint registers on its temporary queue.
"""

from __future__ import annotations

import pickle

from aio_pika.message import Message
from aio_pika.patterns.cutover import (
    CORRELATION_HEADER,
    EPOCH_HEADER,
    AioPikaEndpoint,
    CallEnvelope,
    ReplyEnvelope,
)


class FakeQueue:
    def __init__(self, name: str) -> None:
        self.name = name
        self.consumer = None
        self.cancelled: list[str] = []
        self.deleted = False

    async def consume(self, callback, **kwargs: object) -> str:
        self.consumer = callback
        return "consumer-tag"

    async def cancel(self, tag: str) -> None:
        self.cancelled.append(tag)

    async def delete(self) -> None:
        self.deleted = True


class FakeExchange:
    def __init__(self) -> None:
        self.published: list[tuple[Message, str]] = []

    async def publish(self, message: Message, routing_key: str, **_: object):
        self.published.append((message, routing_key))


class FakeChannel:
    def __init__(self) -> None:
        self.default_exchange = FakeExchange()
        self.queue = FakeQueue("amq.gen-temp-reply")
        self.closed = False

    async def declare_queue(self, name: object, **kwargs: object) -> FakeQueue:
        return self.queue

    async def close(self) -> None:
        self.closed = True


class FakeConnection:
    def __init__(self) -> None:
        self.channel_obj = FakeChannel()

    async def channel(self) -> FakeChannel:
        return self.channel_obj


def test_endpoint_publishes_epoch_headers_and_consumes_reply(run_async):
    async def scenario() -> None:
        connection = FakeConnection()
        endpoint = AioPikaEndpoint(connection, epoch=7)
        received: list[ReplyEnvelope] = []

        await endpoint.start(received.append)
        assert endpoint.reply_queue == "amq.gen-temp-reply"

        call = CallEnvelope(
            method="summarize",
            payload={"name": "a.txt"},
            correlation_id="cid-42",
            epoch=7,
            reply_to=endpoint.reply_queue,
            timeout=0.25,
        )
        await endpoint.publish_call(call)

        published = connection.channel_obj.default_exchange.published
        message, routing_key = published[0]
        assert routing_key == "summarize"
        assert message.correlation_id == "cid-42"
        assert message.reply_to == "amq.gen-temp-reply"
        assert message.headers[EPOCH_HEADER] == 7
        assert message.headers[CORRELATION_HEADER] == "cid-42"
        assert message.expiration == 250
        assert pickle.loads(message.body) == {"name": "a.txt"}

        # A worker reply on the temporary queue is parsed back into an
        # envelope carrying the same epoch and correlation id.
        reply_message = Message(
            pickle.dumps({"summary": "a.txt"}),
            type="result",
            correlation_id="cid-42",
            headers={EPOCH_HEADER: 7, CORRELATION_HEADER: "cid-42"},
        )
        await connection.channel_obj.queue.consumer(reply_message)
        assert len(received) == 1
        assert received[0] == ReplyEnvelope(
            correlation_id="cid-42",
            epoch=7,
            result={"summary": "a.txt"},
        )

        await endpoint.close()
        assert connection.channel_obj.queue.deleted
        assert connection.channel_obj.closed

    run_async(scenario)


def test_endpoint_drops_reply_with_wrong_epoch_headers(run_async):
    async def scenario() -> None:
        connection = FakeConnection()
        endpoint = AioPikaEndpoint(connection, epoch=2)
        received: list[ReplyEnvelope] = []
        await endpoint.start(received.append)

        # A reply that claims an epoch this endpoint never owned is still
        # surfaced so the client can count and discard it by composite key.
        stale = Message(
            pickle.dumps("stale"),
            type="result",
            correlation_id="cid-9",
            headers={EPOCH_HEADER: 1, CORRELATION_HEADER: "cid-9"},
        )
        await connection.channel_obj.queue.consumer(stale)
        assert received == [
            ReplyEnvelope(correlation_id="cid-9", epoch=1, result="stale"),
        ]

        await endpoint.close()

    run_async(scenario)


def test_endpoint_close_is_idempotent(run_async):
    async def scenario() -> None:
        endpoint = AioPikaEndpoint(FakeConnection(), epoch=1)
        await endpoint.start(lambda _reply: None)
        await endpoint.close()
        await endpoint.close()

    run_async(scenario)
