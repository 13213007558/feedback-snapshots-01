"""Library-level regression: a retired binding must not come back.

The T07 root cause lives in ``RobustQueue.restore``: it re-declares every
saved binding after a reconnect. This script drives a real RabbitMQ broker
through a same-name object and a late restore, the way a retired connection
recovers seconds after a cutover.

Usage inside the lab::

    python3 .feedback/lab.py -- python -m cutover.verify_library
"""
from __future__ import annotations

import asyncio
import os
import uuid

import aio_pika
from aio_pika import ExchangeType, Message


def url() -> str:
    user = os.environ["LAB_USER"]
    password = os.environ["LAB_PASSWORD"]
    host = os.environ["LAB_OLD_HOST"]
    port = os.environ.get("LAB_OLD_PORT", "5672")
    return f"amqp://{user}:{password}@{host}:{port}/"


async def publish_and_get(source, queue, routing_key):
    await source.publish(
        Message(routing_key.encode()), routing_key, mandatory=False
    )
    return await queue.get(no_ack=True, fail=False, timeout=2)


async def main() -> int:
    tag = uuid.uuid4().hex[:10]
    exchange_name = f"verify-ex-{tag}"
    queue_name = f"verify-q-{tag}"
    async with await aio_pika.connect_robust(
        url(), reconnect_interval=0.2, timeout=5
    ) as c:
        channel = await c.channel()
        source = await channel.declare_exchange(exchange_name, ExchangeType.DIRECT)
        queue = await channel.declare_queue(queue_name)

        await queue.bind(source, "live")
        await queue.bind(source, "retired")
        assert await publish_and_get(source, queue, "retired") is not None

        await queue.unbind(source, "retired")
        assert await publish_and_get(source, queue, "retired") is None

        # The retired object's save-set no longer contains the binding, and
        # even a handoff through a second object for the same queue name
        # must not reintroduce it.
        duplicate = await channel.declare_queue(queue_name, passive=True)
        assert duplicate is queue
        assert (source.name, "retired") not in queue._bindings
        assert (source.name, "retired") in queue._retired_bindings

        # A late restore, exactly what a delayed auto-reconnect triggers,
        # must not resurrect the retired binding.
        await queue.restore()
        assert await publish_and_get(source, queue, "retired") is None
        assert await publish_and_get(source, queue, "live") is not None

        # A re-bind is an explicit new intent, and must work again.
        await queue.bind(source, "retired")
        assert await publish_and_get(source, queue, "retired") is not None
        await queue.unbind(source, "retired")

        await queue.delete(if_unused=False, if_empty=False)
        await source.delete()

    print("LIBRARY_CUTOVER_OK", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
