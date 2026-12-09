"""Cutover-safe RPC client across two RabbitMQ brokers.

Run with two broker URLs::

    OLD_URL=amqp://user:pass@old-broker/ NEW_URL=amqp://user:pass@new-broker/ \
        python docs/examples/cutover_rpc.py

The old and new brokers each host a worker for the ``files.summarize``
method.  The client keeps serving calls while the active endpoint flips,
and every pre-cutover call either receives its own reply or fails with an
explicit timeout - a late reply from the old broker can never be attached
to a new request because pending calls are keyed by the
``(epoch, correlation_id)`` pair.
"""

import asyncio
import os

from aio_pika import connect
from aio_pika.patterns.cutover import (
    AioPikaEndpoint,
    CutoverRPCClient,
    register_worker,
)

METHOD = "files.summarize"


async def summarize(*, path: str) -> dict:
    await asyncio.sleep(0)
    return {"path": path, "digest": f"sum-of-{path}"}


async def main() -> None:
    old_url = os.environ["OLD_URL"]
    new_url = os.environ["NEW_URL"]

    old_connection = await connect(old_url)
    new_connection = await connect(new_url)
    old_channel = await old_connection.channel()
    new_channel = await new_connection.channel()

    # Both brokers must already be able to receive work before the flip.
    await register_worker(old_channel, METHOD, summarize)
    await register_worker(new_channel, METHOD, summarize)

    old_endpoint = AioPikaEndpoint(old_connection, epoch=1)
    new_endpoint = AioPikaEndpoint(new_connection, epoch=2)

    client = CutoverRPCClient(old_endpoint, call_timeout=5.0)
    await client.start()
    try:
        print("before cutover:", await client.call(METHOD, {"path": "a.txt"}))

        report = await client.cutover(new_endpoint, drain_timeout=2.0)
        print(
            "cutover finished in %.3fs, timed out=%d, dropped old replies=%d"
            % (
                report.drain.elapsed,
                report.drain.timed_out,
                report.drain.dropped_replies,
            ),
        )

        print("after cutover:", await client.call(METHOD, {"path": "b.txt"}))
    finally:
        await client.close()
        await old_channel.close()
        await new_channel.close()
        await old_connection.close()
        await new_connection.close()


if __name__ == "__main__":
    asyncio.run(main())
