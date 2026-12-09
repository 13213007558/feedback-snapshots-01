"""End-to-end cutover test against two real RabbitMQ brokers.

The isolated lab fixture provides the old and new broker coordinates through
``LAB_OLD_HOST`` / ``LAB_OLD_PORT`` and ``LAB_NEW_HOST`` / ``LAB_NEW_PORT``
(credentials in ``LAB_USER`` / ``LAB_PASSWORD``).  Without those variables
the test skips, so a plain checkout without backing services stays green.

Run it inside the lab, for example::

    python3 .feedback/lab.py --peers 1 -- pytest -q cutover_tests
"""

from __future__ import annotations

import asyncio
import os

import pytest

from aio_pika import connect
from aio_pika.patterns.cutover import (
    AioPikaEndpoint,
    CutoverRPCClient,
    register_worker,
)


def _broker_url(host_var: str, port_var: str) -> str | None:
    host = os.environ.get(host_var)
    port = os.environ.get(port_var)
    if not host or not port:
        return None
    user = os.environ.get("LAB_USER", "guest")
    password = os.environ.get("LAB_PASSWORD", "guest")
    return f"amqp://{user}:{password}@{host}:{port}/"


OLD_URL = _broker_url("LAB_OLD_HOST", "LAB_OLD_PORT")
NEW_URL = _broker_url("LAB_NEW_HOST", "LAB_NEW_PORT")
pytestmark = pytest.mark.skipif(
    not (OLD_URL and NEW_URL),
    reason="LAB_OLD_* / LAB_NEW_* broker coordinates are not provided",
)


async def summarize(*, name: str) -> dict:
    return {"summary": name}


def test_real_broker_cutover_keeps_replies_correlated(run_async):
    async def scenario() -> None:
        method = "cutover.lab.summarize"
        old_connection = await connect(OLD_URL)
        new_connection = await connect(NEW_URL)
        try:
            old_channel = await old_connection.channel()
            new_channel = await new_connection.channel()
            await register_worker(old_channel, method, summarize)
            await register_worker(new_channel, method, summarize)

            old_endpoint = AioPikaEndpoint(old_connection, epoch=1)
            new_endpoint = AioPikaEndpoint(new_connection, epoch=2)
            client = CutoverRPCClient(
                old_endpoint,
                call_timeout=5.0,
            )
            await client.start()
            try:
                before = await client.call(method, {"name": "before"})
                assert before == {"summary": "before"}

                result = await client.cutover(
                    new_endpoint,
                    drain_timeout=2.0,
                )
                assert result.drain.elapsed <= 2.0
                assert result.drain.timed_out == 0
                assert client.active_epoch == 2

                after = await client.call(method, {"name": "after"})
                assert after == {"summary": "after"}
                assert not client.pending
            finally:
                await client.close()
            await old_channel.close()
            await new_channel.close()
        finally:
            await old_connection.close()
            await new_connection.close()

    run_async(scenario)
