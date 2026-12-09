"""Behavioural tests for the broker cutover RPC coordination.

Every scenario runs against :mod:`cutover_tests.fake_broker`, so no
RabbitMQ or Docker is required.  Tests are written as plain synchronous
functions that drive coroutines with ``asyncio.run``.
"""

from __future__ import annotations

import asyncio
import time

import pytest

from aio_pika.patterns.cutover import (
    CutoverError,
    CutoverRPCClient,
    ReplyEnvelope,
)

from .fake_broker import FakeBroker, FakeEndpoint


async def summarize(*, name: str) -> dict:
    await asyncio.sleep(0)
    return {"summary": name}


async def fail(**_: object) -> dict:
    raise ValueError("boom")


def percentile(samples: list[float], pct: float) -> float:
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    rank = int(round((pct / 100.0) * (len(ordered) - 1)))
    index = min(len(ordered) - 1, rank)
    return ordered[index]


async def start_pair(
    *,
    old_delay: float = 0.0,
    new_delay: float = 0.0,
    **client_kwargs: object,
) -> tuple[
    CutoverRPCClient,
    FakeBroker,
    FakeEndpoint,
    FakeBroker,
    FakeEndpoint,
]:
    old_broker = FakeBroker("old")
    new_broker = FakeBroker("new")
    old_broker.add_worker("summarize", summarize, delay=old_delay)
    new_broker.add_worker("summarize", summarize, delay=new_delay)

    old_endpoint = FakeEndpoint(old_broker, epoch=1)
    new_endpoint = FakeEndpoint(new_broker, epoch=2)

    client = CutoverRPCClient(old_endpoint, **client_kwargs)
    await client.start()
    return client, old_broker, old_endpoint, new_broker, new_endpoint


async def shutdown(brokers: list[FakeBroker]) -> None:
    for broker in brokers:
        await broker.shutdown()


# ---------------------------------------------------------------------------
# Correctness on a single, healthy broker
# ---------------------------------------------------------------------------


def test_healthy_call_returns_matching_result(run_async):
    async def scenario() -> None:
        client, old_broker, _, _, _ = await start_pair()
        try:
            result = await client.call("summarize", {"name": "a.txt"})
            assert result == {"summary": "a.txt"}
            assert not client.pending
        finally:
            await client.close()
            await shutdown([old_broker])

    run_async(scenario)


def test_three_concurrent_streams_stay_correlated(run_async):
    async def scenario() -> None:
        client, old_broker, _, _, _ = await start_pair()
        try:
            names = ["alpha", "beta", "gamma"]
            results = await asyncio.gather(
                *[client.call("summarize", {"name": name}) for name in names]
            )
            assert results == [{"summary": name} for name in names]
        finally:
            await client.close()
            await shutdown([old_broker])

    run_async(scenario)


def test_remote_error_propagates_and_clears_pending(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        old_broker.add_worker("summarize", fail)
        endpoint = FakeEndpoint(old_broker, epoch=1)
        client = CutoverRPCClient(endpoint)
        await client.start()
        try:
            with pytest.raises(ValueError, match="boom"):
                await client.call("summarize", {})
            assert not client.pending
        finally:
            await client.close()
            await old_broker.shutdown()

    run_async(scenario)


def test_explicit_call_timeout_raises_and_removes_pending(run_async):
    async def scenario() -> None:
        client, old_broker, _, _, _ = await start_pair(call_timeout=0.05)
        # No worker for this method, so no reply ever comes back.
        try:
            with pytest.raises(asyncio.TimeoutError):
                await client.call("missing", {}, timeout=0.05)
            assert not client.pending
        finally:
            await client.close()
            await shutdown([old_broker])

    run_async(scenario)


def test_publish_failure_propagates_and_clears_pending(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        endpoint = FakeEndpoint(old_broker, epoch=1)

        async def broken_publish(call: object) -> None:
            raise ConnectionError("broker gone")

        endpoint.publish_call = broken_publish
        client = CutoverRPCClient(endpoint)
        await client.start()
        try:
            with pytest.raises(ConnectionError, match="broker gone"):
                await client.call("summarize", {})
            assert not client.pending
        finally:
            await client.close()
            await old_broker.shutdown()

    run_async(scenario)


# ---------------------------------------------------------------------------
# The core cutover hazard: reused correlation ids and late replies
# ---------------------------------------------------------------------------


def test_late_old_reply_with_reused_correlation_id_is_never_mismatched(
    run_async,
):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        new_broker = FakeBroker("new")
        # Old replies lag behind, as they do during the real cutover window.
        old_broker.add_worker("summarize", summarize, delay=0.5)
        new_broker.add_worker("summarize", summarize)

        # Both brokers hand out the same "correlation id" - a sequence
        # number restarted at 1, the root cause of the swapped replies.
        old_endpoint = FakeEndpoint(
            old_broker,
            epoch=1,
            correlation_ids=["seq-1"] * 5,
        )
        new_endpoint = FakeEndpoint(
            new_broker,
            epoch=2,
            correlation_ids=["seq-1"] * 5,
        )
        client = CutoverRPCClient(old_endpoint)

        def reuse_sequence(_default: str = "") -> str:
            # Every endpoint restarts its sequence at seq-1, the exact
            # collision the epoch key must protect against.
            return client._active.next_correlation_id(_default)

        client._new_correlation_id = reuse_sequence
        await client.start()

        try:
            # A pre-cutover request on the old broker; hold its reply back.
            old_call = asyncio.create_task(
                client.call("summarize", {"name": "old-request"}),
            )
            await asyncio.sleep(0.02)
            assert client.pending == ((1, "seq-1"),)

            # Cut over while the old reply is still in flight.
            result = await client.cutover(
                new_endpoint,
                drain_timeout=0.3,
            )
            assert result.old_epoch == 1
            assert result.new_epoch == 2
            # The held reply could not arrive in time: explicit timeout,
            # never a result belonging to another request.
            with pytest.raises(asyncio.TimeoutError):
                await old_call
            assert result.drain.timed_out == 1

            # New calls run on the new broker and reuse the same id.
            new_result = await client.call("summarize", {"name": "new-request"})
            assert new_result == {"summary": "new-request"}
            assert client.active_epoch == 2

            # Now the old broker's late reply finally shows up, carrying the
            # very same correlation id as the new request.
            await old_endpoint.deliver_reply(
                ReplyEnvelope(
                    correlation_id="seq-1",
                    epoch=1,
                    result={"summary": "STALE-OLD-ANSWER"},
                ),
            )
            await asyncio.sleep(0.05)

            # The new call kept its own answer; the stale reply was dropped.
            assert client.dropped_replies(epoch=1) == 1
            assert not client.pending
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_replies_are_isolated_between_brokers_by_epoch(run_async):
    async def scenario() -> None:
        (
            client,
            old_broker,
            old_endpoint,
            new_broker,
            new_endpoint,
        ) = await start_pair()
        try:
            result = await client.cutover(new_endpoint, drain_timeout=0.5)
            assert result.drain.elapsed <= 0.5
            assert result.drain.timed_out == 0

            # A reply stamped with the dead epoch arrives on the old queue.
            await old_endpoint.deliver_reply(
                ReplyEnvelope(correlation_id="x", epoch=1, result="stale"),
            )
            # And an unknown id on the current epoch.
            await new_endpoint.deliver_reply(
                ReplyEnvelope(correlation_id="ghost", epoch=2, result="ghost"),
            )
            await asyncio.sleep(0.05)

            assert client.dropped_replies(epoch=1) == 1
            assert client.dropped_replies(epoch=2) == 1
            assert client.dropped_replies() == 2
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_in_flight_call_completes_during_drain_window(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        new_broker = FakeBroker("new")
        # Old worker takes a moment but finishes well inside the drain.
        old_broker.add_worker("summarize", summarize, delay=0.08)
        new_broker.add_worker("summarize", summarize)
        old_endpoint = FakeEndpoint(old_broker, epoch=1)
        new_endpoint = FakeEndpoint(new_broker, epoch=2)

        client = CutoverRPCClient(old_endpoint)
        await client.start()
        try:
            old_call = asyncio.create_task(
                client.call("summarize", {"name": "late-but-ok"}),
            )
            await asyncio.sleep(0.02)

            result = await client.cutover(
                new_endpoint,
                drain_timeout=1.0,
            )
            answer = await old_call
            assert answer == {"summary": "late-but-ok"}
            assert result.drain.timed_out == 0
            assert result.drain.elapsed < 1.0
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_drain_deadline_gives_explicit_timeout(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        new_broker = FakeBroker("new")
        old_broker.add_worker("summarize", summarize, delay=1.0)
        new_broker.add_worker("summarize", summarize)
        old_endpoint = FakeEndpoint(old_broker, epoch=1)
        new_endpoint = FakeEndpoint(new_broker, epoch=2)

        client = CutoverRPCClient(old_endpoint)
        await client.start()
        try:
            old_call = asyncio.create_task(
                client.call("summarize", {"name": "never-in-time"}),
            )
            await asyncio.sleep(0.02)

            started = time.monotonic()
            result = await client.cutover(
                new_endpoint,
                drain_timeout=0.15,
            )
            elapsed = time.monotonic() - started

            with pytest.raises(asyncio.TimeoutError):
                await old_call
            assert result.drain.timed_out == 1
            assert 0.15 <= elapsed < 0.5
            assert result.drain.elapsed <= 0.5
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_transition_reply_queue_drains_within_two_seconds(run_async):
    async def scenario() -> None:
        (
            client,
            old_broker,
            _,
            new_broker,
            new_endpoint,
        ) = await start_pair()
        try:
            result = await client.cutover(new_endpoint, drain_timeout=2.0)
            assert result.drain.elapsed <= 2.0
            assert not [
                key for key in client.pending if key[0] == result.old_epoch
            ]
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


# ---------------------------------------------------------------------------
# Continuous traffic and latency budget
# ---------------------------------------------------------------------------


def test_three_streams_keep_working_through_cutover_with_zero_failures(
    run_async,
):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        new_broker = FakeBroker("new")
        old_broker.add_worker("summarize", summarize)
        new_broker.add_worker("summarize", summarize)
        old_endpoint = FakeEndpoint(old_broker, epoch=1)
        new_endpoint = FakeEndpoint(new_broker, epoch=2)
        client = CutoverRPCClient(old_endpoint)
        await client.start()

        failures: list[BaseException] = []
        latencies: list[float] = []
        stop = asyncio.Event()
        streams = ("billing", "catalog", "search")

        async def stream(stream_name: str) -> None:
            counter = 0
            while not stop.is_set():
                counter += 1
                started = time.monotonic()
                try:
                    answer = await client.call(
                        "summarize",
                        {"name": f"{stream_name}-{counter}"},
                    )
                    assert answer == {"summary": f"{stream_name}-{counter}"}
                    latencies.append(time.monotonic() - started)
                except Exception as exc:  # pragma: no cover - assertion aid
                    failures.append(exc)
                await asyncio.sleep(0)

        tasks = [
            asyncio.create_task(stream(name)) for name in streams
        ]
        try:
            await asyncio.sleep(0.05)
            await client.cutover(new_endpoint, drain_timeout=1.0)
            await asyncio.sleep(0.05)
            stop.set()
            await asyncio.gather(*tasks)

            assert failures == []
            assert len(latencies) >= 30
            assert percentile(latencies, 99) < 0.15
            assert max(latencies) < 0.15
        finally:
            stop.set()
            await asyncio.gather(*tasks, return_exceptions=True)
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_healthy_traffic_p99_under_150ms(run_async):
    async def scenario() -> None:
        client, old_broker, _, _, _ = await start_pair()
        latencies: list[float] = []
        try:
            for index in range(200):
                started = time.monotonic()
                result = await client.call("summarize", {"name": str(index)})
                assert result == {"summary": str(index)}
                latencies.append(time.monotonic() - started)

            assert percentile(latencies, 99) < 0.15
        finally:
            await client.close()
            await shutdown([old_broker])

    run_async(scenario)


# ---------------------------------------------------------------------------
# State machine guards and lifecycle
# ---------------------------------------------------------------------------


def test_cutover_rejects_same_epoch(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        new_broker = FakeBroker("new")
        old_endpoint = FakeEndpoint(old_broker, epoch=1)
        clash_endpoint = FakeEndpoint(new_broker, epoch=1)
        client = CutoverRPCClient(old_endpoint)
        await client.start()
        try:
            with pytest.raises(CutoverError, match="distinct epoch"):
                await client.cutover(clash_endpoint)
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_calls_after_close_fail_cleanly(run_async):
    async def scenario() -> None:
        client, old_broker, _, _, _ = await start_pair()
        await client.close()
        with pytest.raises(CutoverError, match="closed"):
            await client.call("summarize", {})
        await shutdown([old_broker])

    run_async(scenario)


def test_close_cancels_pending_calls(run_async):
    async def scenario() -> None:
        old_broker = FakeBroker("old")
        endpoint = FakeEndpoint(old_broker, epoch=1)
        client = CutoverRPCClient(endpoint)
        await client.start()
        try:
            pending_call = asyncio.create_task(client.call("missing", {}))
            await asyncio.sleep(0.02)
            await client.close()
            with pytest.raises(asyncio.CancelledError):
                await pending_call
        finally:
            await old_broker.shutdown()

    run_async(scenario)


def test_correlation_ids_are_unique_per_call_by_default(run_async):
    async def scenario() -> None:
        client, old_broker, old_endpoint, _, _ = await start_pair()
        try:
            await asyncio.gather(
                *[client.call("summarize", {"name": str(i)}) for i in range(20)]
            )
            ids = [call.correlation_id for call in old_endpoint.published]
            assert len(ids) == len(set(ids))
        finally:
            await client.close()
            await shutdown([old_broker])

    run_async(scenario)


def test_empty_reply_queue_drains_without_waiting_for_timeout(run_async):
    async def scenario() -> None:
        (
            client,
            old_broker,
            _,
            new_broker,
            new_endpoint,
        ) = await start_pair()
        try:
            # No in-flight calls: the drain must return immediately instead
            # of burning the whole 2 second budget.
            started = time.monotonic()
            result = await client.cutover(new_endpoint, drain_timeout=2.0)
            elapsed = time.monotonic() - started

            assert result.drain.timed_out == 0
            assert result.drain.elapsed < 0.05
            assert elapsed < 0.05
            assert not client.pending
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_old_endpoint_is_closed_after_cutover(run_async):
    async def scenario() -> None:
        (
            client,
            old_broker,
            old_endpoint,
            new_broker,
            new_endpoint,
        ) = await start_pair()
        try:
            await client.cutover(new_endpoint, drain_timeout=0.5)
            assert old_endpoint._closed is True
            assert new_endpoint._closed is False
            assert client.active_epoch == 2
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)


def test_new_calls_are_published_to_new_broker_only(run_async):
    async def scenario() -> None:
        (
            client,
            old_broker,
            old_endpoint,
            new_broker,
            new_endpoint,
        ) = await start_pair()
        try:
            await client.call("summarize", {"name": "on-old"})
            await client.cutover(new_endpoint, drain_timeout=0.5)
            await client.call("summarize", {"name": "on-new"})

            old_names = [
                call.payload["name"] for call in old_endpoint.published
            ]
            new_names = [
                call.payload["name"] for call in new_endpoint.published
            ]
            assert old_names == ["on-old"]
            assert new_names == ["on-new"]
            assert all(call.epoch == 1 for call in old_endpoint.published)
            assert all(call.epoch == 2 for call in new_endpoint.published)
        finally:
            await client.close()
            await shutdown([old_broker, new_broker])

    run_async(scenario)
