import asyncio
import json
import uuid

import pytest

from redis.asyncio import PubSubReconfigurer
from redis.asyncio.client import PubSub
from redis.exceptions import PubSubError
from redis.reconfiguration import (
    CutoverRecord,
    ReconfigurationJournal,
    SubscriptionPlan,
)


@pytest.fixture()
def prefix():
    return f"reconf-async-{uuid.uuid4().hex}"


def _publish(client, channel, server_seq, **extra):
    return client.publish(channel, json.dumps({"server_seq": server_seq, **extra}))


def _as_text(value):
    return value.decode() if isinstance(value, bytes) else value


class TestAsyncReconfiguration:
    async def test_initial_subscription_delivers_to_its_handler(self, r, prefix):
        seen = []
        channel = f"{prefix}:a"
        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: seen.append(msg["data"])})
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        await _publish(r, channel, 1)
        assert await reconfigurer.wait_for_delivery(1)
        await reconfigurer.aclose()
        assert [_as_text(item) for item in seen] == ['{"server_seq": 1}']
        assert reconfigurer.generation == 1

    async def test_cutover_routes_pre_and_post_events_by_delivery_generation(
        self, r, prefix
    ):
        old_seen, new_seen = [], []
        old_channel = f"{prefix}:old"
        new_channel = f"{prefix}:new"

        def old_handler(msg):
            old_seen.append(msg["data"])

        def new_handler(msg):
            new_seen.append(msg["data"])

        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({old_channel: old_handler}), callback_workers=2
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        await _publish(r, old_channel, 1)
        assert await reconfigurer.wait_for_delivery(1)

        record = await reconfigurer.reconfigure(
            SubscriptionPlan({new_channel: new_handler})
        )
        assert isinstance(record, CutoverRecord)
        assert record.previous_generation == 1
        assert record.generation == 2
        assert tuple(map(_as_text, record.added)) == (new_channel,)
        assert tuple(map(_as_text, record.removed)) == (old_channel,)
        assert record.retained == ()
        assert record.acknowledged == 2
        assert record.last_old_delivery_seq == 1
        assert record.last_old_server_seq == 1

        await _publish(r, new_channel, 2)
        assert await reconfigurer.wait_for_delivery(2)
        await reconfigurer.aclose()

        assert [_as_text(item) for item in old_seen] == ['{"server_seq": 1}']
        assert [_as_text(item) for item in new_seen] == ['{"server_seq": 2}']

    async def test_slow_old_callback_finishes_under_old_generation(self, r, prefix):
        old_seen, new_seen = [], []
        old_channel = f"{prefix}:old"
        new_channel = f"{prefix}:new"
        shared = f"{prefix}:shared"
        slow_started = asyncio.Event()

        async def slow_old_handler(msg):
            slow_started.set()
            await asyncio.sleep(0.4)
            old_seen.append(json.loads(_as_text(msg["data"]))["server_seq"])

        def new_handler(msg):
            new_seen.append(json.loads(_as_text(msg["data"]))["server_seq"])

        reconfigurer = PubSubReconfigurer(
            r,
            SubscriptionPlan({old_channel: slow_old_handler, shared: slow_old_handler}),
            callback_workers=2,
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        await _publish(r, old_channel, 1)
        await _publish(r, shared, 2)
        await slow_started.wait()
        assert await reconfigurer.wait_for_acceptance(2)
        record = await reconfigurer.reconfigure(
            SubscriptionPlan({new_channel: new_handler, shared: new_handler})
        )
        assert tuple(map(_as_text, record.retained)) == (shared,)
        await _publish(r, new_channel, 3)
        await _publish(r, shared, 4)
        assert await reconfigurer.wait_for_delivery(4)
        await reconfigurer.aclose()

        assert sorted(old_seen) == [1, 2]
        assert sorted(new_seen) == [3, 4]

    async def test_overlapping_channel_is_delivered_exactly_once(self, r, prefix):
        shared = f"{prefix}:shared"
        deliveries = []
        plan_a = SubscriptionPlan(
            {shared: lambda msg: deliveries.append(("a", msg["data"]))}
        )
        plan_b = SubscriptionPlan(
            {shared: lambda msg: deliveries.append(("b", msg["data"]))}
        )

        reconfigurer = PubSubReconfigurer(r, plan_a)
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        for seq in range(1, 6):
            await _publish(r, shared, seq)
            await asyncio.sleep(0.02)
        await reconfigurer.reconfigure(plan_b)
        for seq in range(6, 11):
            await _publish(r, shared, seq)
            await asyncio.sleep(0.02)
        assert await reconfigurer.wait_for_delivery(10)
        await reconfigurer.aclose()

        assert len(deliveries) == 10
        payloads = [json.loads(_as_text(data))["server_seq"] for _, data in deliveries]
        assert payloads == list(range(1, 11))
        assert all(handler in ("a", "b") for handler, _ in deliveries)

    async def test_repeated_reconfiguration_does_not_add_tasks(self, r, prefix):
        channel_a = f"{prefix}:a"
        channel_b = f"{prefix}:b"
        workers = 2
        reconfigurer = PubSubReconfigurer(
            r,
            SubscriptionPlan({channel_a: lambda msg: None}),
            callback_workers=workers,
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        baseline = len(asyncio.all_tasks())
        for index in range(20):
            plan = (
                SubscriptionPlan({channel_a: lambda msg: None})
                if index % 2 == 0
                else SubscriptionPlan(
                    {channel_a: lambda msg: None, channel_b: lambda msg: None}
                )
            )
            await reconfigurer.reconfigure(plan)
        # Only the dispatcher plus the fixed callback tasks are present.
        assert len(asyncio.all_tasks()) == baseline
        assert reconfigurer.callback_pool_size == workers
        await reconfigurer.aclose()

    async def test_journal_records_cutovers_and_delivery_numbers(
        self, r, prefix, tmp_path
    ):
        journal_path = tmp_path / "reconfiguration-async.jsonl"
        channel = f"{prefix}:a"
        reconfigurer = PubSubReconfigurer(
            r,
            SubscriptionPlan({channel: lambda msg: None}),
            journal_path=journal_path,
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        await _publish(r, channel, 7)
        assert await reconfigurer.wait_for_delivery(1)
        await reconfigurer.reconfigure(SubscriptionPlan({channel: lambda msg: None}))
        await reconfigurer.aclose()

        journal = ReconfigurationJournal(journal_path)
        cutovers = journal.cutovers()
        assert len(cutovers) == 1
        assert cutovers[0]["last_old_server_seq"] == 7
        message_records = [
            record for record in journal.records() if record["event"] == "message"
        ]
        assert len(message_records) == 1
        assert message_records[0]["delivery_seq"] == 1
        assert message_records[0]["server_seq"] == 7
        assert message_records[0]["generation"] == 1

    async def test_delivery_and_server_sequences_are_monotonic(self, r, prefix):
        channel = f"{prefix}:a"
        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: None})
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        for seq in range(1, 11):
            await _publish(r, channel, seq)
        assert await reconfigurer.wait_for_delivery(10)
        events = reconfigurer.events()
        await reconfigurer.aclose()
        assert [event.delivery_seq for event in events] == list(range(1, 11))
        assert [event.server_seq for event in events] == list(range(1, 11))

    async def test_reconfigure_with_no_channel_change_is_a_noop_boundary(
        self, r, prefix
    ):
        channel = f"{prefix}:a"
        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: None})
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        record = await reconfigurer.reconfigure(
            SubscriptionPlan({channel: lambda msg: None})
        )
        assert record.added == ()
        assert record.removed == ()
        assert record.expected_acknowledgements == 0
        assert record.acknowledged == 0
        assert record.generation == 2
        await reconfigurer.aclose()

    async def test_invalid_worker_count_is_rejected(self, r):
        with pytest.raises(ValueError):
            PubSubReconfigurer(r, SubscriptionPlan(), callback_workers=0)

    async def test_failed_start_does_not_leak_tasks(self, r, prefix, monkeypatch):
        channel = f"{prefix}:a"
        baseline = len(asyncio.all_tasks())

        async def boom(*args, **kwargs):
            raise PubSubError("simulated subscription failure")

        monkeypatch.setattr(PubSub, "subscribe", boom)
        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: None})
        )
        with pytest.raises(PubSubError):
            await reconfigurer.start()
        await asyncio.sleep(0.1)
        assert len(asyncio.all_tasks()) == baseline

    async def test_context_manager_lifecycle(self, r, prefix):
        channel = f"{prefix}:a"
        seen = []
        async with PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: seen.append(msg["data"])})
        ) as reconfigurer:
            await asyncio.sleep(0.2)
            await _publish(r, channel, 1)
            assert await reconfigurer.wait_for_delivery(1)
        assert len(seen) == 1

    async def test_close_raises_when_callbacks_do_not_drain(self, r, prefix):
        channel = f"{prefix}:a"
        gate = asyncio.Event()

        async def blocking_handler(msg):
            await gate.wait()

        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: blocking_handler})
        )
        await reconfigurer.start()
        await asyncio.sleep(0.2)
        await _publish(r, channel, 1)
        assert await reconfigurer.wait_for_acceptance(1)
        with pytest.raises(PubSubError):
            await reconfigurer.aclose(timeout=0.1)
        gate.set()
        await reconfigurer.aclose(timeout=5)
