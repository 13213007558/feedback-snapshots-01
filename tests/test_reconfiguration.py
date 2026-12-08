import json
import threading
import time
import uuid

import pytest

from redis import (
    CutoverRecord,
    PubSubReconfigurer,
    ReconfigurationJournal,
    SubscriptionPlan,
)
from redis.client import PubSub
from redis.exceptions import PubSubError


@pytest.fixture()
def prefix():
    return f"reconf-{uuid.uuid4().hex}"


def _as_text(value):
    return value.decode() if isinstance(value, bytes) else value


def _publish(client, channel, server_seq, **extra):
    payload = {"server_seq": server_seq, **extra}
    client.publish(channel, json.dumps(payload))


def _names(events):
    return [event.handler_name for event in events]


class TestSyncReconfiguration:
    def test_initial_subscription_delivers_to_its_handler(self, r, prefix):
        seen = []
        channel = f"{prefix}:a"
        with PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: seen.append(msg["data"])})
        ) as reconfigurer:
            time.sleep(0.2)
            _publish(r, channel, 1)
            assert reconfigurer.wait_for_delivery(1)
        assert [_as_text(item) for item in seen] == ['{"server_seq": 1}']
        assert reconfigurer.generation == 1

    def test_cutover_routes_pre_and_post_events_by_delivery_generation(self, r, prefix):
        old_seen, new_seen = [], []
        old_channel = f"{prefix}:old"
        new_channel = f"{prefix}:new"

        def old_handler(msg):
            old_seen.append(msg["data"])

        def new_handler(msg):
            new_seen.append(msg["data"])

        with PubSubReconfigurer(
            r,
            SubscriptionPlan({old_channel: old_handler}),
            callback_workers=2,
        ) as reconfigurer:
            time.sleep(0.2)
            _publish(r, old_channel, 1)
            assert reconfigurer.wait_for_delivery(1)

            record = reconfigurer.reconfigure(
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

            _publish(r, new_channel, 2)
            assert reconfigurer.wait_for_delivery(2)

        assert [_as_text(item) for item in old_seen] == ['{"server_seq": 1}']
        assert [_as_text(item) for item in new_seen] == ['{"server_seq": 2}']

    def test_slow_old_callback_finishes_under_old_generation(self, r, prefix):
        old_seen, new_seen = [], []
        old_channel = f"{prefix}:old"
        new_channel = f"{prefix}:new"
        shared = f"{prefix}:shared"
        slow_started = threading.Event()

        def slow_old_handler(msg):
            slow_started.set()
            time.sleep(0.4)
            old_seen.append(json.loads(msg["data"])["server_seq"])

        def new_handler(msg):
            new_seen.append(json.loads(msg["data"])["server_seq"])

        with PubSubReconfigurer(
            r,
            SubscriptionPlan({old_channel: slow_old_handler, shared: slow_old_handler}),
            callback_workers=2,
        ) as reconfigurer:
            time.sleep(0.2)
            _publish(r, old_channel, 1)
            _publish(r, shared, 2)
            assert slow_started.wait(5)
            assert reconfigurer.wait_for_acceptance(2)
            # Reconfigure while the first callback is still sleeping.
            record = reconfigurer.reconfigure(
                SubscriptionPlan({new_channel: new_handler, shared: new_handler})
            )
            assert tuple(map(_as_text, record.retained)) == (shared,)
            _publish(r, new_channel, 3)
            _publish(r, shared, 4)
            assert reconfigurer.wait_for_delivery(4)

        assert sorted(old_seen) == [1, 2]
        assert sorted(new_seen) == [3, 4]

    def test_overlapping_channel_is_delivered_exactly_once(self, r, prefix):
        shared = f"{prefix}:shared"
        deliveries = []
        plan_a = SubscriptionPlan(
            {shared: lambda msg: deliveries.append(("a", msg["data"]))}
        )
        plan_b = SubscriptionPlan(
            {shared: lambda msg: deliveries.append(("b", msg["data"]))}
        )

        with PubSubReconfigurer(r, plan_a) as reconfigurer:
            time.sleep(0.2)
            for seq in range(1, 6):
                _publish(r, shared, seq)
                time.sleep(0.02)
            reconfigurer.reconfigure(plan_b)
            for seq in range(6, 11):
                _publish(r, shared, seq)
                time.sleep(0.02)
            assert reconfigurer.wait_for_delivery(10)

        assert len(deliveries) == 10
        payloads = [json.loads(_as_text(seq))["server_seq"] for _, seq in deliveries]
        assert payloads == list(range(1, 11))
        # Every message is handled by exactly one generation's handler.
        assert all(handler in ("a", "b") for handler, _ in deliveries)

    def test_repeated_reconfiguration_does_not_add_threads(self, r, prefix):
        channel_a = f"{prefix}:a"
        channel_b = f"{prefix}:b"
        workers = 2
        baseline = threading.active_count()
        with PubSubReconfigurer(
            r,
            SubscriptionPlan({channel_a: lambda msg: None}),
            callback_workers=workers,
        ) as reconfigurer:
            time.sleep(0.2)
            # dispatcher + fixed callback pool are the only new threads
            assert threading.active_count() == baseline + 1 + workers
            for index in range(20):
                plan = (
                    SubscriptionPlan({channel_a: lambda msg: None})
                    if index % 2 == 0
                    else SubscriptionPlan(
                        {channel_a: lambda msg: None, channel_b: lambda msg: None}
                    )
                )
                reconfigurer.reconfigure(plan)
            assert threading.active_count() == baseline + 1 + workers
            assert reconfigurer.callback_pool_size == workers

    def test_journal_records_cutovers_and_delivery_numbers(self, r, prefix, tmp_path):
        journal_path = tmp_path / "reconfiguration.jsonl"
        channel = f"{prefix}:a"
        with PubSubReconfigurer(
            r,
            SubscriptionPlan({channel: lambda msg: None}),
            journal_path=journal_path,
        ) as reconfigurer:
            time.sleep(0.2)
            _publish(r, channel, 7)
            assert reconfigurer.wait_for_delivery(1)
            reconfigurer.reconfigure(SubscriptionPlan({channel: lambda msg: None}))

        journal = ReconfigurationJournal(journal_path)
        records = journal.records()
        cutovers = journal.cutovers()
        assert len(cutovers) == 1
        assert cutovers[0]["last_old_server_seq"] == 7
        message_records = [record for record in records if record["event"] == "message"]
        assert len(message_records) == 1
        assert message_records[0]["delivery_seq"] == 1
        assert message_records[0]["server_seq"] == 7
        assert message_records[0]["generation"] == 1

    def test_delivery_and_server_sequences_are_monotonic(self, r, prefix):
        channel = f"{prefix}:a"
        with PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: None})
        ) as reconfigurer:
            time.sleep(0.2)
            for seq in range(1, 11):
                _publish(r, channel, seq)
            assert reconfigurer.wait_for_delivery(10)
        events = reconfigurer.events()
        assert [event.delivery_seq for event in events] == list(range(1, 11))
        assert [event.server_seq for event in events] == list(range(1, 11))

    def test_reconfigure_with_no_channel_change_is_a_noop_boundary(self, r, prefix):
        channel = f"{prefix}:a"
        with PubSubReconfigurer(
            r, SubscriptionPlan({channel: lambda msg: None})
        ) as reconfigurer:
            time.sleep(0.2)
            record = reconfigurer.reconfigure(
                SubscriptionPlan({channel: lambda msg: None})
            )
            assert record.added == ()
            assert record.removed == ()
            assert record.expected_acknowledgements == 0
            assert record.acknowledged == 0
            assert record.generation == 2

    def test_invalid_worker_count_is_rejected(self, r):
        with pytest.raises(ValueError):
            PubSubReconfigurer(r, SubscriptionPlan(), callback_workers=0)

    def test_failed_initial_subscription_does_not_leak_threads(
        self, r, prefix, monkeypatch
    ):
        channel = f"{prefix}:a"
        baseline = threading.active_count()

        def boom(*args, **kwargs):
            raise PubSubError("simulated subscription failure")

        monkeypatch.setattr(PubSub, "subscribe", boom)
        with pytest.raises(PubSubError):
            PubSubReconfigurer(r, SubscriptionPlan({channel: lambda msg: None}))
        time.sleep(0.1)
        assert threading.active_count() == baseline

    def test_close_raises_when_callbacks_do_not_drain(self, r, prefix, monkeypatch):
        channel = f"{prefix}:a"
        release = threading.Event()

        def blocking_handler(msg):
            release.wait(5)

        reconfigurer = PubSubReconfigurer(
            r, SubscriptionPlan({channel: blocking_handler})
        )
        time.sleep(0.2)
        _publish(r, channel, 1)
        time.sleep(0.2)
        with pytest.raises(PubSubError):
            reconfigurer.close(timeout=0.1)
        release.set()
        reconfigurer.close(timeout=5)
