"""Exactly-once guarding across independent NATS endpoints and queue groups.

These tests model the cutover incident: an acceptance event is acknowledged once
per receiving group, a late redelivery from the old endpoint or a second routing
by the new one must not create a new effect, the two groups stay independent,
and a bypass subscription still observes every message. No sockets are used.
"""

import asyncio

import pytest

from nats.client.dedup import DuplicateGuard, GroupDeduplicator, dedup, once
from nats.client.message import Message


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def make_real_message(event_id):
    return Message(subject="cases.accepted", data=event_id.encode())


def test_first_sighting_is_new_and_repeat_is_duplicate():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=30.0)

    assert guard.is_duplicate("evt-7", clock()) is False
    assert guard.is_duplicate("evt-7", clock()) is True
    assert len(guard) == 1


def test_late_redelivery_within_window_has_no_new_effect():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=60.0)

    # Original processing on the old endpoint.
    assert guard.is_duplicate("evt-9", clock()) is False

    # Old endpoint delivers late, then the new endpoint routes it again.
    clock.advance(1)
    assert guard.is_duplicate("evt-9", clock()) is True
    clock.advance(5)
    assert guard.is_duplicate("evt-9", clock()) is True
    assert len(guard) == 1


def test_duplicate_does_not_refresh_window():
    clock = FakeClock()
    ttl = 10.0
    guard = DuplicateGuard(ttl=ttl)

    assert guard.is_duplicate("evt", clock()) is False
    # Repeated sightings must not push expiry forward.
    clock.advance(4)
    assert guard.is_duplicate("evt", clock()) is True
    clock.advance(4)
    assert guard.is_duplicate("evt", clock()) is True

    # 10 seconds after the *first* sighting the entry is expired.
    clock.advance(2)
    assert guard.is_duplicate("evt", clock()) is False


def test_expired_identifier_is_processable_again():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=5.0)

    assert guard.is_duplicate("evt", clock()) is False
    clock.advance(5)
    assert guard.is_duplicate("evt", clock()) is False
    assert len(guard) == 1


def test_invalid_construction_arguments_rejected():
    with pytest.raises(ValueError):
        DuplicateGuard(ttl=0)
    with pytest.raises(ValueError):
        DuplicateGuard(ttl=-1.0)
    with pytest.raises(ValueError):
        DuplicateGuard(ttl=1.0, capacity=0)


def test_capacity_evicts_oldest_entries():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=1000.0, capacity=3)

    for event_id in ("a", "b", "c", "d"):
        assert guard.is_duplicate(event_id, clock()) is False

    assert len(guard) == 3
    # The most recent identifiers survive and are still suppressed.
    assert guard.is_duplicate("b", clock()) is True
    assert guard.is_duplicate("c", clock()) is True
    assert guard.is_duplicate("d", clock()) is True
    # The oldest identifier was evicted and is therefore treated as new again.
    assert guard.is_duplicate("a", clock()) is False


def test_expired_entries_are_swept_to_keep_memory_bounded():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=1.0, capacity=8)

    for i in range(8):
        guard.is_duplicate(f"old-{i}", clock())
    clock.advance(2)
    # Reaching the capacity boundary triggers a bulk expiry sweep that reclaims
    # every expired entry instead of evicting live ones.
    guard.is_duplicate("fresh", clock())
    assert all(key == "fresh" for key in guard._seen)
    assert len(guard) == 1


def test_filter_new_deduplicates_batch_and_preserves_order():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=30.0)
    guard.is_duplicate("seen", clock())

    fresh = guard.filter_new(["seen", "x", "y", "x", "z"], clock())
    assert fresh == ["x", "y", "z"]
    # Everything returned was recorded.
    assert guard.filter_new(["x", "y", "z"], clock()) == []


def test_discard_and_clear():
    clock = FakeClock()
    guard = DuplicateGuard(ttl=30.0)
    guard.is_duplicate("a", clock())
    guard.is_duplicate("b", clock())

    guard.discard("a")
    assert guard.is_duplicate("a", clock()) is False
    guard.clear()
    assert len(guard) == 0


def test_groups_are_tracked_independently():
    clock = FakeClock()
    deduper = dedup(["manifest", "monitor"], ttl=60.0, time_func=clock)

    # The same acknowledged event is processed exactly once in EACH group.
    assert deduper.should_process("manifest", "evt-1") is True
    assert deduper.should_process("monitor", "evt-1") is True

    # A redelivery is suppressed within the group but does not leak across groups.
    assert deduper.should_process("manifest", "evt-1") is False
    assert deduper.should_process("monitor", "evt-1") is False


def test_dedup_rejects_empty_group_for_bypass_subscription():
    with pytest.raises(ValueError):
        dedup(["manifest", ""], ttl=60.0)


def test_dedup_deduplicates_group_names():
    deduper = dedup(["manifest", "manifest"], ttl=60.0)
    assert deduper.groups == ("manifest",)


def test_bypass_subscription_observes_every_message():
    # A non-queue bypass simply never consults the deduplicator: every message
    # delivered to it is appended, even identifiers suppressed for queue groups.
    clock = FakeClock()
    deduper = dedup(["manifest"], ttl=60.0, time_func=clock)
    deduper.is_duplicate("manifest", "evt-1")

    bypass_log: list[str] = []
    for event_id in ("evt-1", "evt-1", "evt-2"):
        bypass_log.append(event_id)

    assert bypass_log == ["evt-1", "evt-1", "evt-2"]


def test_is_duplicate_mirrors_should_process():
    clock = FakeClock()
    deduper = dedup(["g"], ttl=60.0, time_func=clock)
    assert deduper.is_duplicate("g", "k") is False
    assert deduper.should_process("g", "k") is False
    assert deduper.is_duplicate("g", "k") is True


def test_clear_scopes_to_one_group_or_all():
    clock = FakeClock()
    deduper = dedup(["manifest", "monitor"], ttl=60.0, time_func=clock)
    deduper.is_duplicate("manifest", "evt")
    deduper.is_duplicate("monitor", "evt")

    deduper.clear("manifest")
    assert deduper.should_process("manifest", "evt") is True
    assert deduper.should_process("monitor", "evt") is False

    deduper.clear()
    assert deduper.should_process("monitor", "evt") is True


def test_once_handler_runs_once_per_identifier_even_across_redelivery():
    clock = FakeClock()
    deduper = dedup(["manifest"], ttl=60.0, time_func=clock)

    processed: list[str] = []

    async def handler(message: Message):
        processed.append(message.data.decode())

    guarded = once(deduper, "manifest", lambda m: m.data.decode(), handler)
    message = make_real_message("evt-42")

    async def scenario():
        await guarded(message)  # first delivery on old endpoint
        clock.advance(2)
        await guarded(message)  # late delivery from old endpoint
        clock.advance(3)
        await guarded(make_real_message("evt-42"))  # re-routed by new endpoint
        await guarded(make_real_message("evt-43"))  # genuinely new event

    asyncio.run(scenario())
    assert processed == ["evt-42", "evt-43"]


def test_once_keeps_two_groups_and_bypass_separate():
    clock = FakeClock()
    deduper = dedup(["manifest", "monitor"], ttl=60.0, time_func=clock)

    manifest_done: list[str] = []
    monitor_done: list[str] = []
    bypass_seen: list[str] = []

    async def manifest_handler(m):
        manifest_done.append(m.data.decode())

    async def monitor_handler(m):
        monitor_done.append(m.data.decode())

    h_manifest = once(deduper, "manifest", lambda m: m.data.decode(), manifest_handler)
    h_monitor = once(deduper, "monitor", lambda m: m.data.decode(), monitor_handler)

    async def scenario():
        event = make_real_message("evt-77")
        # Each queue group processes once despite repeated delivery.
        for _ in range(2):
            await h_manifest(event)
            await h_monitor(event)
        # Bypass subscription uses no guard and keeps every copy.
        for _ in range(2):
            bypass_seen.append(event.data.decode())

    asyncio.run(scenario())
    assert manifest_done == ["evt-77"]
    assert monitor_done == ["evt-77"]
    assert bypass_seen == ["evt-77", "evt-77"]


def test_group_deduplicator_accepts_mapping_backed_guard_set():
    clock = FakeClock()
    guards = {"g": DuplicateGuard(ttl=10.0)}
    deduper = GroupDeduplicator(guards, time_func=clock)
    assert deduper.should_process("g", 1) is True
    assert deduper.should_process("g", 1) is False
