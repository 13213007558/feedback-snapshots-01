import asyncio

import pytest

from taskiq.abc.broker import AsyncBroker
from taskiq.receiver import Receiver, SourceQuota, SourceQuotaGroup
from tests.receiver.receiver_listener_support import (
    EventRecordingMiddleware,
    ReconnectableBroker,
    assert_semaphore_capacity,
)


def make_quota(
    source: AsyncBroker,
    name: str,
    delivery_limit: int,
    execution_limit: int,
) -> SourceQuota:
    """Build a per-source quota with explicit delivery and execution limits."""
    return SourceQuota(
        source=source,
        name=name,
        delivery_limit=delivery_limit,
        execution_limit=execution_limit,
    )


async def test_quota_group_requires_sources() -> None:
    with pytest.raises(ValueError, match="at least one source"):
        SourceQuotaGroup([], global_delivery=4, global_execution=2)


async def test_local_limit_caps_burst_source_share() -> None:
    public = ReconnectableBroker()
    burst = ReconnectableBroker()
    group = SourceQuotaGroup(
        [
            make_quota(public, "public", delivery_limit=3, execution_limit=2),
            make_quota(burst, "burst", delivery_limit=2, execution_limit=1),
        ],
        global_delivery=5,
        global_execution=3,
    )
    burst_quota = group.quota_for(burst)

    acquired = 0
    while True:
        try:
            await asyncio.wait_for(group.delivery.acquire(burst_quota), timeout=0.05)
        except asyncio.TimeoutError:
            break
        acquired += 1

    assert acquired == 2
    # The burst source holds its own two slots but cannot touch the rest.
    await assert_semaphore_capacity(group.delivery.global_semaphore, 3)

    for _ in range(acquired):
        group.release_delivery(burst_quota)

    await assert_semaphore_capacity(group.delivery.global_semaphore, 5)
    await assert_semaphore_capacity(
        group.delivery.local_semaphores[burst],
        2,
    )


async def test_busy_source_borrows_idle_global_capacity() -> None:
    public = ReconnectableBroker()
    burst = ReconnectableBroker()
    group = SourceQuotaGroup(
        [
            make_quota(public, "public", delivery_limit=3, execution_limit=2),
            make_quota(burst, "burst", delivery_limit=3, execution_limit=2),
        ],
        global_delivery=5,
        global_execution=3,
    )
    burst_quota = group.quota_for(burst)

    # Public source is idle, so burst may use its own full local limit.
    for _ in range(3):
        await group.delivery.acquire(burst_quota)

    # It borrowed up to its local cap but cannot exceed the global ceiling.
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(group.delivery.acquire(burst_quota), timeout=0.05)
    await assert_semaphore_capacity(group.delivery.global_semaphore, 2)

    for _ in range(3):
        group.release_delivery(burst_quota)
    await assert_semaphore_capacity(group.delivery.global_semaphore, 5)


async def test_receiver_rejects_unbounded_execution_with_quotas() -> None:
    public = ReconnectableBroker()
    with pytest.raises(ValueError, match="finite max_async_tasks"):
        Receiver(
            public,
            run_startup=False,
            source_quotas={
                public: make_quota(public, "public", 2, 1),
            },
        )


async def test_receiver_rejects_non_positive_quota_limits() -> None:
    public = ReconnectableBroker()
    with pytest.raises(ValueError, match="limits must be positive"):
        Receiver(
            public,
            max_async_tasks=2,
            run_startup=False,
            source_quotas={
                public: make_quota(public, "public", 0, 1),
            },
        )


class OrchestratedWorkers:
    """Spin up two reconnectable brokers behind one quota-aware Receiver.

    The scenario drives a deterministic schedule:
    a burst of internal work, an interruption of that source, work
    arriving on the public source while the burst is down, and finally
    a reconnect that drains the backlog without double-issuing capacity.
    """

    def __init__(self) -> None:
        self.public = ReconnectableBroker()
        self.burst = ReconnectableBroker()
        self.events: list[tuple[str, str, str]] = []
        self.callback_starts: list[str] = []
        self.callback_finished: list[str] = []
        self.gates = {"public": asyncio.Event(), "burst": asyncio.Event()}
        self.middleware = EventRecordingMiddleware(self.events)

        from taskiq import MultiBroker

        self.composite = MultiBroker(
            routing={"public": self.public, "burst": self.burst},
            default_routing_label="public",
        )
        self.composite.add_middlewares(self.middleware)

        @self.composite.task(task_name="quota.orchestrated.work")
        async def work(source: str, task_id: str) -> str:
            self.callback_starts.append(task_id)
            await self.gates[source].wait()
            self.callback_finished.append(task_id)
            return source

        self.work = work

        self.receiver = Receiver(
            broker=self.composite,
            max_async_tasks=4,
            max_prefetch=2,
            run_startup=False,
            wait_tasks_timeout=1,
            source_quotas={
                self.public: make_quota(self.public, "public", 4, 3),
                self.burst: make_quota(self.burst, "burst", 2, 1),
            },
        )
        self.finish_event = asyncio.Event()
        self.listen_task = asyncio.create_task(
            self.receiver.listen(self.finish_event),
        )

    async def send(self, source: str, task_id: str) -> None:
        """Kick one labeled message into the requested source queue."""
        await (
            self.work.kicker()
            .with_labels(queue_name=source, source=source)
            .with_task_id(task_id)
            .kiq(source, task_id)
        )

    def release(self, source: str) -> None:
        """Open the gate for one source, letting its callbacks finish."""
        self.gates[source].set()

    def finished_count(self, source: str) -> int:
        """Count callbacks that completed for a source."""
        return sum(
            1 for task_id in self.callback_finished if task_id.startswith(source)
        )

    async def shutdown(self) -> None:
        """Stop listening and let every in-flight callback finish."""
        for gate in self.gates.values():
            gate.set()
        self.finish_event.set()
        await asyncio.wait_for(self.listen_task, timeout=2)


async def test_orchestrated_burst_interrupt_and_reconnect() -> None:
    harness = OrchestratedWorkers()
    group = harness.receiver.quota_group
    assert group is not None

    try:
        # Phase 1: a burst of internal work. The burst source is capped at
        # one concurrent execution, so only the first callback starts even
        # though several messages are queued behind it.
        for index in range(4):
            await harness.send("burst", f"burst-{index}")

        await asyncio.wait_for(
            _wait_for_callbacks(harness.callback_starts, 1),
            timeout=1,
        )
        await asyncio.sleep(0.05)
        assert harness.callback_starts == ["burst-0"]

        burst_exec = group.execution.local_semaphores[harness.burst]
        burst_delivery = group.delivery.local_semaphores[harness.burst]
        await assert_semaphore_capacity(burst_exec, 0)
        # Two prefetched deliveries own the full burst delivery allowance.
        await assert_semaphore_capacity(burst_delivery, 0)

        # Phase 2: interrupt the burst source while one callback is running
        # and two deliveries are held. The listener retires and its held
        # delivery capacity is returned; burst-0 keeps its execution slot
        # until its callback completes.
        harness.burst.interrupt()
        await asyncio.wait_for(
            _wait_for(lambda: harness.burst.closed_listeners, 1),
            timeout=1,
        )
        # The parked burst-1 delivery is reclaimed, but burst-0 is still
        # running and keeps its own delivery and execution slots.
        await assert_semaphore_capacity(burst_delivery, 1)
        await assert_semaphore_capacity(burst_exec, 0)
        # burst-1 is returned to the broker queue (at-least-once) alongside
        # the untouched burst-2/burst-3 backlog, ready for redelivery.
        assert harness.burst.incoming.qsize() == 3

        # Complete burst-0 so its execution and delivery capacity returns.
        harness.release("burst")
        await asyncio.wait_for(
            _wait_for(lambda: harness.finished_count("burst"), 1),
            timeout=1,
        )
        await assert_semaphore_capacity(burst_exec, 1)
        await assert_semaphore_capacity(burst_delivery, 2)

        # Phase 3: feed the public source while the burst is down. The
        # public source acquires fresh capacity, proving the retired burst
        # source neither leaked nor monopolized the shared pool.
        for index in range(3):
            await harness.send("public", f"public-{index}")

        await asyncio.wait_for(
            _wait_for_callbacks(harness.callback_starts, 4),
            timeout=1,
        )
        public_exec = group.execution.local_semaphores[harness.public]
        # Three public callbacks run concurrently up to the public local cap.
        await assert_semaphore_capacity(public_exec, 0)
        assert set(harness.callback_starts) == {
            "burst-0",
            "public-0",
            "public-1",
            "public-2",
        }
        harness.release("public")
        await asyncio.wait_for(
            _wait_for(lambda: harness.finished_count("public"), 3),
            timeout=1,
        )

        # Phase 4: reconnect the burst source. The backlog is drained using
        # newly granted capacity; no slot is ever issued twice.
        harness.burst.reconnect()
        harness.receiver.reconnect_source(harness.burst)
        # Reconnect spins up a second listener generation for the burst source.
        await asyncio.wait_for(
            _wait_for(lambda: harness.burst.listen_calls, 2),
            timeout=1,
        )

        await asyncio.wait_for(
            _wait_for_callbacks(harness.callback_starts, 7),
            timeout=2,
        )
        assert sorted(harness.callback_starts) == [
            "burst-0",
            "burst-1",
            "burst-2",
            "burst-3",
            "public-0",
            "public-1",
            "public-2",
        ]
        # The broker emitted read markers for every delivered message,
        # proving the listening and prefetch stages actually ran.
        total_reads = (
            harness.burst.read_started.qsize() + harness.public.read_started.qsize()
        )
        assert total_reads >= 7

        await harness.shutdown()

        # Every global and local permit is returned exactly once.
        await assert_semaphore_capacity(group.execution.global_semaphore, 4)
        await assert_semaphore_capacity(group.delivery.global_semaphore, 6)
        await assert_semaphore_capacity(
            group.execution.local_semaphores[harness.burst],
            1,
        )
        await assert_semaphore_capacity(
            group.delivery.local_semaphores[harness.burst],
            2,
        )
        await assert_semaphore_capacity(
            group.execution.local_semaphores[harness.public],
            3,
        )
        await assert_semaphore_capacity(
            group.delivery.local_semaphores[harness.public],
            4,
        )

        pre_executed = [event for event in harness.events if event[0] == "pre_execute"]
        post_executed = [
            event for event in harness.events if event[0] == "post_execute"
        ]
        task_ids = {event[2] for event in pre_executed}
        assert task_ids == {f"burst-{i}" for i in range(4)} | {
            f"public-{i}" for i in range(3)
        }
        # Each prefetched message reaches the function exactly once.
        assert len(pre_executed) == 7
        assert len(post_executed) == 7
        assert sorted(event[2] for event in pre_executed) == sorted(task_ids)
    finally:
        if not harness.listen_task.done():
            for gate in harness.gates.values():
                gate.set()
            harness.finish_event.set()
            await asyncio.gather(harness.listen_task, return_exceptions=True)


async def test_repeated_interrupt_cycles_never_double_issue_capacity() -> None:
    harness = OrchestratedWorkers()
    group = harness.receiver.quota_group
    assert group is not None

    try:
        for cycle in range(3):
            await harness.send("burst", f"burst-cycle-{cycle}")
            await asyncio.wait_for(
                _wait_for_callbacks(harness.callback_starts, cycle + 1),
                timeout=1,
            )
            harness.burst.interrupt()
            await asyncio.wait_for(
                _wait_for(lambda: harness.burst.closed_listeners, cycle + 1),
                timeout=1,
            )
            harness.burst.reconnect()
            harness.receiver.reconnect_source(harness.burst)
            harness.release("burst")
            # Let this cycle's callback finish before the next interruption.
            await asyncio.wait_for(
                _wait_for(lambda: harness.finished_count("burst"), cycle + 1),
                timeout=1,
            )

        await harness.shutdown()

        # Every permit is returned exactly once across all reconnect cycles.
        await assert_semaphore_capacity(group.execution.global_semaphore, 4)
        await assert_semaphore_capacity(group.delivery.global_semaphore, 6)
        await assert_semaphore_capacity(
            group.delivery.local_semaphores[harness.burst],
            2,
        )
        assert sorted(harness.callback_starts) == [
            "burst-cycle-0",
            "burst-cycle-1",
            "burst-cycle-2",
        ]
        # Each interrupted message runs exactly once, never duplicated.
        for cycle in range(3):
            assert harness.callback_starts.count(f"burst-cycle-{cycle}") == 1
    finally:
        if not harness.listen_task.done():
            for gate in harness.gates.values():
                gate.set()
            harness.finish_event.set()
            await asyncio.gather(harness.listen_task, return_exceptions=True)


async def test_clean_source_exit_returns_all_granted_capacity() -> None:
    public = ReconnectableBroker()
    burst = ReconnectableBroker()
    finished = asyncio.Event()

    from taskiq import MultiBroker

    composite = MultiBroker(
        routing={"public": public, "burst": burst},
        default_routing_label="public",
    )

    @composite.task(task_name="quota.exit.work")
    async def work() -> None:
        finished.set()

    receiver = Receiver(
        broker=composite,
        max_async_tasks=3,
        max_prefetch=1,
        run_startup=False,
        source_quotas={
            public: make_quota(public, "public", 3, 2),
            burst: make_quota(burst, "burst", 2, 1),
        },
    )
    group = receiver.quota_group
    assert group is not None

    await work.kicker().with_labels(queue_name="public").kiq()
    finish_event = asyncio.Event()
    listen_task = asyncio.create_task(receiver.listen(finish_event))

    try:
        await asyncio.wait_for(finished.wait(), timeout=1)
        finish_event.set()
        await asyncio.wait_for(listen_task, timeout=2)

        # A clean shutdown hands back every delivery and execution permit.
        await assert_semaphore_capacity(group.execution.global_semaphore, 3)
        await assert_semaphore_capacity(group.delivery.global_semaphore, 4)
        await assert_semaphore_capacity(
            group.execution.local_semaphores[public],
            2,
        )
        await assert_semaphore_capacity(
            group.execution.local_semaphores[burst],
            1,
        )
        await assert_semaphore_capacity(
            group.delivery.local_semaphores[public],
            3,
        )
        await assert_semaphore_capacity(
            group.delivery.local_semaphores[burst],
            2,
        )
    finally:
        if not listen_task.done():
            finish_event.set()
            await asyncio.gather(listen_task, return_exceptions=True)


async def _wait_for(value_getter, target):  # type: ignore[no-untyped-def]
    while value_getter() < target:
        await asyncio.sleep(0.01)


async def _wait_for_callbacks(started, target):  # type: ignore[no-untyped-def]
    while len(started) < target:
        await asyncio.sleep(0.01)
