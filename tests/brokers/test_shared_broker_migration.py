"""Acceptance tests for switching the shared-task default broker.

The scenario models a migration between two generations of the task channel.
Both generations run real shared tasks, real kickers and real result handles,
but the broker and the result backend of each generation are independent
in-memory doubles that keep an audit ledger.

Every logical send carries one correlation id that is recorded at three
checkpoints: right before the send, when the message is committed into the
broker double, and when the result is fetched from the result backend double.
On-call engineers can therefore read the ledgers and tell which generation a
publish or a fetch belongs to, even though both generations deliberately
return the same task id and the same business value.
"""

import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field

import pytest

from taskiq import (
    AsyncBroker,
    AsyncResultBackend,
    SendTaskError,
    TaskiqResult,
)
from taskiq.abc.formatter import TaskiqFormatter
from taskiq.acks import AckableMessage
from taskiq.brokers.shared_broker import AsyncSharedBroker
from taskiq.message import BrokerMessage, TaskiqMessage
from taskiq.task import AsyncTaskiqTask

TASK_NAME = "migration:shared_echo"
SHARED_TASK_ID = "shared-task-id"
BUSINESS_VALUE = "same-business-value"


@dataclass(frozen=True)
class AuditEntry:
    """Single ledger row tying a checkpoint to a correlation id."""

    stage: str
    channel: str
    correlation_id: str
    task_id: str
    task_name: str
    detail: str = ""


@dataclass
class AuditLedger:
    """Ordered audit trail shared by a broker double and its result backend."""

    channel: str
    entries: list[AuditEntry] = field(default_factory=list)

    def record(
        self,
        stage: str,
        correlation_id: str,
        task_id: str,
        task_name: str,
        detail: str = "",
    ) -> None:
        self.entries.append(
            AuditEntry(
                stage=stage,
                channel=self.channel,
                correlation_id=correlation_id,
                task_id=task_id,
                task_name=task_name,
                detail=detail,
            ),
        )

    def stages(self) -> list[tuple[str, str, str]]:
        return [
            (entry.stage, entry.correlation_id, entry.task_id) for entry in self.entries
        ]

    def correlation_ids_for(self, stage: str) -> list[str]:
        return [entry.correlation_id for entry in self.entries if entry.stage == stage]


class AuditedResultBackend(AsyncResultBackend[str]):
    """In-memory result backend double that records every readiness/fetch call."""

    def __init__(self, channel: str, ledger: AuditLedger) -> None:
        self.channel = channel
        self.ledger = ledger
        self.results: dict[str, TaskiqResult[str]] = {}

    def seed_result(
        self,
        correlation_id: str,
        task_id: str,
        value: str,
    ) -> TaskiqResult[str]:
        result = TaskiqResult(
            is_err=False,
            return_value=value,
            execution_time=0,
        )
        self.results[task_id] = result
        self.ledger.record(
            "worker_stored_result",
            correlation_id,
            task_id,
            TASK_NAME,
        )
        return result

    async def set_result(
        self,
        task_id: str,
        result: TaskiqResult[str],
    ) -> None:
        self.results[task_id] = result

    async def is_result_ready(self, task_id: str) -> bool:
        return task_id in self.results

    async def get_result(
        self,
        task_id: str,
        with_logs: bool = False,
    ) -> TaskiqResult[str]:
        correlation_id = self.ledger.correlation_ids_for("committed")[-1]
        self.ledger.record(
            "result_fetched",
            correlation_id,
            task_id,
            TASK_NAME,
        )
        return self.results[task_id]


class GenerationBroker(AsyncBroker):
    """In-memory broker double that stores messages and audits every commit."""

    def __init__(
        self,
        channel: str,
        *,
        fail_first_commit: bool = False,
    ) -> None:
        super().__init__()
        self.channel = channel
        self.ledger = AuditLedger(channel=channel)
        self.result_backend: AuditedResultBackend = AuditedResultBackend(  # type: ignore[assignment]
            channel,
            self.ledger,
        )
        self.stored: dict[str, BrokerMessage] = {}
        self.fail_first_commit = fail_first_commit
        self.correlation_by_task_id: dict[str, str] = {}
        self.last_correlation_id: str | None = None
        self._commit_attempts = 0

    def _parse(self, message: BrokerMessage) -> TaskiqMessage:
        formatter: TaskiqFormatter = self.formatter
        return formatter.loads(message.message)

    async def kick(self, message: BrokerMessage) -> None:
        parsed = self._parse(message)
        correlation_id = uuid.uuid4().hex
        self.last_correlation_id = correlation_id
        self.correlation_by_task_id[message.task_id] = correlation_id
        self.ledger.record(
            "before_send",
            correlation_id,
            message.task_id,
            parsed.task_name,
        )
        self._commit_attempts += 1
        if self.fail_first_commit and self._commit_attempts == 1:
            self.ledger.record(
                "commit_failed",
                correlation_id,
                message.task_id,
                parsed.task_name,
            )
            raise RuntimeError(f"{self.channel} broker rejected the first commit")
        self.stored[message.task_id] = message
        self.ledger.record(
            "committed",
            correlation_id,
            message.task_id,
            parsed.task_name,
        )

    async def listen(self) -> AsyncGenerator[AckableMessage, None]:
        raise RuntimeError("Generation doubles do not listen in this test")
        yield  # pragma: no cover


@dataclass
class MigrationWorld:
    """Both channel generations plus the shared broker used by business code."""

    shared: AsyncSharedBroker
    old: GenerationBroker
    new: GenerationBroker


@pytest.fixture
def world() -> MigrationWorld:
    shared = AsyncSharedBroker()
    old = GenerationBroker("old_generation")
    new = GenerationBroker("new_generation")

    @shared.task(task_name=TASK_NAME)
    async def shared_echo(value: str) -> str:
        return value

    async def old_impl(value: str) -> str:
        return value

    async def new_impl(value: str) -> str:
        return value

    # The same task name is registered on both generations, so each local
    # registry knows how to run messages committed to its own channel.
    old.register_task(old_impl, task_name=TASK_NAME)
    new.register_task(new_impl, task_name=TASK_NAME)

    shared.default_broker(old)
    return MigrationWorld(shared=shared, old=old, new=new)


def _seed(world: MigrationWorld, broker: GenerationBroker, task_id: str) -> str:
    correlation_id = broker.correlation_by_task_id[task_id]
    broker.result_backend.seed_result(correlation_id, task_id, BUSINESS_VALUE)
    return correlation_id


def _assert_trail(
    ledger: AuditLedger,
    correlation_id: str,
    channel: str,
) -> None:
    matching = [
        entry
        for entry in ledger.entries
        if entry.correlation_id == correlation_id and entry.channel == channel
    ]
    stages = [
        entry.stage
        for entry in matching
        if entry.stage in {"before_send", "committed", "result_fetched"}
    ]
    assert stages == [
        "before_send",
        "committed",
        "result_fetched",
    ], f"{channel} trail broken for {correlation_id}: {ledger.stages()}"


async def test_default_broker_switch_keeps_publish_and_fetch_attribution(
    world: MigrationWorld,
) -> None:
    old, new, shared = world.old, world.new, world.shared

    # A business module creates the kicker while the old generation is default.
    pending_kicker = shared.global_task_registry[TASK_NAME].kicker()
    assert pending_kicker.broker is old

    # The migration happens at this exact point: same task name exists on both
    # generations, and a handle created before the switch is still pending.
    shared.default_broker(new)

    # The pre-created kicker stays bound to the old generation, while a fresh
    # kicker resolves the new default.
    assert pending_kicker.broker is old
    assert shared.global_task_registry[TASK_NAME].kicker().broker is new

    old_handle = await pending_kicker.with_task_id(SHARED_TASK_ID).kiq(
        BUSINESS_VALUE,
    )
    new_handle = (
        await shared.global_task_registry[TASK_NAME]
        .kicker()
        .with_task_id(
            SHARED_TASK_ID,
        )
        .kiq(BUSINESS_VALUE)
    )

    # Each message landed in its own generation's double.
    assert set(old.stored) == {SHARED_TASK_ID}
    assert set(new.stored) == {SHARED_TASK_ID}

    # Result handles bind the backend captured at send time, not the global
    # default that happens to be current during retrieval.
    assert old_handle.result_backend is old.result_backend
    assert new_handle.result_backend is new.result_backend

    old_correlation = _seed(world, old, SHARED_TASK_ID)
    new_correlation = _seed(world, new, SHARED_TASK_ID)
    assert old_correlation != new_correlation

    old_result = await old_handle.wait_result(timeout=5)
    new_result = await new_handle.wait_result(timeout=5)

    # Values and task ids are deliberately identical; only the ledgers reveal
    # which generation produced and served each result.
    assert old_result.return_value == new_result.return_value == BUSINESS_VALUE
    assert old_handle.task_id == new_handle.task_id == SHARED_TASK_ID

    _assert_trail(old.ledger, old_correlation, "old_generation")
    _assert_trail(new.ledger, new_correlation, "new_generation")
    assert old.ledger.correlation_ids_for("result_fetched") == [old_correlation]
    assert new.ledger.correlation_ids_for("result_fetched") == [new_correlation]

    # Rolling back the default must not steal previously sent results.
    shared.default_broker(old)
    assert old_handle.result_backend is old.result_backend
    fetched_again = await old_handle.get_result()
    assert fetched_again.return_value == BUSINESS_VALUE
    assert old.ledger.correlation_ids_for("result_fetched") == [
        old_correlation,
        old_correlation,
    ]
    assert new.ledger.correlation_ids_for("result_fetched") == [new_correlation]

    # Explicitly pinning a broker is the control group: it ignores the current
    # default for the whole round trip, even after the rollback.
    explicit_handle = (
        await shared.global_task_registry[TASK_NAME]
        .kicker()
        .with_broker(new)
        .with_task_id("explicit-task-id")
        .kiq(BUSINESS_VALUE)
    )
    assert explicit_handle.result_backend is new.result_backend
    assert "explicit-task-id" in new.stored
    assert "explicit-task-id" not in old.stored
    explicit_correlation = _seed(world, new, "explicit-task-id")
    assert (await explicit_handle.wait_result(timeout=5)).return_value == BUSINESS_VALUE
    _assert_trail(new.ledger, explicit_correlation, "new_generation")


async def test_failed_first_commit_is_retried_on_the_same_generation(
    world: MigrationWorld,
) -> None:
    flaky = GenerationBroker("old_generation", fail_first_commit=True)
    shared = world.shared
    shared.default_broker(flaky)

    task = shared.global_task_registry[TASK_NAME]

    with pytest.raises(SendTaskError):
        await task.kicker().with_task_id("retry-task-id").kiq(BUSINESS_VALUE)

    failed_correlation = flaky.correlation_by_task_id["retry-task-id"]
    failed_stages = [
        entry.stage
        for entry in flaky.ledger.entries
        if entry.correlation_id == failed_correlation
    ]
    assert failed_stages == ["before_send", "commit_failed"]
    assert "retry-task-id" not in flaky.stored

    # The retry is a normal, successful commit on the same channel.
    handle = await task.kicker().with_task_id("retry-task-id").kiq(BUSINESS_VALUE)
    retry_correlation = flaky.correlation_by_task_id["retry-task-id"]
    assert retry_correlation != failed_correlation
    assert "retry-task-id" in flaky.stored

    flaky.result_backend.seed_result(
        retry_correlation,
        "retry-task-id",
        BUSINESS_VALUE,
    )
    result = await handle.wait_result(timeout=5)

    # Same task id and same value as a hypothetical new-generation result would
    # have; the ledger proves the fetch still targets the old backend.
    assert result.return_value == BUSINESS_VALUE
    assert handle.task_id == "retry-task-id"
    _assert_trail(flaky.ledger, retry_correlation, "old_generation")
    assert flaky.ledger.stages() == [
        ("before_send", failed_correlation, "retry-task-id"),
        ("commit_failed", failed_correlation, "retry-task-id"),
        ("before_send", retry_correlation, "retry-task-id"),
        ("committed", retry_correlation, "retry-task-id"),
        ("worker_stored_result", retry_correlation, "retry-task-id"),
        ("result_fetched", retry_correlation, "retry-task-id"),
    ]


class DummyBackend(AsyncResultBackend[str]):
    """Placeholder backend for handles that resolve results themselves."""

    async def set_result(
        self,
        task_id: str,
        result: TaskiqResult[str],
    ) -> None:
        raise NotImplementedError

    async def is_result_ready(self, task_id: str) -> bool:
        raise NotImplementedError

    async def get_result(
        self,
        task_id: str,
        with_logs: bool = False,
    ) -> TaskiqResult[str]:
        raise NotImplementedError


class CurrentDefaultOnlyTask(AsyncTaskiqTask[str]):
    """Broken handle double: it always reads the current default backend.

    It models the migration bug where a result handle forgets the backend it
    was sent to and resolves results through whatever broker is default at
    fetch time. Both backends hold the same task id and business value, so the
    mistake is invisible unless the audit ledgers are checked.
    """

    def __init__(
        self,
        task_id: str,
        shared_broker: AsyncSharedBroker,
    ) -> None:
        super().__init__(
            task_id=task_id,
            result_backend=DummyBackend(),
        )
        self.shared_broker = shared_broker

    async def wait_result(
        self,
        check_interval: float = 0.2,
        timeout: float = -1.0,
        with_logs: bool = False,
    ) -> TaskiqResult[str]:
        default_broker = self.shared_broker._default_broker
        assert default_broker is not None
        backend: AuditedResultBackend = default_broker.result_backend  # type: ignore[assignment]
        correlation_id = backend.ledger.correlation_ids_for("committed")[-1]
        backend.ledger.record(
            "result_fetched",
            correlation_id,
            self.task_id,
            TASK_NAME,
        )
        return backend.results[self.task_id]


async def test_acceptance_assertions_catch_default_only_fetch_bug(
    world: MigrationWorld,
) -> None:
    old, new, shared = world.old, world.new, world.shared

    shared.default_broker(old)
    old_kicker = shared.global_task_registry[TASK_NAME].kicker()
    shared.default_broker(new)

    await old_kicker.with_task_id(SHARED_TASK_ID).kiq(BUSINESS_VALUE)
    await shared.global_task_registry[TASK_NAME].kicker().with_task_id(
        SHARED_TASK_ID,
    ).kiq(BUSINESS_VALUE)
    old_correlation = _seed(world, old, SHARED_TASK_ID)
    new_correlation = _seed(world, new, SHARED_TASK_ID)

    buggy_handle = CurrentDefaultOnlyTask(SHARED_TASK_ID, shared)
    # The buggy fetch returns the correct value from the wrong generation.
    result = await buggy_handle.wait_result(timeout=5)
    assert result.return_value == BUSINESS_VALUE

    # The old-generation fetch is missing, proving the handle followed the
    # current default instead of the send-time backend.
    assert old.ledger.correlation_ids_for("result_fetched") == []
    assert new.ledger.correlation_ids_for("result_fetched") == [new_correlation]

    with pytest.raises(AssertionError):
        _assert_trail(old.ledger, old_correlation, "old_generation")
