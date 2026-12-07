from __future__ import annotations

import copy
import threading
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any

import attrs
import pytest
from anyio import CapacityLimiter, fail_after, sleep, to_thread

from apscheduler import (
    ArgumentSnapshotError,
    AsyncScheduler,
    Job,
    Schedule,
    Scheduler,
    TaskDefaults,
    snapshot_arguments,
)
from apscheduler.abc import JobExecutor, Trigger
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.datastores.sqlalchemy import SQLAlchemyDataStore
from apscheduler.serializers.cbor import CBORSerializer
from apscheduler.serializers.json import JSONSerializer
from apscheduler.serializers.pickle import PickleSerializer
from apscheduler.triggers.date import DateTrigger

pytestmark = pytest.mark.anyio


# ---------------------------------------------------------------------------
# Test doubles (module-level so they are resolvable by the pickle-based stores)
# ---------------------------------------------------------------------------


@attrs.define
class SnapshotConfig:
    tenant: str
    revision: str
    slot: dict[str, str]
    tags: list[str]

    def view(self) -> dict[str, Any]:
        return {
            "tenant": self.tenant,
            "revision": self.revision,
            "slot": dict(self.slot),
            "tags": list(self.tags),
        }

    def mutate(self, label: str) -> None:
        self.revision = f"worker-{label}"
        self.slot["value"] = f"worker-value-{label}"
        self.tags.append(f"worker-tag-{label}")

    def revise(self, revision: str, slot_value: str, added_tag: str) -> None:
        self.revision = revision
        self.slot["value"] = slot_value
        self.tags.append(added_tag)


class ScriptedTrigger(Trigger):
    """Minimal deterministic trigger yielding scripted absolute datetimes."""

    def __init__(self, fire_times: list[datetime]) -> None:
        self.fire_times = list(fire_times)
        self._index = 0

    def next(self) -> datetime | None:
        if self._index < len(self.fire_times):
            fire_time = self.fire_times[self._index]
            self._index += 1
            return fire_time
        return None

    def __getstate__(self) -> dict[str, Any]:
        return {"fire_times": self.fire_times, "index": self._index}

    def __setstate__(self, state: dict[str, Any]) -> None:
        self.fire_times = list(state["fire_times"])
        self._index = state.get("index", 0)


def isolation_task(config: SnapshotConfig, run_label: str) -> dict[str, Any]:
    """Mutates its received nested arguments in the worker thread."""
    config.mutate(run_label)
    return {"thread_id": threading.get_ident(), "config": config.view()}


def identity_mutate_task(config: SnapshotConfig) -> dict[str, Any]:
    config.mutate("shared")
    return config.view()


def sync_snapshot_task(config: SnapshotConfig, run_label: str) -> dict[str, Any]:
    config.mutate(run_label)
    return config.view()


class RecordingExecutor(JobExecutor):
    """Counting executor that records the exact parameters delivered to each job."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self._limiter: CapacityLimiter | None = None

    async def start(self, exit_stack) -> None:  # type: ignore[override]
        self._limiter = CapacityLimiter(8)

    async def run_job(self, func, job) -> Any:  # type: ignore[override]
        config = job.kwargs.get("config")
        record: dict[str, Any] = {
            "job_id": job.id,
            "schedule_id": job.schedule_id,
            "flag": job.snapshot_arguments,
            "config_id": id(config) if config is not None else None,
            "params": copy.deepcopy(job.kwargs) if job.kwargs else {},
            "args": copy.deepcopy(tuple(job.args)),
            "thread_id": None,
            "done": False,
            "result": None,
            "error": None,
        }
        self.calls.append(record)
        try:
            assert self._limiter is not None
            result = await to_thread.run_sync(
                partial(func, *job.args, **job.kwargs), limiter=self._limiter
            )
        except BaseException as exc:  # pragma: no cover - propagated for assertions
            record["error"] = exc
            record["done"] = True
            raise
        else:
            record["result"] = result
            record["thread_id"] = (
                result.get("thread_id") if isinstance(result, dict) else None
            )
            record["done"] = True
            return result


async def wait_for_done_calls(
    executor: RecordingExecutor, count: int, timeout: float = 15.0
) -> None:
    with fail_after(timeout):
        while sum(call["done"] for call in executor.calls) < count:
            await sleep(0.02)


def make_config(revision: str = "r0") -> SnapshotConfig:
    return SnapshotConfig(
        tenant="acme",
        revision=revision,
        slot={"value": f"slot-{revision}", "path": "nested.slot"},
        tags=["alpha"],
    )


# ---------------------------------------------------------------------------
# Snapshot helper unit tests
# ---------------------------------------------------------------------------


def test_snapshot_arguments_are_deep_and_independent() -> None:
    original = {"nested": {"items": [1, 2]}}
    args, kwargs = snapshot_arguments((original,), {"config": original})

    assert args[0] == original
    assert args[0] is not original
    assert args[0]["nested"] is not original["nested"]
    assert args[0]["nested"]["items"] is not original["nested"]["items"]
    assert kwargs["config"] is not original
    assert kwargs["config"]["nested"] is not original["nested"]

    original["nested"]["items"].append(3)
    assert args[0]["nested"]["items"] == [1, 2]
    assert kwargs["config"]["nested"]["items"] == [1, 2]


def test_snapshot_arguments_accepts_empty() -> None:
    assert snapshot_arguments(None, None) == ((), {})
    assert snapshot_arguments((), {}) == ((), {})


class _Uncopyable:
    def __deepcopy__(self, memo):
        raise RuntimeError("this object refuses to be copied")


def test_snapshot_failure_is_explicit_at_registration_boundary() -> None:
    with pytest.raises(ArgumentSnapshotError, match="Could not create an isolated"):
        snapshot_arguments((), {"bad": _Uncopyable()})


@pytest.mark.parametrize(
    "serializer_cls",
    [PickleSerializer, CBORSerializer, JSONSerializer],
    ids=["pickle", "cbor", "json"],
)
def test_snapshot_payload_round_trips_through_all_serializers(serializer_cls) -> None:
    serializer = serializer_cls()
    payload = {"config": {"revision": "r0", "slot": {"value": "v"}, "tags": ["a", "b"]}}
    restored = serializer.deserialize(serializer.serialize(payload))
    assert restored == payload
    assert restored is not payload


# ---------------------------------------------------------------------------
# Structure / marshalling of the new opt-in flag
# ---------------------------------------------------------------------------


def test_snapshot_flag_defaults_to_false() -> None:
    trigger = DateTrigger(datetime.now(UTC) + timedelta(hours=1))
    schedule = Schedule(id="s", task_id="t", trigger=trigger, job_executor="async")
    job = Job(task_id="t", executor="async")
    assert schedule.snapshot_arguments is False
    assert job.snapshot_arguments is False


def test_schedule_and_job_flag_round_trip_with_pickle() -> None:
    serializer = PickleSerializer()
    config = {"revision": "r0", "slot": {"value": "v"}, "tags": ["a"]}
    trigger = DateTrigger(datetime.now(UTC) + timedelta(hours=1))

    schedule = Schedule(
        id="s1",
        task_id="t1",
        trigger=trigger,
        args=(),
        kwargs={"config": config},
        job_executor="async",
        snapshot_arguments=True,
    )
    restored_schedule = Schedule.unmarshal(serializer, schedule.marshal(serializer))
    assert restored_schedule.snapshot_arguments is True
    assert restored_schedule.kwargs["config"] == config

    job = Job(
        task_id="t1",
        args=(config,),
        kwargs={},
        executor="async",
        snapshot_arguments=True,
    )
    restored_job = Job.unmarshal(serializer, job.marshal(serializer))
    assert restored_job.snapshot_arguments is True
    assert restored_job.args[0] == config


# ---------------------------------------------------------------------------
# Registration boundary (scheduler services initialized, loops not started)
# ---------------------------------------------------------------------------


async def test_add_schedule_snapshot_captures_registration_generation() -> None:
    config = make_config("r0")
    async with AsyncScheduler() as scheduler:
        schedule_id = await scheduler.add_schedule(
            isolation_task,
            DateTrigger(datetime.now(UTC) + timedelta(hours=1)),
            id="registration-schedule",
            kwargs={"config": config, "run_label": "one"},
            snapshot_arguments=True,
        )

        stored = await scheduler.get_schedule(schedule_id)
        assert stored.snapshot_arguments is True
        stored_config = stored.kwargs["config"]
        assert isinstance(stored_config, SnapshotConfig)
        assert stored_config is not config
        assert stored_config.slot is not config.slot
        assert stored_config.tags is not config.tags

        config.revise("external-r1", "slot-external-r1", "beta")
        assert stored_config.revision == "r0"
        assert stored_config.slot["value"] == "slot-r0"
        assert stored_config.tags == ["alpha"]


async def test_add_job_snapshot_captures_registration_generation() -> None:
    config = make_config("r0")
    async with AsyncScheduler() as scheduler:
        job_id = await scheduler.add_job(
            isolation_task,
            kwargs={"config": config, "run_label": "one"},
            snapshot_arguments=True,
        )
        jobs = await scheduler.data_store.get_jobs([job_id])
        assert len(jobs) == 1
        stored_job = jobs[0]
        assert stored_job.snapshot_arguments is True
        assert stored_job.kwargs["config"] is not config
        assert stored_job.kwargs["config"].view() == config.view()

        config.mutate("external")
        assert stored_job.kwargs["config"].revision == "r0"


async def test_snapshot_registration_rejects_uncopyable_arguments() -> None:
    async with AsyncScheduler() as scheduler:
        with pytest.raises(ArgumentSnapshotError):
            await scheduler.add_job(
                isolation_task,
                kwargs={"config": _Uncopyable()},
                snapshot_arguments=True,
            )


# ---------------------------------------------------------------------------
# End-to-end isolation through the executor (memory store, counting executor)
# ---------------------------------------------------------------------------


async def test_two_schedules_sharing_nested_object_are_isolated_across_runs() -> None:
    executor = RecordingExecutor()
    base = datetime.now(UTC)
    trigger_one = ScriptedTrigger(
        [base + timedelta(seconds=0.3), base + timedelta(seconds=1.2)]
    )
    trigger_two = ScriptedTrigger([base + timedelta(seconds=0.7)])

    config = make_config("r0")
    async with AsyncScheduler(
        data_store=MemoryDataStore(),
        job_executors={"counting": executor},
        cleanup_interval=None,
    ) as scheduler:
        await scheduler.start_in_background()

        await scheduler.add_schedule(
            isolation_task,
            trigger_one,
            id="shared-one",
            kwargs={"config": config, "run_label": "one"},
            job_executor="counting",
            snapshot_arguments=True,
        )

        # The reusable object is changed before the second registration.
        config.revise("r1", "slot-r1", "beta")
        await scheduler.add_schedule(
            isolation_task,
            trigger_two,
            id="shared-two",
            kwargs={"config": config, "run_label": "two"},
            job_executor="counting",
            snapshot_arguments=True,
        )

        # And changed again after both registrations.
        config.revise("r2", "slot-r2", "gamma")

        await wait_for_done_calls(executor, 3)

        one_calls = [
            call for call in executor.calls if call["schedule_id"] == "shared-one"
        ]
        two_calls = [
            call for call in executor.calls if call["schedule_id"] == "shared-two"
        ]
        assert len(one_calls) == 2
        assert len(two_calls) == 1

        for call in one_calls:
            delivered = call["params"]["config"]
            assert call["flag"] is True
            assert delivered.revision == "r0"
            assert delivered.slot["value"] == "slot-r0"
            assert delivered.tags == ["alpha"]
            # The task really ran in a worker thread and mutated its private copy.
            assert call["thread_id"] != threading.get_ident()
            assert call["result"]["config"]["revision"] == "worker-one"

        two_call = two_calls[0]
        two_delivered = two_call["params"]["config"]
        assert two_call["flag"] is True
        assert two_delivered.revision == "r1"
        assert two_delivered.slot["value"] == "slot-r1"
        assert two_delivered.tags == ["alpha", "beta"]
        assert two_call["result"]["config"]["revision"] == "worker-two"

        # Every delivery got a distinct nested object identity, different from the
        # caller's reusable object.
        delivered_ids = {call["config_id"] for call in executor.calls}
        assert len(delivered_ids) == 3
        assert id(config) not in delivered_ids

        # The stored schedules keep their registration generations after the runs.
        one_schedule = await scheduler.get_schedule("shared-one")
        two_schedule = await scheduler.get_schedule("shared-two")
        assert one_schedule.snapshot_arguments is True
        assert two_schedule.snapshot_arguments is True
        assert one_schedule.kwargs["config"].revision == "r0"
        assert one_schedule.kwargs["config"].tags == ["alpha"]
        assert two_schedule.kwargs["config"].revision == "r1"
        assert two_schedule.kwargs["config"].tags == ["alpha", "beta"]


async def test_default_path_keeps_historical_pass_through_identity() -> None:
    executor = RecordingExecutor()
    config = make_config("r0")
    async with AsyncScheduler(
        data_store=MemoryDataStore(),
        job_executors={"counting": executor},
        cleanup_interval=None,
    ) as scheduler:
        await scheduler.start_in_background()
        await scheduler.run_job(
            identity_mutate_task,
            kwargs={"config": config},
            job_executor="counting",
            snapshot_arguments=False,
        )

    assert len(executor.calls) == 1
    call = executor.calls[0]
    assert call["flag"] is False
    # Without the opt-in, the executor receives the caller's very same object.
    assert call["config_id"] == id(config)
    # The worker mutation lands on the shared object (historical behavior preserved).
    assert config.revision == "worker-shared"


# ---------------------------------------------------------------------------
# Persistence + restart path (local SQLite via aiosqlite)
# ---------------------------------------------------------------------------


async def test_snapshot_survives_sqlite_restart_and_delayed_fire(tmp_path) -> None:
    db_path = tmp_path / "snapshot-restart.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    config = make_config("r0")
    run_time = datetime.now(UTC) + timedelta(seconds=1.0)

    executor_a = RecordingExecutor()
    store_a = SQLAlchemyDataStore(db_url)
    async with AsyncScheduler(
        data_store=store_a,
        identity="snapshot-restart-test",
        job_executors={"counting": executor_a},
        cleanup_interval=None,
    ) as scheduler_a:
        await scheduler_a.start_in_background()
        await sleep(0.1)
        await scheduler_a.add_schedule(
            isolation_task,
            DateTrigger(run_time),
            id="persisted-one",
            kwargs={"config": config, "run_label": "one"},
            job_executor="counting",
            snapshot_arguments=True,
        )
        await sleep(0.1)

    # The delayed schedule must not have fired before the "restart".
    assert executor_a.calls == []

    executor_b = RecordingExecutor()
    store_b = SQLAlchemyDataStore(db_url)
    async with AsyncScheduler(
        data_store=store_b,
        identity="snapshot-restart-test",
        job_executors={"counting": executor_b},
        cleanup_interval=None,
    ) as scheduler_b:
        await scheduler_b.start_in_background()
        await sleep(0.15)

        recovered = await scheduler_b.get_schedule("persisted-one")
        assert recovered.snapshot_arguments is True
        assert recovered.kwargs["config"].revision == "r0"

        await wait_for_done_calls(executor_b, 1, timeout=15)
        call = executor_b.calls[0]
        assert call["schedule_id"] == "persisted-one"
        assert call["flag"] is True
        assert call["params"]["config"].revision == "r0"
        assert call["params"]["config"].slot["value"] == "slot-r0"
        assert call["params"]["config"].tags == ["alpha"]
        assert call["result"]["config"]["revision"] == "worker-one"

    # The opt-in flag was persisted as a real column value.
    import sqlite3

    connection = sqlite3.connect(str(db_path))
    try:
        rows = connection.execute(
            "SELECT id, snapshot_arguments FROM schedules WHERE id = 'persisted-one'"
        ).fetchall()
    finally:
        connection.close()
    assert rows == [("persisted-one", 1)]


# ---------------------------------------------------------------------------
# Synchronous wrapper forwards the option through the blocking portal
# ---------------------------------------------------------------------------


def test_sync_scheduler_forwards_snapshot_option() -> None:
    config = make_config("r0")
    with Scheduler(
        data_store=MemoryDataStore(),
        task_defaults=TaskDefaults(job_executor="threadpool"),
        cleanup_interval=None,
    ) as scheduler:
        scheduler.start_in_background()
        result = scheduler.run_job(
            sync_snapshot_task,
            kwargs={"config": config, "run_label": "sync"},
            snapshot_arguments=True,
        )

    assert result["revision"] == "worker-sync"
    # The caller's object was snapshotted at registration and untouched by the
    # worker-thread mutation.
    assert config.revision == "r0"
    assert config.slot["value"] == "slot-r0"
    assert config.tags == ["alpha"]
