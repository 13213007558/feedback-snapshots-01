"""Contract tests for transferable vs process-local task publication.

The publishing scheduler may hand work to another scheduler process through a
shared data store. That is only safe when the task's callable has an approved,
persistable reference that resolves back to the same callable in the consumer.
These tests check the decision at the shared-queue boundary and at the callable
that the worker actually invokes.
"""

from __future__ import annotations

import inspect
import threading
from datetime import UTC, datetime, timedelta
from collections.abc import Callable
from typing import Any

import pytest
from anyio import fail_after, sleep

from apscheduler import (
    AsyncScheduler,
    JobAcquired,
    JobOutcome,
    JobReleased,
    Task,
    TaskDefaults,
    TaskNotTransferableError,
)
from apscheduler.datastores.memory import MemoryDataStore
from apscheduler.triggers.date import DateTrigger

pytestmark = pytest.mark.anyio

CALLS: list[tuple[str, str]] = []


def trusted_transferable(name: str = "shared") -> str:
    """A module-level callable with a stable, resolvable reference."""
    CALLS.append((name, "trusted"))
    return name


def alternate_transferable(name: str = "alternate") -> str:
    """A second same-signature callable with its own stable reference."""
    CALLS.append((name, "alternate"))
    return name


class Recorder:
    """Executor double that records the callable and job it is handed."""

    def __init__(self, executor_name: str) -> None:
        self.executor_name = executor_name
        self.calls: list[dict[str, Any]] = []

    async def start(self, exit_stack) -> None:
        pass

    async def run_job(self, func: Callable[..., Any], job) -> Any:
        result = func(*job.args, **job.kwargs)
        if inspect.isawaitable(result):
            result = await result
        self.calls.append(
            {
                "executor": self.executor_name,
                "job_id": job.id,
                "task_id": job.task_id,
                "schedule_id": job.schedule_id,
                "func": func,
                "thread_id": threading.get_ident(),
                "args": job.args,
            }
        )
        return result


def make_scheduler(store: MemoryDataStore, executor: Recorder) -> AsyncScheduler:
    return AsyncScheduler(
        data_store=store,
        job_executors={"recorder": executor},
        task_defaults=TaskDefaults(job_executor="recorder"),
        cleanup_interval=None,
    )


async def wait_for_calls(recorder: Recorder, count: int, timeout: float = 5) -> None:
    with fail_after(timeout):
        while len(recorder.calls) < count:
            await sleep(0.01)


@pytest.fixture(autouse=True)
def clear_calls() -> None:
    CALLS.clear()


def test_task_defaults_to_transferable() -> None:
    task = Task(
        id="t", func=__name__ + ":trusted_transferable", job_executor="async"
    )
    assert task.transferable is True


async def test_transferable_task_rejects_missing_reference_before_shared_write() -> (
    None
):
    store = MemoryDataStore()
    recorder = Recorder("publisher")
    async with make_scheduler(store, recorder) as scheduler:
        def local_only(value: str) -> str:
            return value

        with pytest.raises(TaskNotTransferableError, match="no persistable reference"):
            await scheduler.configure_task(
                "local_only", func=local_only, transferable=True
            )

        # The failed registration did not enter the shared task store.
        assert await store.get_tasks() == []
        assert await scheduler.get_tasks() == []


async def test_two_processes_with_same_trusted_function_share_the_plan() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")
    worker_executor = Recorder("worker")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )
        stored = await store.get_task("shared_task")
        assert stored.transferable is True
        assert stored.func == __name__ + ":trusted_transferable"

        job_id = await publisher.add_job("shared_task", args=("from-publisher",))
        assert [job.id for job in await store.get_jobs()] == [job_id]

        # A second scheduler process sees the same shared plan and runs the job.
        async with make_scheduler(store, worker_executor) as worker:
            await worker.start_in_background()
            await wait_for_calls(worker_executor, 1)
            await worker.stop()
            await worker.wait_until_stopped()

    assert publisher_executor.calls == []
    assert len(worker_executor.calls) == 1
    call = worker_executor.calls[0]
    assert call["job_id"] == job_id
    assert call["func"] is trusted_transferable
    assert call["args"] == ("from-publisher",)
    assert CALLS == [("from-publisher", "trusted")]


async def test_local_override_of_approved_reference_is_rejected() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )

        with pytest.raises(TaskNotTransferableError, match="does not match"):
            await publisher.configure_task(
                "shared_task", func=alternate_transferable, transferable=True
            )

        # The shared record and the approved callable are unchanged.
        stored = await store.get_task("shared_task")
        assert stored.func == __name__ + ":trusted_transferable"

        # The worker still receives and runs the approved action, not the override.
        worker_executor = Recorder("worker")
        async with make_scheduler(store, worker_executor) as worker:
            job_id = await worker.add_job("shared_task", args=("approved",))
            await worker.start_in_background()
            await wait_for_calls(worker_executor, 1)
            await worker.stop()
            await worker.wait_until_stopped()

    assert [call["func"] for call in worker_executor.calls] == [trusted_transferable]
    assert CALLS == [("approved", "trusted")]


async def test_override_with_different_resolvable_reference_does_not_replace_approved() -> (
    None
):
    store = MemoryDataStore()

    def override(value: str) -> str:
        CALLS.append((value, "same-name-different-action"))
        return value

    # Give the override its own resolvable reference. It is still not the
    # approved reference, so the existing registration must not be replaced.
    override.__module__ = __name__
    override.__qualname__ = "override"
    globals()["override"] = override

    async with make_scheduler(store, Recorder("publisher")) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )
        with pytest.raises(TaskNotTransferableError, match="does not match"):
            await publisher.configure_task(
                "shared_task", func=override, transferable=True
            )

        assert (await store.get_task("shared_task")).func == (
            __name__ + ":trusted_transferable"
        )


async def test_task_without_persistable_reference_stays_local() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")
    worker_executor = Recorder("worker")

    async def ephemeral(value: str) -> str:
        CALLS.append((value, "ephemeral"))
        return value

    async with make_scheduler(store, publisher_executor) as publisher:
        task = await publisher.configure_task("ephemeral", func=ephemeral)
        assert task.transferable is False
        assert await store.get_tasks() == []

        job_id = await publisher.add_job("ephemeral", args=("local",))
        assert job_id in {job.id for job in await publisher.get_jobs()}
        assert await store.get_jobs() == []
        assert await store.get_tasks() == []

        async with make_scheduler(store, worker_executor) as worker:
            assert await worker.get_tasks() == []
            assert await worker.get_jobs() == []

            await publisher.start_in_background()
            await wait_for_calls(publisher_executor, 1)

            # Give the idle worker a chance to pick up the shared store.
            await sleep(0.1)
            await publisher.stop()
            await publisher.wait_until_stopped()

    assert len(publisher_executor.calls) == 1
    assert publisher_executor.calls[0]["task_id"] == "ephemeral"
    assert worker_executor.calls == []
    assert CALLS == [("local", "ephemeral")]


async def test_existing_transferable_registration_requires_resolvable_reference() -> (
    None
):
    store = MemoryDataStore()
    async with make_scheduler(store, Recorder("publisher")) as scheduler:
        await scheduler.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )

    # Simulate a shared record whose reference no longer resolves.
    task = await store.get_task("shared_task")
    broken = Task(
        id=task.id,
        func=__name__ + ":does_not_exist",
        job_executor=task.job_executor,
        max_running_jobs=task.max_running_jobs,
        misfire_grace_time=task.misfire_grace_time,
        metadata=task.metadata,
        transferable=True,
    )
    await store.add_task(broken)

    async with make_scheduler(store, Recorder("publisher")) as scheduler:
        with pytest.raises(TaskNotTransferableError, match="could not be resolved"):
            await scheduler.configure_task("shared_task", transferable=True)

        assert await scheduler.get_schedules() == []
        assert await scheduler.get_jobs() == []


async def test_override_with_other_reference_stays_local_without_explicit_choice() -> (
    None
):
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )

        # No explicit transferable flag: since the local callable has a different
        # resolvable reference than the registered one, it cannot be published and
        # must stay in this process.
        task = await publisher.configure_task(
            "shared_task", func=alternate_transferable
        )
        assert task.transferable is False
        assert (await store.get_task("shared_task")).func == (
            __name__ + ":trusted_transferable"
        )

        job_id = await publisher.add_job("shared_task", args=("alternate",))
        assert await store.get_jobs() == []

        await publisher.start_in_background()
        await wait_for_calls(publisher_executor, 1)
        await publisher.stop()
        await publisher.wait_until_stopped()

    assert [call["func"] for call in publisher_executor.calls] == [alternate_transferable]
    assert CALLS == [("alternate", "alternate")]


async def test_local_override_runs_only_in_registering_process() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")
    worker_executor = Recorder("worker")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )

        def same_named_local(value: str) -> str:
            CALLS.append((value, "local-override"))
            return value

        task = await publisher.configure_task(
            "shared_task", func=same_named_local, transferable=False
        )
        assert task.transferable is False

        # The shared record is left intact for other schedulers; this process just
        # will not use it while the local-only definition is in effect.
        assert (await store.get_task("shared_task")).func == (
            __name__ + ":trusted_transferable"
        )

        job_id = await publisher.add_job(
            "shared_task", args=("local-override",), transferable=False
        )
        assert job_id in {job.id for job in await publisher.get_jobs()}
        # The local job never enters the shared queue.
        assert await store.get_jobs() == []

        await publisher.start_in_background()
        await wait_for_calls(publisher_executor, 1)
        await publisher.stop()
        await publisher.wait_until_stopped()

    assert [call["func"] for call in publisher_executor.calls] == [same_named_local]
    assert worker_executor.calls == []
    assert CALLS == [("local-override", "local-override")]


async def test_implicit_local_override_without_reference_stays_local() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )

        def same_named_local(value: str) -> str:
            CALLS.append((value, "implicit-local"))
            return value

        # No transferable argument: an override without a persistable reference is
        # kept local instead of displacing the approved shared registration.
        task = await publisher.configure_task("shared_task", func=same_named_local)
        assert task.transferable is False
        assert (await store.get_task("shared_task")).func == (
            __name__ + ":trusted_transferable"
        )

        job_id = await publisher.add_job("shared_task", args=("implicit",))
        assert job_id in {job.id for job in await publisher.get_jobs()}
        assert await store.get_jobs() == []

        await publisher.start_in_background()
        await wait_for_calls(publisher_executor, 1)
        await publisher.stop()
        await publisher.wait_until_stopped()

    assert [call["func"] for call in publisher_executor.calls] == [same_named_local]
    assert CALLS == [("implicit", "implicit-local")]


async def test_shared_job_uses_approved_reference_even_when_local_override_cache_exists() -> (
    None
):
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "shared_task", func=trusted_transferable, transferable=True
        )
        await publisher.configure_task(
            "shared_task", func=alternate_transferable, transferable=False
        )

        # Submit a shared job explicitly. Even though this process has a local
        # override cached under the same ID, the shared job must use the approved
        # reference that other schedulers would resolve.
        job_id = await publisher.add_job(
            "shared_task", args=("shared",), transferable=True
        )
        await publisher.start_in_background()
        await wait_for_calls(publisher_executor, 1)
        await publisher.stop()
        await publisher.wait_until_stopped()

    assert len(publisher_executor.calls) == 1
    assert publisher_executor.calls[0]["job_id"] == job_id
    assert publisher_executor.calls[0]["func"] is trusted_transferable
    assert CALLS == [("shared", "trusted")]


async def test_local_schedule_is_materialized_only_by_registering_scheduler() -> None:
    store = MemoryDataStore()
    publisher_executor = Recorder("publisher")
    worker_executor = Recorder("worker")
    trigger = DateTrigger(datetime.now(UTC) + timedelta(seconds=0.05))

    async def ephemeral() -> str:
        CALLS.append(("ephemeral-run", "ephemeral"))
        return "done"

    async with make_scheduler(store, publisher_executor) as publisher:
        await publisher.configure_task(
            "local_schedule_task", func=ephemeral, transferable=False
        )
        schedule_id = await publisher.add_schedule(
            "local_schedule_task", trigger, id="local_schedule"
        )
        assert await store.get_schedules() == []
        assert await publisher.get_schedule("local_schedule")

        async with make_scheduler(store, worker_executor) as worker:
            await worker.start_in_background()
            await publisher.start_in_background()
            await wait_for_calls(publisher_executor, 1)
            await sleep(0.1)
            await publisher.stop()
            await publisher.wait_until_stopped()
            await worker.stop()
            await worker.wait_until_stopped()

    assert len(publisher_executor.calls) == 1
    assert publisher_executor.calls[0]["job_id"] is not None
    assert worker_executor.calls == []
    assert CALLS == [("ephemeral-run", "ephemeral")]
