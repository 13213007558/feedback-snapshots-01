from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import anyio
import attrs
import pytest
from anyio import fail_after
from sqlalchemy.ext.asyncio import create_async_engine

from apscheduler import (
    AsyncScheduler,
    ExecutorNotPermittedError,
    ManagedExecutorPolicy,
    SchedulerRole,
    Task,
)
from apscheduler.datastores.sqlalchemy import SQLAlchemyDataStore
from apscheduler.executors.async_ import AsyncJobExecutor
from apscheduler.executors.thread import ThreadPoolJobExecutor
from apscheduler.triggers.date import DateTrigger

pytestmark = pytest.mark.anyio


@attrs.define
class RecordingExecutor(AsyncJobExecutor):
    """Records what was actually handed to the executor."""

    calls: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = attrs.field(
        factory=list
    )

    async def run_job(self, func: Any, job: Any) -> Any:
        self.calls.append((job.task_id, job.args, dict(job.kwargs)))
        return await super().run_job(func, job)


async def archive_task(value: str = "archive") -> str:
    return value


async def sealed_task(value: str = "seal") -> str:
    return value


async def test_managed_rejected_combination_never_enqueues(
    tmp_path: Path,
) -> None:
    """
    A managed schedule registered with a default executor must be rejected at
    enqueue time once the task is reconfigured to an executor the entry may not use,
    while an ordinary schedule for the same task is unaffected.
    """
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/managed.db")
    executor = RecordingExecutor()
    policy = ManagedExecutorPolicy(
        owner_executors={"archive": {"threadpool"}, "seal": {"async"}}
    )
    try:
        async with AsyncScheduler(
            data_store=SQLAlchemyDataStore(engine, start_from_scratch=True),
            job_executors={"async": executor, "threadpool": ThreadPoolJobExecutor()},
            managed_executor_policy=policy,
            role=SchedulerRole.scheduler,
            cleanup_interval=None,
        ) as scheduler:
            await scheduler.configure_task(
                "shared-task", func=archive_task, job_executor="threadpool"
            )

            # Both entries are registered while the task resolves to an allowed
            # default executor.
            await scheduler.add_managed_schedule(
                "shared-task",
                DateTrigger(datetime.now(UTC)),
                managed_entry="archive",
                id="managed",
            )
            await scheduler.add_schedule(
                "shared-task",
                DateTrigger(datetime.now(UTC)),
                id="ordinary",
            )

            # After registration, the shared task is reconfigured to an executor
            # that the managed archive entry may not use.
            await scheduler.configure_task("shared-task", job_executor="async")

            await scheduler.start_in_background()
            with fail_after(5):
                while not await scheduler.get_jobs():
                    await anyio.sleep(0.05)

            jobs = await scheduler.get_jobs()
            assert {job.schedule_id for job in jobs} == {"ordinary"}
            assert all(job.executor == "threadpool" for job in jobs)

            # The rejected managed schedule was advanced and released; its one-shot
            # trigger is now exhausted, and no job exists for it.
            schedules = {s.id: s for s in await scheduler.get_schedules()}
            assert schedules["managed"].managed_by == "archive"
            assert schedules["managed"].next_fire_time is None
    finally:
        await engine.dispose()


async def test_managed_same_named_tasks_are_independent() -> None:
    """
    Two managed entries sharing a task ID must resolve their own explicit executor
    overrides against their own permissions.
    """
    archive_executor = RecordingExecutor()
    seal_executor = RecordingExecutor()
    policy = ManagedExecutorPolicy(
        owner_executors={"archive": {"threadpool"}, "seal": {"seal_executor"}}
    )
    scheduler = AsyncScheduler(
        job_executors={
            "async": archive_executor,
            "threadpool": ThreadPoolJobExecutor(),
            "seal_executor": seal_executor,
        },
        managed_executor_policy=policy,
        role=SchedulerRole.scheduler,
        cleanup_interval=None,
    )
    async with scheduler:
        await scheduler.configure_task("shared", func=archive_task)
        await scheduler.add_managed_schedule(
            "shared",
            DateTrigger(datetime.now(UTC)),
            managed_entry="archive",
            job_executor="threadpool",
            id="archive-entry",
        )
        await scheduler.add_managed_schedule(
            "shared",
            DateTrigger(datetime.now(UTC)),
            managed_entry="seal",
            job_executor="seal_executor",
            id="seal-entry",
        )

        await scheduler.start_in_background()
        with fail_after(5):
            while len(await scheduler.get_jobs()) < 2:
                await anyio.sleep(0.05)

        jobs = await scheduler.get_jobs()
        by_schedule = {job.schedule_id: job for job in jobs}
        assert by_schedule["archive-entry"].executor == "threadpool"
        assert by_schedule["seal-entry"].executor == "seal_executor"
        assert by_schedule["archive-entry"].managed_by == "archive"
        assert by_schedule["seal-entry"].managed_by == "seal"


async def test_managed_explicit_override_rejected_without_job() -> None:
    """
    An explicit executor override that the entry may not use must be refused at
    enqueue time without creating any job.
    """
    executor = RecordingExecutor()
    policy = ManagedExecutorPolicy(owner_executors={"archive": {"threadpool"}})
    scheduler = AsyncScheduler(
        job_executors={"async": executor, "threadpool": ThreadPoolJobExecutor()},
        managed_executor_policy=policy,
        role=SchedulerRole.scheduler,
        cleanup_interval=None,
    )
    async with scheduler:
        await scheduler.configure_task("explicit", func=archive_task)
        await scheduler.add_managed_schedule(
            "explicit",
            DateTrigger(datetime.now(UTC)),
            managed_entry="archive",
            job_executor="async",
            id="explicit-entry",
        )
        await scheduler.start_in_background()
        with fail_after(3):
            await anyio.sleep(0.2)

        assert await scheduler.get_jobs() == []
        schedule = await scheduler.get_schedule("explicit-entry")
        assert schedule.next_fire_time is None


async def test_managed_direct_job_rejected() -> None:
    """A directly submitted managed job must fail before being stored."""
    executor = RecordingExecutor()
    policy = ManagedExecutorPolicy(owner_executors={"archive": {"threadpool"}})
    async with AsyncScheduler(
        job_executors={"async": executor, "threadpool": ThreadPoolJobExecutor()},
        managed_executor_policy=policy,
    ) as scheduler:
        await scheduler.configure_task("direct", func=archive_task)
        with pytest.raises(ExecutorNotPermittedError):
            await scheduler.add_managed_job(
                "direct", managed_entry="archive", job_executor="async"
            )

        assert await scheduler.get_jobs() == []


async def test_unconfigured_managed_schedule_uses_current_task_executor() -> None:
    """
    A managed schedule registered without an explicit override must use the task's
    current executor when enqueueing, not the value captured at registration.
    """
    executor = RecordingExecutor()
    policy = ManagedExecutorPolicy(owner_executors={"archive": {"threadpool"}})
    scheduler = AsyncScheduler(
        job_executors={"async": executor, "threadpool": ThreadPoolJobExecutor()},
        managed_executor_policy=policy,
        role=SchedulerRole.scheduler,
        cleanup_interval=None,
    )
    async with scheduler:
        await scheduler.configure_task(
            "current", func=archive_task, job_executor="threadpool"
        )
        await scheduler.add_managed_schedule(
            "current",
            DateTrigger(datetime.now(UTC)),
            managed_entry="archive",
            id="current-entry",
        )
        await scheduler.configure_task("current", job_executor="async")
        await scheduler.start_in_background()
        with fail_after(3):
            await anyio.sleep(0.2)

        assert await scheduler.get_jobs() == []


def test_policy_rejects_unknown_executor_names() -> None:
    """A policy naming an executor the scheduler does not have must be rejected."""
    with pytest.raises(ValueError, match="unknown job executors"):
        AsyncScheduler(
            job_executors={"async": AsyncJobExecutor()},
            managed_executor_policy=ManagedExecutorPolicy(
                owner_executors={"archive": {"threadpool"}}
            ),
        )


def test_executor_not_permitted_error_is_permission_error() -> None:
    """The rejection type should be recognizable as an authorization failure."""
    policy = ManagedExecutorPolicy(allowed_executors={"threadpool"})
    task = Task(id="task", func=None, job_executor="threadpool")
    with pytest.raises(ExecutorNotPermittedError) as exc_info:
        policy.check(task, "async")
    assert isinstance(exc_info.value, PermissionError)
    assert exc_info.value.task_id == "task"
    assert exc_info.value.job_executor == "async"


async def test_managed_entry_requires_policy() -> None:
    """Managed entry points must fail closed when no policy is configured."""
    async with AsyncScheduler() as scheduler:
        await scheduler.configure_task("plain", func=archive_task)
        with pytest.raises(RuntimeError, match="managed_executor_policy"):
            await scheduler.add_managed_job("plain", managed_entry="archive")
        with pytest.raises(RuntimeError, match="managed_executor_policy"):
            await scheduler.add_managed_schedule(
                "plain", DateTrigger(datetime.now(UTC)), managed_entry="archive"
            )


def test_sync_scheduler_managed_rejection() -> None:
    """The synchronous wrapper exposes the same managed admission behavior."""

    class UsageExecutor(ThreadPoolJobExecutor):
        def __init__(self) -> None:
            super().__init__()
            self.calls: list[str] = []

        async def run_job(self, func: Any, job: Any) -> Any:
            self.calls.append(job.task_id)
            return await super().run_job(func, job)

    from apscheduler import Scheduler

    executor = UsageExecutor()
    policy = ManagedExecutorPolicy(owner_executors={"archive": {"threadpool"}})
    with Scheduler(
        job_executors={"threadpool": executor},
        managed_executor_policy=policy,
    ) as scheduler:
        scheduler.configure_task("sync-task", func=lambda: None)
        with pytest.raises(ExecutorNotPermittedError):
            scheduler.add_managed_job(
                "sync-task", managed_entry="archive", job_executor="async"
            )
        assert scheduler.get_jobs() == []
