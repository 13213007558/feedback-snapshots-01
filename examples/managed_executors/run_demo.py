"""
Demonstrates managed executor admission.

The scheduler permits the archive consumer to use the thread pool and the seal
consumer to use the async executor. Two schedules are registered from different
sources (scheduler task defaults and an explicit override), and a third task's
executor is changed after registration. Rejected combinations must not create
any acquirable job, while ordinary task configuration remains usable.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import anyio
import attrs

from apscheduler import (
    AsyncScheduler,
    ManagedExecutorPolicy,
    SchedulerRole,
    TaskDefaults,
)
from apscheduler.executors.async_ import AsyncJobExecutor
from apscheduler.triggers.date import DateTrigger


@attrs.define
class RecordingExecutor(AsyncJobExecutor):
    """Records each executor invocation and optionally blocks it until released."""

    calls: list[tuple[str, str]] = attrs.field(factory=list)
    release: anyio.Event = attrs.field(factory=anyio.Event)

    async def run_job(self, func: Any, job: Any) -> Any:
        self.calls.append((job.task_id, job.executor))
        await self.release.wait()
        return await super().run_job(func, job)


async def archive_task(marker: str = "archive") -> str:
    return f"archive:{marker}"


async def sealed_task(marker: str = "sealed") -> str:
    return f"seal:{marker}"


def soon() -> DateTrigger:
    return DateTrigger(datetime.now(UTC))


async def main() -> None:
    async_executor = RecordingExecutor()
    thread_executor = RecordingExecutor()
    scheduler = AsyncScheduler(
        # The default for a newly configured task is the local thread pool.
        task_defaults=TaskDefaults(job_executor="threadpool"),
        job_executors={"async": async_executor, "threadpool": thread_executor},
        managed_executor_policy=ManagedExecutorPolicy(
            owner_executors={"archive": {"threadpool"}, "seal": {"async"}}
        ),
        role=SchedulerRole.both,
        cleanup_interval=None,
    )
    async with scheduler:
        # 1) A managed archive schedule taking its executor from task defaults.
        await scheduler.configure_task("archive-task", func=archive_task)
        await scheduler.add_managed_schedule(
            "archive-task",
            soon(),
            managed_entry="archive",
            args=("defaults",),
            id="archive-defaults",
        )

        # 2) A managed archive schedule with an explicit, disallowed override.
        await scheduler.add_managed_schedule(
            "archive-task",
            soon(),
            managed_entry="archive",
            job_executor="async",
            args=("explicit",),
            id="archive-explicit",
        )

        # 3) The seal consumer is allowed to use the async executor.
        await scheduler.configure_task("seal-task", func=sealed_task)
        await scheduler.add_managed_schedule(
            "seal-task",
            soon(),
            managed_entry="seal",
            job_executor="async",
            args=("sealed",),
            id="seal-explicit",
        )

        # 4) The task executor is changed after registration; the enqueue check
        #    must use the task's current executor.
        await scheduler.configure_task("adjusted-task", func=archive_task)
        await scheduler.add_managed_schedule(
            "adjusted-task",
            soon(),
            managed_entry="archive",
            args=("adjusted",),
            id="archive-adjusted",
        )
        await scheduler.configure_task("adjusted-task", job_executor="async")

        await scheduler.start_in_background()
        await anyio.sleep(0.2)

        print("Acquirable jobs:")
        for job in await scheduler.get_jobs():
            print(f"  {job.schedule_id}: executor={job.executor}")

        print("Executor invocations:")
        for task_id, executor in thread_executor.calls + async_executor.calls:
            print(f"  {task_id}: {executor}")

        print("Schedule state:")
        for schedule in await scheduler.get_schedules():
            next_fire = "set" if schedule.next_fire_time else "exhausted"
            print(
                f"  {schedule.id}: managed_by={schedule.managed_by!r} "
                f"executor={schedule.job_executor!r} next_fire_time={next_fire}"
            )

        thread_executor.release.set()
        async_executor.release.set()
        await scheduler.stop()


if __name__ == "__main__":
    anyio.run(main)
