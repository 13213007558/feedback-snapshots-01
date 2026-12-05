"""Minimal async report worker that consumes deferred QuerySet jobs.

The report pipeline constructs QuerySets (possibly previewed and later
cloned/derived) and hands them to :class:`ReportWorker` as queue jobs.  The
single consumer calls :meth:`FieldGuard.execute`, so authorization is evaluated
at the actual submission point rather than at preview time.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

from tortoise.queryset import QuerySet

from .guard import FieldGuard


@dataclass
class JobOutcome:
    label: str
    ok: bool
    result: Any = None
    error: str | None = None


class ReportWorker:
    def __init__(self, guard: FieldGuard, name: str = "report-worker") -> None:
        self.guard = guard
        self.name = name
        self._queue: asyncio.Queue[tuple[str, QuerySet, asyncio.Future[Any]]] = asyncio.Queue()
        self._task: asyncio.Task[None] | None = None
        self.outcomes: list[JobOutcome] = []

    async def start(self) -> ReportWorker:
        if self._task is None:
            self._task = asyncio.create_task(self._consume(), name=self.name)
        return self

    def submit(self, label: str, queryset: QuerySet) -> asyncio.Future[Any]:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[Any] = loop.create_future()
        self._queue.put_nowait((label, queryset, future))
        return future

    async def _consume(self) -> None:
        while True:
            label, queryset, future = await self._queue.get()
            try:
                result = await self.guard.execute(queryset, label=label)
                self.outcomes.append(JobOutcome(label=label, ok=True, result=result))
                if not future.done():
                    future.set_result(result)
            except BaseException as exc:  # - delivered to the job future
                self.outcomes.append(JobOutcome(label=label, ok=False, error=repr(exc)))
                if not future.done():
                    future.set_exception(exc)
            finally:
                self._queue.task_done()

    async def aclose(self, *, timeout: float = 5.0) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await asyncio.wait_for(self._task, timeout=timeout)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            self._task = None
