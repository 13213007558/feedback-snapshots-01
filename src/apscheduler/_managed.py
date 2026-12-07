from __future__ import annotations

from collections.abc import Iterable, Mapping

import attrs

from ._exceptions import ExecutorNotPermittedError
from ._structures import Job, Schedule, Task


def _normalize_executors(executors: Iterable[str] | str | None) -> frozenset[str]:
    if executors is None:
        return frozenset()

    if isinstance(executors, str):
        executors = (executors,)

    result = frozenset(executors)
    if any(not isinstance(name, str) or not name for name in result):
        raise ValueError("managed executor names must be non-empty strings")

    return result


def _normalize_owner_executors(
    value: Mapping[str, Iterable[str] | str],
) -> dict[str, frozenset[str]]:
    result: dict[str, frozenset[str]] = {}
    for owner, executors in value.items():
        if not isinstance(owner, str) or not owner:
            raise ValueError("managed entry names must be non-empty strings")

        result[owner] = _normalize_executors(executors)

    return result


@attrs.define(frozen=True, kw_only=True)
class ManagedExecutorPolicy:
    """
    Limits which job executors managed entries are allowed to use.

    Managed entry points fail closed: a scheduler without a policy refuses
    ``add_managed_schedule()`` and ``add_managed_job()``. When a policy is configured,
    every managed schedule or directly submitted job is re-authorized immediately
    before a job is written to the data store, using the effective task (which may
    have been reconfigured after registration) and the executor that will actually
    run the job. Ordinary ``add_schedule()`` / ``add_job()`` calls are unaffected.

    Permissions may be global or scoped to a named managed consumer (for example,
    ``"archive"`` or ``"seal"``). If the consumer has an entry in
    ``owner_executors``, that set takes precedence; otherwise the global
    ``allowed_executors`` set applies.

    :param allowed_executors: names of the job executors that managed entries may use
        when no consumer-specific permission is configured
    :param owner_executors: mapping of managed consumer names to the job executors
        they may use
    """

    allowed_executors: frozenset[str] = attrs.field(
        converter=_normalize_executors, factory=frozenset
    )
    owner_executors: dict[str, frozenset[str]] = attrs.field(
        converter=_normalize_owner_executors, factory=dict
    )

    def __attrs_post_init__(self) -> None:
        if not self.allowed_executors and not self.owner_executors:
            raise ValueError(
                "a managed executor policy must permit at least one job executor"
            )

    def get_allowed_executors(self, owner: str | None = None) -> frozenset[str]:
        """Return the executor names permitted for *owner* (or globally)."""
        if owner is not None and owner in self.owner_executors:
            return self.owner_executors[owner]

        return self.allowed_executors

    def is_permitted(
        self, task: Task, job_executor: str, owner: str | None = None
    ) -> bool:
        """Return whether *task* may run with *job_executor* for *owner*."""
        return job_executor in self.get_allowed_executors(owner)

    def check(self, task: Task, job_executor: str, owner: str | None = None) -> None:
        """
        Raise :class:`~apscheduler.ExecutorNotPermittedError` if the resolved
        task/executor combination is not permitted for *owner*.
        """
        if not self.is_permitted(task, job_executor, owner):
            raise ExecutorNotPermittedError(
                task.id, job_executor, self.get_allowed_executors(owner)
            )

    def check_schedule(
        self, task: Task, schedule: Schedule, owner: str | None = None
    ) -> None:
        """Check the effective executor of a managed schedule."""
        executor = resolve_managed_executor(task, schedule)
        self.check(task, executor, owner)

    def check_job(self, task: Task, job: Job, owner: str | None = None) -> None:
        """Check the executor of a managed job."""
        self.check(task, job.executor, owner)


def resolve_managed_executor(task: Task, schedule: Schedule) -> str:
    """
    Resolve the executor a managed schedule should use at enqueue time.

    An explicit executor override recorded at registration always wins. Without one,
    the schedule defers to the task's current ``job_executor`` so that later task
    configuration is still subject to the managed entrance check.
    """
    if schedule.managed_executor_override is not None:
        return schedule.managed_executor_override

    return task.job_executor
