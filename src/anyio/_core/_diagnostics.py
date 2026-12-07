from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, auto
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..abc import TaskGroup
    from ._tasks import TaskHandle


class TaskOutcome(Enum):
    """
    How a task observed through a :class:`TaskGroupDiagnostics` instance terminated.

    .. attribute:: COMPLETED

        The task finished normally, without raising an exception.

    .. attribute:: CANCELLED

        The task was cancelled and its final exception was a cancellation exception.

    .. attribute:: FAILED

        The task terminated with a non-cancellation exception, either raised while the
        task was running normally (:attr:`TaskFailurePhase.ORIGINAL`) or while it was
        reacting to cancellation during its exit cleanup
        (:attr:`TaskFailurePhase.CLEANUP`).
    """

    COMPLETED = auto()
    CANCELLED = auto()
    FAILED = auto()


class TaskFailurePhase(Enum):
    """
    The phase in which a failed task (:attr:`TaskOutcome.FAILED`) raised its final
    exception.

    .. attribute:: ORIGINAL

        The exception was raised while the task was running normally, without any
        cancellation in flight.

    .. attribute:: CLEANUP

        The exception was raised while the task was reacting to a cancellation (in an
        exception handler or a ``finally`` block) during its exit cleanup.
    """

    ORIGINAL = auto()
    CLEANUP = auto()


@dataclass(frozen=True)
class TaskDiagnostic:
    """
    Describes how one task terminated.

    :ivar handle: the :class:`~.TaskHandle` of the task
    :ivar task_group: the task group the task was spawned in
    :ivar outcome: how the task terminated
    :ivar failure_phase: the phase in which a failed task raised its final exception,
        or ``None`` if the task did not fail
    :ivar exception: the final exception of the task, or ``None`` if it completed
        normally
    """

    handle: TaskHandle[object]
    task_group: TaskGroup
    outcome: TaskOutcome
    failure_phase: TaskFailurePhase | None
    exception: BaseException | None


def _exception_was_due_to_cancellation(
    exc: BaseException, cancelled_exc_class: type[BaseException]
) -> bool:
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, cancelled_exc_class):
            return True

        current = current.__context__

    return False


def classify_task_exception(
    exc: BaseException, cancelled_exc_class: type[BaseException]
) -> tuple[TaskOutcome, TaskFailurePhase | None]:
    if isinstance(exc, cancelled_exc_class):
        return TaskOutcome.CANCELLED, None

    leaves: list[BaseException] = []

    def collect(exception: BaseException) -> None:
        if isinstance(exception, BaseExceptionGroup):
            for nested in exception.exceptions:
                collect(nested)
        else:
            leaves.append(exception)

    collect(exc)
    if leaves and all(
        _exception_was_due_to_cancellation(leaf, cancelled_exc_class) for leaf in leaves
    ):
        return TaskOutcome.FAILED, TaskFailurePhase.CLEANUP

    return TaskOutcome.FAILED, TaskFailurePhase.ORIGINAL


class TaskGroupDiagnostics:
    """
    Optional diagnostic view of how the tasks of one or more task groups terminated.

    Pass an instance to :func:`create_task_group` to have every task spawned by that
    group (and by any nested task groups created within its tasks) recorded here. Each
    task is recorded exactly once, after it has finished, and the recorded information
    is kept separate from the normal exception propagation and cancellation semantics.

    Records distinguish tasks that completed normally, tasks that were cancelled and
    tasks that failed. Failures are further divided into ones raised while the task was
    running normally (:attr:`TaskFailurePhase.ORIGINAL`) and ones raised while the task
    was reacting to cancellation during its exit cleanup
    (:attr:`TaskFailurePhase.CLEANUP`).
    """

    __slots__ = ("_records", "_recorded_handles")

    def __init__(self) -> None:
        self._records: list[TaskDiagnostic] = []
        self._recorded_handles: set[int] = set()

    def record(
        self,
        handle: TaskHandle[object],
        task_group: TaskGroup,
        cancelled_exc_class: type[BaseException],
    ) -> None:
        handle_id = id(handle)
        if handle_id in self._recorded_handles:
            return

        self._recorded_handles.add(handle_id)
        exc = handle._exception
        if exc is None:
            outcome = TaskOutcome.COMPLETED
            failure_phase: TaskFailurePhase | None = None
        else:
            outcome, failure_phase = classify_task_exception(
                exc, cancelled_exc_class
            )

        self._records.append(
            TaskDiagnostic(
                handle=handle,
                task_group=task_group,
                outcome=outcome,
                failure_phase=failure_phase,
                exception=exc,
            )
        )

    @property
    def records(self) -> tuple[TaskDiagnostic, ...]:
        """All recorded tasks, in the order in which they finished."""
        return tuple(self._records)

    @property
    def failures(self) -> tuple[TaskDiagnostic, ...]:
        """Records of tasks that terminated with a non-cancellation exception."""
        return tuple(
            record
            for record in self._records
            if record.outcome is TaskOutcome.FAILED
        )

    @property
    def cancelled_tasks(self) -> tuple[TaskDiagnostic, ...]:
        """Records of tasks whose final exception was a cancellation exception."""
        return tuple(
            record
            for record in self._records
            if record.outcome is TaskOutcome.CANCELLED
        )

    @property
    def completed_tasks(self) -> tuple[TaskDiagnostic, ...]:
        """Records of tasks that finished without raising an exception."""
        return tuple(
            record
            for record in self._records
            if record.outcome is TaskOutcome.COMPLETED
        )
