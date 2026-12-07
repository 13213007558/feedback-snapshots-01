from __future__ import annotations

import enum
import itertools
import logging
from typing import TYPE_CHECKING

import attrs

from .._abc import Instrument, Observer
from .._util import final

if TYPE_CHECKING:
    from collections.abc import Iterable

    from ._run import Task

# Exceptions raised by observers are logged only by type. We deliberately do
# not use Logger.exception(), because an observer's traceback could quote a
# task name that contains a customer code. The shared view never sees that
# text at all; the internal log does not reproduce it either.
OBSERVER_LOGGER = logging.getLogger("trio.abc.Observer")

# Process-wide, monotonic source of run numbers. It is unrelated to any task
# name, so the identifiers handed to observers cannot encode a customer code.
_run_identity_counter = itertools.count(1)


@final
class TaskCategory(enum.Enum):
    """The coarse, contractually-agreed kind of a task.

    Only these fixed labels are exposed to shared observers. They never
    contain a task name, and so cannot carry a customer code.
    """

    #: The hidden root task Trio creates to drive the run loop.
    INIT = "init"
    #: A task spawned internally by Trio (e.g. the ``run_sync_soon`` task).
    SYSTEM = "system"
    #: The entry-point task and every task spawned by user code.
    USER = "user"


@final
@attrs.frozen
class RunIdentity:
    """Opaque identifier for a single call to :func:`trio.run`.

    Every observer attached to the same run receives the same
    :class:`RunIdentity`, which makes it possible to join their otherwise
    independent event streams. The integer is arbitrary and must not be
    parsed for meaning.
    """

    number: int

    def __repr__(self) -> str:
        return f"RunIdentity({self.number})"


@final
@attrs.frozen
class TaskIdentity:
    """Opaque, stable identifier for one task within a run.

    The same :class:`TaskIdentity` is delivered for every callback (spawn,
    schedule, step, exit) of a given task, so its lifetime can be correlated
    across callbacks without ever exposing the live
    :class:`~trio.lowlevel.Task` or its name.
    """

    #: Identifies the run the task belongs to.
    run: RunIdentity
    #: Distinguishes this task from every other task in the same run.
    number: int
    #: The agreed, name-independent kind of the task.
    category: TaskCategory

    def __repr__(self) -> str:
        return (
            f"TaskIdentity(run={self.run.number}, number={self.number}, "
            f"category={self.category.name})"
        )


@final
class ObserverError(RuntimeError):
    """The sanitized signal delivered when another observer fails.

    When an observer raises from a callback, the exception is swallowed and
    the faulty observer is detached. Other observers that implement
    :meth:`~trio.abc.Observer.observer_failed` then receive an
    :class:`ObserverError` instead. Its message is fixed and task-free, so a
    customer code embedded in the original exception can never reach the
    shared view.
    """


def _classify(task: Task) -> TaskCategory:
    if task._parent_nursery is None:
        # Only the hidden init task has no parent nursery.
        return TaskCategory.INIT
    if task._ki_protected:
        # System tasks are spawned with keyboard-interrupt protection.
        return TaskCategory.SYSTEM
    return TaskCategory.USER


@final
class ObserverRegistry(Instrument):
    """Adapt the sanitized :class:`Observer` view onto the internal
    :class:`~trio.abc.Instrument` machinery.

    One registry holds the only mapping from live tasks to their public
    :class:`TaskIdentity`, which keeps that identity stable across every
    callback (Trio delivers the final ``after_task_step`` after
    ``task_exited``). The whole mapping is discarded when the run finishes, so
    the shared view never retains -- or hands out -- a live task once the run
    is over. The registry itself is an ordinary
    :class:`~trio.abc.Instrument` and is passed to :func:`trio.run` like any
    other instrument; internal diagnostics can keep using their own
    instruments unchanged.
    """

    def __init__(self, observers: Iterable[Observer] = ()) -> None:
        self._run_identity = RunIdentity(next(_run_identity_counter))
        self._observers: list[Observer] = []
        self._identities: dict[Task, TaskIdentity] = {}
        self._task_numbers = itertools.count(1)
        for observer in observers:
            self.add_observer(observer)

    @property
    def run_identity(self) -> RunIdentity:
        """The identity shared by every observer of this run."""
        return self._run_identity

    def add_observer(self, observer: Observer) -> None:
        """Attach an observer. Adding the same object twice is a no-op."""
        if observer in self._observers:
            return
        self._observers.append(observer)

    def remove_observer(self, observer: Observer) -> None:
        """Detach a previously attached observer.

        Raises:
            ValueError: if the observer is not currently attached.
        """
        self._observers.remove(observer)

    def _identity_for(self, task: Task) -> TaskIdentity:
        """Return the stable identity for a task, creating it on first use.

        Identities are normally created on the spawn path; creating lazily
        here keeps every other hook robust if one is ever reached first.
        """
        identity = self._identities.get(task)
        if identity is None:
            identity = TaskIdentity(
                run=self._run_identity,
                number=next(self._task_numbers),
                category=_classify(task),
            )
            self._identities[task] = identity
        return identity

    def _notify(self, hook: str, argument: RunIdentity | TaskIdentity) -> None:
        # Snapshot the list so a detach triggered by a failing observer does
        # not perturb the current fan-out.
        for observer in list(self._observers):
            try:
                getattr(observer, hook)(argument)
            except BaseException as exc:
                # Never log the traceback/message: it could quote a task name
                # containing a customer code. The type name alone is safe.
                OBSERVER_LOGGER.warning(
                    "Observer %r raised %s from %r; detaching it and "
                    "notifying the remaining observers with a sanitized error.",
                    observer,
                    type(exc).__name__,
                    hook,
                )
                if observer in self._observers:
                    self._observers.remove(observer)
                self._broadcast_observer_failed(
                    ObserverError("an observer failed while handling an event"),
                    failed=observer,
                )

    def _broadcast_observer_failed(
        self,
        error: ObserverError,
        failed: Observer,
    ) -> None:
        for observer in list(self._observers):
            if observer is failed:
                continue
            try:
                observer.observer_failed(error)
            except BaseException as exc:
                OBSERVER_LOGGER.warning(
                    "Observer %r raised %s while handling a sanitized observer "
                    "failure; detaching it.",
                    observer,
                    type(exc).__name__,
                )
                if observer in self._observers:
                    self._observers.remove(observer)

    def _dispatch(self, hook: str, argument: RunIdentity | TaskIdentity) -> None:
        # Last line of defence at the Instrument boundary: nothing an observer
        # does may ever propagate into Trio's instrument machinery, otherwise
        # Trio would disable the whole registry and silence every observer.
        try:
            self._notify(hook, argument)
        except BaseException as exc:  # pragma: no cover - defensive
            OBSERVER_LOGGER.warning(
                "Unexpected %s while dispatching %r; suppressing it so the "
                "observer registry stays active.",
                type(exc).__name__,
                hook,
            )

    # -- Instrument interface (internal; the only place that sees Task) --

    def before_run(self) -> None:
        self._dispatch("before_run", self._run_identity)

    def after_run(self) -> None:
        self._dispatch("after_run", self._run_identity)
        # The run is over. Drop every task->identity entry so no live Task is
        # retained. We clear here (rather than in task_exited) because Trio
        # fires task_exited *before* the task's final after_task_step, and that
        # last callback must still report the same stable identity.
        self._identities.clear()

    def task_spawned(self, task: Task) -> None:
        # Building the identity before fanning out guarantees a stable
        # identity even if an observer raises from task_spawned below.
        identity = self._identity_for(task)
        self._dispatch("task_spawned", identity)

    def task_scheduled(self, task: Task) -> None:
        self._dispatch("task_scheduled", self._identity_for(task))

    def before_task_step(self, task: Task) -> None:
        self._dispatch("before_task_step", self._identity_for(task))

    def after_task_step(self, task: Task) -> None:
        self._dispatch("after_task_step", self._identity_for(task))

    def task_exited(self, task: Task) -> None:
        # Do not remove the mapping here: the trailing after_task_step still
        # needs it. Entries are released wholesale in after_run.
        self._dispatch("task_exited", self._identity_for(task))
