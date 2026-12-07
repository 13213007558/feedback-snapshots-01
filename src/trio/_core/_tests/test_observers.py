from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from ... import _abc, _core
from .._observers import (
    ObserverError,
    ObserverRegistry,
    RunIdentity,
    TaskCategory,
    TaskIdentity,
)

if TYPE_CHECKING:
    from ...lowlevel import Task

CUSTOMER_CODE = "CUST-ACME-99"


class RecordingObserver(_abc.Observer):
    def __init__(self) -> None:
        self.events: list[tuple[str, TaskIdentity | RunIdentity]] = []
        self.failures: list[ObserverError] = []

    def before_run(self, run: RunIdentity) -> None:
        self.events.append(("before_run", run))

    def after_run(self, run: RunIdentity) -> None:
        self.events.append(("after_run", run))

    def task_spawned(self, task: TaskIdentity) -> None:
        self.events.append(("task_spawned", task))

    def task_scheduled(self, task: TaskIdentity) -> None:
        self.events.append(("task_scheduled", task))

    def before_task_step(self, task: TaskIdentity) -> None:
        self.events.append(("before_task_step", task))

    def after_task_step(self, task: TaskIdentity) -> None:
        self.events.append(("after_task_step", task))

    def task_exited(self, task: TaskIdentity) -> None:
        self.events.append(("task_exited", task))

    def observer_failed(self, error: ObserverError) -> None:
        self.failures.append(error)

    def task_identities(self) -> set[TaskIdentity]:
        return {
            arg
            for _, arg in self.events
            if isinstance(arg, TaskIdentity)
        }

    def hooks_for(self, identity: TaskIdentity) -> set[str]:
        return {hook for hook, arg in self.events if arg == identity}


async def _two_checkpoints() -> None:
    await _core.checkpoint()
    await _core.checkpoint()


async def _nursery_main() -> None:
    async with _core.open_nursery() as nursery:
        for index in range(3):
            nursery.start_soon(
                _two_checkpoints,
                name=f"job-{CUSTOMER_CODE}-{index}",
            )


def _run_identity_of(observer: RecordingObserver) -> RunIdentity:
    for hook, arg in observer.events:
        if hook == "before_run":
            assert isinstance(arg, RunIdentity)
            return arg
    raise AssertionError("before_run was not observed")


def _run_with(*observers: _abc.Observer) -> tuple[RecordingObserver, ...]:
    recorders = tuple(RecordingObserver() for _ in range(2))
    registry = ObserverRegistry([*recorders, *observers])
    _core.run(_nursery_main, instruments=[registry])
    return recorders


def test_observer_identity_correlates_across_callbacks() -> None:
    first, second = _run_with()

    # Both observers observe exactly the same set of task identities.
    assert first.task_identities() == second.task_identities()
    assert first.task_identities()

    for identity in first.task_identities():
        hooks = first.hooks_for(identity)
        # The full lifetime is visible and uses one stable identity.
        assert "task_spawned" in hooks
        assert "task_scheduled" in hooks
        assert "before_task_step" in hooks
        assert "after_task_step" in hooks
        assert "task_exited" in hooks
        # The identity number never changes for a task.
        numbers = {
            arg.number
            for _, arg in first.events
            if arg == identity
        }
        assert numbers == {identity.number}
        assert identity.run == _run_identity_of(first)


def test_run_identity_is_shared_and_stable_across_runs() -> None:
    registry_one = ObserverRegistry()
    registry_two = ObserverRegistry()
    assert isinstance(registry_one.run_identity, RunIdentity)
    assert registry_one.run_identity != registry_two.run_identity

    first, second = _run_with()
    run_one = _run_identity_of(first)
    run_two = _run_identity_of(second)
    assert run_one is run_two
    for identity in first.task_identities():
        assert identity.run == run_one


def test_only_agreed_categories_are_exposed() -> None:
    first, _ = _run_with()
    categories = {identity.category for identity in first.task_identities()}
    assert categories <= set(TaskCategory)
    # The user subtasks and entry task are present.
    assert TaskCategory.USER in categories
    # The hidden init task and the run_sync_soon system task are classified
    # by their structural role, not by name.
    assert TaskCategory.INIT in categories
    assert TaskCategory.SYSTEM in categories


def test_external_view_has_no_task_and_no_customer_code() -> None:
    first, second = _run_with()

    blob = repr(first.events) + repr(second.events)
    assert CUSTOMER_CODE not in blob
    for identity in first.task_identities():
        assert not isinstance(identity, _core.Task)
        assert CUSTOMER_CODE not in repr(identity)


def test_registry_releases_live_tasks_after_run() -> None:
    registry = ObserverRegistry([RecordingObserver()])
    _core.run(_nursery_main, instruments=[registry])
    # The only task->identity mapping is dropped when the run ends.
    assert registry._identities == {}


class _FlakyObserver(_abc.Observer):
    """Raises an ordinary exception whose message hides a customer code."""

    def __init__(self) -> None:
        self.calls = 0

    def before_task_step(self, task: TaskIdentity) -> None:
        self.calls += 1
        raise RuntimeError(f"something broke for {CUSTOMER_CODE}")


def test_failing_observer_is_contained_and_sanitized(
    caplog: pytest.LogCaptureFixture,
) -> None:
    healthy = RecordingObserver()
    flaky = _FlakyObserver()
    registry = ObserverRegistry([healthy, flaky])
    _core.run(_nursery_main, instruments=[registry])

    # It raised once (on the first step), then was detached.
    assert flaky.calls == 1
    assert all(observer is not flaky for observer in registry._observers)

    # The healthy observer kept receiving every event for every task.
    for identity in healthy.task_identities():
        assert "task_spawned" in healthy.hooks_for(identity)
        assert "task_exited" in healthy.hooks_for(identity)

    # Exactly one sanitized, code-free failure was reported.
    assert len(healthy.failures) == 1
    assert isinstance(healthy.failures[0], ObserverError)
    assert CUSTOMER_CODE not in str(healthy.failures[0])

    # The internal log records the exception type only, never its message.
    joined = "\n".join(record.getMessage() for record in caplog.records)
    assert CUSTOMER_CODE not in joined
    assert "RuntimeError" in joined


def test_observer_failure_does_not_disable_registry(
    caplog: pytest.LogCaptureFixture,
) -> None:
    healthy = RecordingObserver()
    registry = ObserverRegistry([healthy, _FlakyObserver()])
    _core.run(_nursery_main, instruments=[registry])

    # A normal run lifecycle is still fully observed after the failure.
    hooks = {hook for hook, _ in healthy.events}
    assert {"before_run", "after_run", "task_spawned", "task_exited"} <= hooks
    # Trio did not disable the registry itself.
    assert "Instrument has been disabled" not in caplog.text


def test_internal_instrument_keeps_full_task_access() -> None:
    class InternalInstrument(_abc.Instrument):
        def __init__(self) -> None:
            self.live_tasks: list[Task] = []

        def task_spawned(self, task: Task) -> None:
            self.live_tasks.append(task)

    internal = InternalInstrument()
    shared = RecordingObserver()
    registry = ObserverRegistry([shared])
    _core.run(_nursery_main, instruments=[internal, registry])

    # The privileged instrument still sees live Task objects and real names.
    assert internal.live_tasks
    assert all(isinstance(task, _core.Task) for task in internal.live_tasks)
    assert any(CUSTOMER_CODE in task.name for task in internal.live_tasks)
    # ...while the shared observer sees none of that.
    assert all(not isinstance(arg, _core.Task) for _, arg in shared.events)


def test_add_and_remove_observer() -> None:
    registry = ObserverRegistry()
    observer = RecordingObserver()

    registry.add_observer(observer)
    registry.add_observer(observer)  # idempotent
    assert registry._observers == [observer]

    registry.remove_observer(observer)
    with pytest.raises(ValueError):
        registry.remove_observer(observer)


def test_identity_value_semantics() -> None:
    run = RunIdentity(7)
    left = TaskIdentity(run=run, number=3, category=TaskCategory.USER)
    right = TaskIdentity(run=run, number=3, category=TaskCategory.USER)
    assert left == right
    assert hash(left) == hash(right)
    assert left is not right
    different = TaskIdentity(run=run, number=4, category=TaskCategory.USER)
    assert left != different


def test_null_observer_is_accepted() -> None:
    # An observer overriding nothing must be harmless.
    registry = ObserverRegistry([_abc.Observer()])
    _core.run(_nursery_main, instruments=[registry])
    assert registry._identities == {}
