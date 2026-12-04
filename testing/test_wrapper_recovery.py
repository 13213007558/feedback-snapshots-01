"""Regressions for old-style Result wrappers around new-style generators.

The observation log is deliberately narrow: call id, phase and exception
type only.  That keeps the real call order visible without depending on the
values or exception instances passed through the wrapper chain.
"""

from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluggyTeardownRaisedWarning
from pluggy import PluginManager
from pluggy import Result
from pluggy._hooks import HookImpl


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


SUCCESS = ("outer", "inner", "ok")


@dataclass(frozen=True)
class Observed:
    """One public observation: who acted, in which phase, with what exception."""

    call_id: str
    phase: str
    exc_type: str | None = None


class Observer:
    def __init__(self) -> None:
        self.events: list[Observed] = []

    def record(
        self, call_id: str, phase: str, exc: BaseException | None = None
    ) -> None:
        self.events.append(
            Observed(call_id, phase, None if exc is None else type(exc).__name__)
        )


def make_pm(
    observer: Observer,
    child: Callable[[], object] | None = None,
) -> PluginManager:
    """Build a manager with one implementation between both wrapper styles.

    Registration order makes the old-style Result wrapper the outer layer and
    the new-style generator wrapper the inner layer::

        old hookwrapper (Result)
            new wrapper (generator)
                implementation
    """

    class Api:
        @hookspec(firstresult=True)
        def work(self, call_id: str, mode: str) -> object:
            "Run one call with the requested outcome."

    pm = PluginManager("example")
    pm.add_hookspecs(Api)

    class Impl:
        @hookimpl
        def work(self, call_id: str, mode: str) -> object:
            observer.record(call_id, "impl-enter")
            if mode == "direct":
                observer.record(call_id, "impl-exit")
                return "ok"
            if child is not None:
                child()
            exc = ValueError(f"implementation failed for {call_id}")
            observer.record(call_id, "impl-exit", exc)
            raise exc

    class NewStyleWrapper:
        @hookimpl(wrapper=True)
        def work(self, call_id: str, mode: str) -> Any:
            observer.record(call_id, "new-setup")
            try:
                value = yield
            except ValueError as exc:
                observer.record(call_id, "new-recover", exc)
                value = "ok"
            observer.record(call_id, "new-teardown")
            return ("inner", value)

    class OldStyleWrapper:
        @hookimpl(hookwrapper=True)
        def work(self, call_id: str, mode: str) -> Any:
            observer.record(call_id, "old-setup")
            outcome = yield
            observer.record(call_id, "old-sees", outcome.exception)
            value = outcome.get_result()
            observer.record(call_id, "old-force-result")
            outcome.force_result(("outer", *value))
            if mode == "outer-error":
                exc = RuntimeError(f"outer teardown failed for {call_id}")
                observer.record(call_id, "old-teardown", exc)
                raise exc
            observer.record(call_id, "old-teardown")

    pm.register(Impl(), "impl")
    pm.register(NewStyleWrapper(), "new-style-wrapper")
    pm.register(OldStyleWrapper(), "old-style-wrapper")

    def before(
        hook_name: str,
        hook_impls: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> None:
        observer.record(str(kwargs["call_id"]), "monitor-before")

    def after(
        outcome: Result[object],
        hook_name: str,
        hook_impls: Sequence[HookImpl],
        kwargs: Mapping[str, object],
    ) -> None:
        observer.record(str(kwargs["call_id"]), "monitor-after", outcome.exception)

    pm.add_hookcall_monitoring(before, after)
    return pm


def test_direct_success_records_real_order() -> None:
    observer = Observer()
    pm = make_pm(observer)

    assert pm.hook.work(call_id="call", mode="direct") == SUCCESS
    assert observer.events == [
        Observed("call", "monitor-before"),
        Observed("call", "old-setup"),
        Observed("call", "new-setup"),
        Observed("call", "impl-enter"),
        Observed("call", "impl-exit"),
        Observed("call", "new-teardown"),
        Observed("call", "old-sees"),
        Observed("call", "old-force-result"),
        Observed("call", "old-teardown"),
        Observed("call", "monitor-after"),
    ]


def test_inner_recovery_returns_normal_value_but_keeps_original_failure() -> None:
    observer = Observer()
    pm = make_pm(observer)

    assert pm.hook.work(call_id="call", mode="recover") == SUCCESS
    assert observer.events == [
        Observed("call", "monitor-before"),
        Observed("call", "old-setup"),
        Observed("call", "new-setup"),
        Observed("call", "impl-enter"),
        Observed("call", "impl-exit", "ValueError"),
        Observed("call", "new-recover", "ValueError"),
        Observed("call", "new-teardown"),
        Observed("call", "old-sees"),
        Observed("call", "old-force-result"),
        Observed("call", "old-teardown"),
        Observed("call", "monitor-after"),
    ]
    # The caller and the monitoring result only see success; the implementation
    # failure is still retained at the exact phase where it happened.
    assert [event for event in observer.events if event.exc_type] == [
        Observed("call", "impl-exit", "ValueError"),
        Observed("call", "new-recover", "ValueError"),
    ]


def test_outer_teardown_failure_follows_recovery_and_explains_both_errors() -> None:
    observer = Observer()
    pm = make_pm(observer)

    with (
        pytest.warns(PluggyTeardownRaisedWarning) as warning_records,
        pytest.raises(RuntimeError, match="outer teardown failed") as excinfo,
    ):
        pm.hook.work(call_id="call", mode="outer-error")

    assert len(warning_records) == 1
    assert observer.events == [
        Observed("call", "monitor-before"),
        Observed("call", "old-setup"),
        Observed("call", "new-setup"),
        Observed("call", "impl-enter"),
        Observed("call", "impl-exit", "ValueError"),
        Observed("call", "new-recover", "ValueError"),
        Observed("call", "new-teardown"),
        Observed("call", "old-sees"),
        Observed("call", "old-force-result"),
        Observed("call", "old-teardown", "RuntimeError"),
        Observed("call", "monitor-after", "RuntimeError"),
    ]
    # The caller sees only the outer teardown error. The recovered ValueError
    # is not chained onto it by either wrapper style, so dropping the phase log
    # would leave the original implementation failure unexplained.
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__context__ is None
    failed = [
        event.phase for event in observer.events if event.exc_type == "ValueError"
    ]
    assert failed == ["impl-exit", "new-recover"]


def test_interleaved_calls_keep_results_and_cleanups_with_their_call() -> None:
    observer = Observer()
    pm_holder: list[PluginManager] = []
    child_results: list[object] = []

    def child() -> object:
        result = pm_holder[0].hook.work(call_id="call-b", mode="direct")
        child_results.append(result)
        return result

    pm = make_pm(observer, child)
    pm_holder.append(pm)

    assert pm.hook.work(call_id="call-a", mode="recover") == SUCCESS
    assert child_results == [SUCCESS]

    assert observer.events == [
        Observed("call-a", "monitor-before"),
        Observed("call-a", "old-setup"),
        Observed("call-a", "new-setup"),
        Observed("call-a", "impl-enter"),
        Observed("call-b", "monitor-before"),
        Observed("call-b", "old-setup"),
        Observed("call-b", "new-setup"),
        Observed("call-b", "impl-enter"),
        Observed("call-b", "impl-exit"),
        Observed("call-b", "new-teardown"),
        Observed("call-b", "old-sees"),
        Observed("call-b", "old-force-result"),
        Observed("call-b", "old-teardown"),
        Observed("call-b", "monitor-after"),
        Observed("call-a", "impl-exit", "ValueError"),
        Observed("call-a", "new-recover", "ValueError"),
        Observed("call-a", "new-teardown"),
        Observed("call-a", "old-sees"),
        Observed("call-a", "old-force-result"),
        Observed("call-a", "old-teardown"),
        Observed("call-a", "monitor-after"),
    ]

    # Both wrapper layers clean up once per call, not once for the nested pair.
    assert [
        (event.call_id, event.phase)
        for event in observer.events
        if event.phase in ("new-teardown", "old-teardown")
    ] == [
        ("call-b", "new-teardown"),
        ("call-b", "old-teardown"),
        ("call-a", "new-teardown"),
        ("call-a", "old-teardown"),
    ]

    # Monitoring brackets the call it actually observed: B is fully nested in
    # A, and no A cleanup is reported as part of B.
    positions = {
        (event.call_id, event.phase): i for i, event in enumerate(observer.events)
    }
    assert positions["call-a", "monitor-before"] < positions["call-b", "monitor-before"]
    assert positions["call-b", "monitor-after"] < positions["call-a", "monitor-after"]
    assert positions["call-b", "monitor-after"] < positions["call-a", "new-teardown"]
