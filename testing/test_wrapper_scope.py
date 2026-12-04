"""
Permission scopes for hook wrappers.

A wrapper declared with ``scope="monitor"`` still runs its setup and teardown,
but the value it receives from ``yield`` is a read-only
:class:`~pluggy.HookOutcome`, and neither its return value nor an exception it
raises may replace the outcome of the call. Wrappers without a scope keep the
usual ``Result`` / return-value semantics.
"""

from typing import Any

import pytest

from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluginManager
from pluggy import PluginValidationError
from pluggy import Result


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


def _make_pm(*plugins: object) -> PluginManager:
    class Api:
        @hookspec
        def business(self, value: int) -> object:
            """Business hook."""

    pm = PluginManager("example")
    pm.add_hookspecs(Api)
    for plugin in plugins:
        pm.register(plugin)
    return pm


def test_monitor_scope_runs_setup_and_teardown_without_result() -> None:
    """A monitor wrapper surrounds the call but only receives an HookOutcome."""
    out: list[Any] = []

    class Monitor:
        @hookimpl(wrapper=True, scope="monitor", tryfirst=True)
        def business(self, value):
            out.append("monitor setup")
            outcome = yield
            out.append(("monitor teardown", type(outcome).__name__))
            assert outcome.exception is None
            # The monitor can observe the outcome, but never the business value.
            out.append(("monitor result", outcome.get_result()))
            # An attempted rewrite must be ignored.
            return "monitor-rewrote"

    class Approving:
        @hookimpl(wrapper=True, trylast=True)
        def business(self, value):
            out.append("approve setup")
            try:
                result = yield
            finally:
                out.append("approve teardown")
            out.append(("approve saw", result))
            return "approved", value

    class Business:
        @hookimpl
        def business(self, value):
            out.append(("business", value))
            return [value * 2]

    pm = _make_pm(Business(), Approving(), Monitor())

    assert pm.hook.business(value=2) == ("approved", 2)

    # Monitor is the outermost wrapper, approval the innermost.
    assert out == [
        "monitor setup",
        "approve setup",
        ("business", 2),
        "approve teardown",
        ("approve saw", [[4]]),
        ("monitor teardown", "HookOutcome"),
        ("monitor result", None),
    ]


def test_monitor_scope_failure_still_runs_and_cannot_recover() -> None:
    """On failure the monitor sees the exception category, not a Result."""
    out: list[Any] = []

    class Monitor:
        @hookimpl(wrapper=True, scope="monitor", tryfirst=True)
        def business(self, value):
            out.append("monitor setup")
            try:
                yield
            except ValueError as exc:
                out.append(("monitor teardown", type(exc).__name__))
                out.append(("monitor exception", str(exc)))
                # Returning must not recover the call.
                return "monitor-recovered"
            out.append("monitor success")
            return "monitor-rewrote"

    class Approving:
        @hookimpl(wrapper=True, trylast=True)
        def business(self, value):
            out.append("approve setup")
            try:
                yield
            except ValueError as exc:
                out.append(("approve failure", type(exc).__name__, str(exc)))
                raise
            finally:
                out.append("approve teardown")

    class Business:
        @hookimpl
        def business(self, value):
            out.append(("business", value))
            raise ValueError("business broke")

    pm = _make_pm(Business(), Approving(), Monitor())

    with pytest.raises(ValueError, match="business broke"):
        pm.hook.business(value=2)

    assert out == [
        "monitor setup",
        "approve setup",
        ("business", 2),
        ("approve failure", "ValueError", "business broke"),
        "approve teardown",
        ("monitor teardown", "ValueError"),
        ("monitor exception", "business broke"),
    ]


def test_monitor_scope_cannot_swallow_failure() -> None:
    """A monitor wrapper cannot turn a succeeded call into a failure."""
    out: list[Any] = []

    class Monitor:
        @hookimpl(wrapper=True, scope="monitor", tryfirst=True)
        def business(self, value):
            outcome = yield
            out.append(("monitor success", type(outcome).__name__))
            raise ValueError("monitor failure")

    class Approving:
        @hookimpl(wrapper=True, trylast=True)
        def business(self, value):
            try:
                yield
            except ValueError as exc:
                out.append(("approve recover", type(exc).__name__))
                return ["recovered"]

    class Business:
        @hookimpl
        def business(self, value):
            raise ValueError("business broke")

    pm = _make_pm(Business(), Approving(), Monitor())

    # Approving runs first (innermost) and recovers the failure; the monitor
    # then observes a successful outcome and its own error is discarded.
    assert pm.hook.business(value=2) == ["recovered"]
    assert out == [
        ("approve recover", "ValueError"),
        ("monitor success", "HookOutcome"),
    ]


def test_monitor_scope_old_style_wrapper() -> None:
    out: list[Any] = []

    class Monitor:
        @hookimpl(hookwrapper=True, scope="monitor", tryfirst=True)
        def business(self, value):
            out.append("monitor setup")
            outcome = yield
            out.append(("monitor teardown", type(outcome).__name__))
            assert not isinstance(outcome, Result)
            assert not hasattr(outcome, "force_result")
            out.append(("monitor exception", outcome.exception))

    class Approving:
        @hookimpl(wrapper=True, trylast=True)
        def business(self, value):
            yield
            return "approved"

    class Business:
        @hookimpl
        def business(self, value):
            return ["value", value]

    pm = _make_pm(Business(), Monitor(), Approving())

    assert pm.hook.business(value=3) == "approved"
    assert out == [
        "monitor setup",
        ("monitor teardown", "HookOutcome"),
        ("monitor exception", None),
    ]


def test_monitor_scope_old_style_cannot_replace_failure() -> None:
    out: list[Any] = []

    class Monitor:
        @hookimpl(hookwrapper=True, scope="monitor", tryfirst=True)
        def business(self, value):
            outcome = yield
            out.append(("monitor", type(outcome).__name__))
            try:
                outcome.get_result()
            except ValueError as exc:
                out.append(("monitor saw", str(exc)))
            # Not a Result, so this cannot rewrite the call.
            with pytest.raises(AttributeError):
                outcome.force_result(["forged"])

    class Business:
        @hookimpl
        def business(self, value):
            raise ValueError("business broke")

    pm = _make_pm(Business(), Monitor())

    with pytest.raises(ValueError, match="business broke"):
        pm.hook.business(value=2)
    assert out == [
        ("monitor", "HookOutcome"),
        ("monitor saw", "business broke"),
    ]


def test_unscoped_wrapper_keeps_full_result_semantics() -> None:
    """No scope means the old contract: real Result, rewrite is honoured."""
    out: list[Any] = []

    class Approving:
        @hookimpl(wrapper=True, tryfirst=True)
        def business(self, value):
            yield
            return "approved"

    class OldStyle:
        @hookimpl(hookwrapper=True, trylast=True)
        def business(self, value):
            outcome = yield
            assert isinstance(outcome, Result)
            out.append(("old saw", outcome.get_result()))
            outcome.force_result(["old-rewrote"])

    class Business:
        @hookimpl
        def business(self, value):
            return ["value", value]

    pm = _make_pm(Business(), Approving(), OldStyle())

    assert pm.hook.business(value=3) == "approved"
    assert out == [("old saw", [["value", 3]])]


def test_hookimpl_scope_validation() -> None:
    pm = _make_pm()

    class NotAWrapper:
        @hookimpl(scope="monitor")
        def business(self, value):
            return ["value", value]  # pragma: no cover

    with pytest.raises(PluginValidationError, match="only supported for wrappers"):
        pm.register(NotAWrapper())

    class UnknownScope:
        @hookimpl(wrapper=True, scope="audit")
        def business(self, value):
            yield  # pragma: no cover

    with pytest.raises(PluginValidationError, match="Unknown scope 'audit'"):
        pm.register(UnknownScope())

    class NoSpec:
        @hookimpl(scope="monitor")
        def unknown_hook(self, value):
            return ["value"]  # pragma: no cover

    with pytest.raises(PluginValidationError, match="only supported for wrappers"):
        pm.register(NoSpec(), "no-spec")
