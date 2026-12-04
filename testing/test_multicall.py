from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence

import pytest

from pluggy import HookCallError
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy._callers import _multicall
from pluggy._execution import _MultiCallReport
from pluggy._execution import _StopReason
from pluggy._hooks import HookImpl


hookspec = HookspecMarker("example")
hookimpl = HookimplMarker("example")


def MC(
    methods: Sequence[Callable[..., object]],
    kwargs: Mapping[str, object],
    firstresult: bool = False,
) -> object | list[object]:
    caller = _multicall
    hookfuncs = []
    for method in methods:
        f = HookImpl(None, "<temp>", method, method.example_impl)  # type: ignore[attr-defined]
        hookfuncs.append(f)
    return caller("foo", hookfuncs, kwargs, firstresult)


def MC_reported(
    methods: Sequence[Callable[..., object]],
    kwargs: Mapping[str, object],
    firstresult: bool = False,
    work_limit: int | None = None,
) -> tuple[object | list[object], _MultiCallReport]:
    """Like :func:`MC`, but pass a report and return it alongside the result."""
    hookfuncs = []
    for method in methods:
        f = HookImpl(None, "<temp>", method, method.example_impl)  # type: ignore[attr-defined]
        hookfuncs.append(f)
    report = _MultiCallReport(
        work_done=0,
        wrapper_setups=0,
        teardowns_run=0,
        stop_reason=_StopReason.COMPLETED,
    )
    result = _multicall(
        "foo",
        hookfuncs,
        kwargs,
        firstresult,
        work_limit=work_limit,
        report=report,
    )
    return result, report


def test_keyword_args() -> None:
    @hookimpl
    def f(x):
        return x + 1

    class A:
        @hookimpl
        def f(self, x, y):
            return x + y

    reslist = MC([f, A().f], {"x": 23, "y": 24})
    assert reslist == [24 + 23, 24]


def test_keyword_args_with_defaultargs() -> None:
    @hookimpl
    def f(x, z=1):
        return x + z

    reslist = MC([f], {"x": 23, "y": 24})
    assert reslist == [24]


def test_tags_call_error() -> None:
    @hookimpl
    def f(x):
        return x  # pragma: no cover

    with pytest.raises(HookCallError):
        MC([f], {})


def test_call_none_is_no_result() -> None:
    @hookimpl
    def m1():
        return 1

    @hookimpl
    def m2():
        return None

    res = MC([m1, m2], {}, firstresult=True)
    assert res == 1
    res = MC([m1, m2], {}, firstresult=False)
    assert res == [1]


def test_hookwrapper() -> None:
    out = []

    @hookimpl(hookwrapper=True)
    def m1():
        out.append("m1 init")
        yield None
        out.append("m1 finish")

    @hookimpl
    def m2():
        out.append("m2")
        return 2

    res = MC([m2, m1], {})
    assert res == [2]
    assert out == ["m1 init", "m2", "m1 finish"]
    out[:] = []
    res = MC([m2, m1], {}, firstresult=True)
    assert res == 2
    assert out == ["m1 init", "m2", "m1 finish"]


def test_hookwrapper_two_yields() -> None:
    @hookimpl(hookwrapper=True)
    def m():
        yield
        yield

    with pytest.raises(RuntimeError, match="has second yield"):
        MC([m], {})


def test_wrapper() -> None:
    out = []

    @hookimpl(wrapper=True)
    def m1():
        out.append("m1 init")
        result = yield
        out.append("m1 finish")
        return result * 2

    @hookimpl
    def m2():
        out.append("m2")
        return 2

    res = MC([m2, m1], {})
    assert res == [2, 2]
    assert out == ["m1 init", "m2", "m1 finish"]
    out[:] = []
    res = MC([m2, m1], {}, firstresult=True)
    assert res == 4
    assert out == ["m1 init", "m2", "m1 finish"]


def test_wrapper_two_yields() -> None:
    @hookimpl(wrapper=True)
    def m():
        yield
        yield

    with pytest.raises(RuntimeError, match="has second yield"):
        MC([m], {})


def test_hookwrapper_order() -> None:
    out = []

    @hookimpl(hookwrapper=True)
    def m1():
        out.append("m1 init")
        yield 1
        out.append("m1 finish")

    @hookimpl(wrapper=True)
    def m2():
        out.append("m2 init")
        result = yield 2
        out.append("m2 finish")
        return result

    @hookimpl(hookwrapper=True)
    def m3():
        out.append("m3 init")
        yield 3
        out.append("m3 finish")

    @hookimpl(hookwrapper=True)
    def m4():
        out.append("m4 init")
        yield 4
        out.append("m4 finish")

    res = MC([m4, m3, m2, m1], {})
    assert res == []
    assert out == [
        "m1 init",
        "m2 init",
        "m3 init",
        "m4 init",
        "m4 finish",
        "m3 finish",
        "m2 finish",
        "m1 finish",
    ]


def test_hookwrapper_not_yield() -> None:
    @hookimpl(hookwrapper=True)
    def m1():
        pass

    with pytest.raises(TypeError):
        MC([m1], {})


def test_hookwrapper_yield_not_executed() -> None:
    @hookimpl(hookwrapper=True)
    def m1():
        if False:
            yield  # type: ignore[unreachable]

    with pytest.raises(RuntimeError, match="did not yield"):
        MC([m1], {})


def test_hookwrapper_too_many_yield() -> None:
    @hookimpl(hookwrapper=True)
    def m1():
        yield 1
        yield 2

    with pytest.raises(RuntimeError) as ex:
        MC([m1], {})
    assert "m1" in str(ex.value)
    assert (__file__ + ":") in str(ex.value)


def test_wrapper_yield_not_executed() -> None:
    @hookimpl(wrapper=True)
    def m1():
        if False:
            yield  # type: ignore[unreachable]

    with pytest.raises(RuntimeError, match="did not yield"):
        MC([m1], {})


def test_wrapper_too_many_yield() -> None:
    out = []

    @hookimpl(wrapper=True)
    def m1():
        try:
            yield 1
            yield 2
        finally:
            out.append("cleanup")

    with pytest.raises(RuntimeError) as ex:
        try:
            MC([m1], {})
        finally:
            out.append("finally")
    assert "m1" in str(ex.value)
    assert (__file__ + ":") in str(ex.value)
    assert out == ["cleanup", "finally"]


@pytest.mark.parametrize("exc", [ValueError, SystemExit])
def test_hookwrapper_exception(exc: type[BaseException]) -> None:
    out = []

    @hookimpl(hookwrapper=True)
    def m1():
        out.append("m1 init")
        result = yield
        assert isinstance(result.exception, exc)
        assert result.excinfo[0] == exc
        out.append("m1 finish")

    @hookimpl
    def m2():
        raise exc

    with pytest.raises(exc):
        MC([m2, m1], {})
    assert out == ["m1 init", "m1 finish"]


def test_hookwrapper_force_exception() -> None:
    out = []

    @hookimpl(hookwrapper=True)
    def m1():
        out.append("m1 init")
        result = yield
        try:
            result.get_result()
        except BaseException as exc:
            result.force_exception(exc)
        out.append("m1 finish")

    @hookimpl(hookwrapper=True)
    def m2():
        out.append("m2 init")
        result = yield
        try:
            result.get_result()
        except BaseException as exc:
            new_exc = OSError("m2")
            new_exc.__cause__ = exc
            result.force_exception(new_exc)
        out.append("m2 finish")

    @hookimpl(hookwrapper=True)
    def m3():
        out.append("m3 init")
        yield
        out.append("m3 finish")

    @hookimpl
    def m4():
        raise ValueError("m4")

    with pytest.raises(OSError, match="m2") as excinfo:
        MC([m4, m3, m2, m1], {})
    assert out == [
        "m1 init",
        "m2 init",
        "m3 init",
        "m3 finish",
        "m2 finish",
        "m1 finish",
    ]
    assert excinfo.value.__cause__ is not None
    assert str(excinfo.value.__cause__) == "m4"


@pytest.mark.parametrize("exc", [ValueError, SystemExit])
def test_wrapper_exception(exc: type[BaseException]) -> None:
    out = []

    @hookimpl(wrapper=True)
    def m1():
        out.append("m1 init")
        try:
            result = yield
        except BaseException as e:
            assert isinstance(e, exc)
            raise
        finally:
            out.append("m1 finish")
        return result  # pragma: no cover

    @hookimpl
    def m2():
        out.append("m2 init")
        raise exc

    with pytest.raises(exc):
        MC([m2, m1], {})
    assert out == ["m1 init", "m2 init", "m1 finish"]


def test_wrapper_exception_chaining() -> None:
    @hookimpl
    def m1():
        raise Exception("m1")

    @hookimpl(wrapper=True)
    def m2():
        try:
            yield
        except Exception:
            raise Exception("m2")

    @hookimpl(wrapper=True)
    def m3():
        yield
        return 10  # pragma: no cover

    @hookimpl(wrapper=True)
    def m4():
        try:
            yield
        except Exception as e:
            raise Exception("m4") from e

    with pytest.raises(Exception) as excinfo:
        MC([m1, m2, m3, m4], {})
    assert str(excinfo.value) == "m4"
    assert excinfo.value.__cause__ is not None
    assert str(excinfo.value.__cause__) == "m2"
    assert excinfo.value.__cause__.__context__ is not None
    assert str(excinfo.value.__cause__.__context__) == "m1"


def test_unwind_inner_wrapper_teardown_exc() -> None:
    out = []

    @hookimpl(wrapper=True)
    def m1():
        out.append("m1 init")
        try:
            yield
            out.append("m1 unreachable")  # pragma: no cover
        except BaseException:
            out.append("m1 teardown")
            raise
        finally:
            out.append("m1 cleanup")

    @hookimpl(wrapper=True)
    def m2():
        out.append("m2 init")
        yield
        out.append("m2 raise")
        raise ValueError()

    with pytest.raises(ValueError):
        try:
            MC([m2, m1], {})
        finally:
            out.append("finally")

    assert out == [
        "m1 init",
        "m2 init",
        "m2 raise",
        "m1 teardown",
        "m1 cleanup",
        "finally",
    ]


@pytest.mark.parametrize("has_hookwrapper", [True, False])
def test_wrapper_stopiteration_passtrough(has_hookwrapper: bool) -> None:
    out = []

    @hookimpl(wrapper=True)
    def wrap():
        out.append("wrap")
        try:
            yield
        finally:
            out.append("wrap done")

    @hookimpl(wrapper=not has_hookwrapper, hookwrapper=has_hookwrapper)
    def wrap_path2():
        yield

    @hookimpl
    def stop():
        out.append("stop")
        raise StopIteration

    with pytest.raises(StopIteration):
        try:
            MC([stop, wrap, wrap_path2], {})
        finally:
            out.append("finally")

    assert out == ["wrap", "stop", "wrap done", "finally"]


def test_suppress_inner_wrapper_teardown_exc() -> None:
    out = []

    @hookimpl(wrapper=True)
    def m1():
        out.append("m1 init")
        result = yield
        out.append("m1 finish")
        return result

    @hookimpl(wrapper=True)
    def m2():
        out.append("m2 init")
        try:
            yield
            out.append("m2 unreachable")  # pragma: no cover
        except ValueError:
            out.append("m2 suppress")
            return 22

    @hookimpl(wrapper=True)
    def m3():
        out.append("m3 init")
        yield
        out.append("m3 raise")
        raise ValueError()

    assert MC([m3, m2, m1], {}) == 22
    assert out == [
        "m1 init",
        "m2 init",
        "m3 init",
        "m3 raise",
        "m2 suppress",
        "m1 finish",
    ]


# --- Optional work quota ----------------------------------------------------


def _make_counter(events: list[str], name: str, value: object = 1):
    """A tiny counting double for an ordinary hook implementation."""

    @hookimpl
    def impl():
        events.append(name)
        return value

    impl.__name__ = name
    return impl


def _make_wrapper(events: list[str], name: str):
    """A tiny counting double for a new-style wrapper hook implementation."""

    @hookimpl(wrapper=True)
    def wrap():
        events.append(f"{name} init")
        result = yield
        events.append(f"{name} finish")
        return result

    wrap.__name__ = name
    return wrap


def test_report_default_completed() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    result, report = MC_reported(methods[::-1], {})

    assert result == [1, 1, 1]
    assert events == ["m0", "m1", "m2"]
    assert report["work_done"] == 3
    assert report["wrapper_setups"] == 0
    assert report["teardowns_run"] == 0
    assert report["stop_reason"] is _StopReason.COMPLETED


def test_work_limit_stops_before_last_item() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    result, report = MC_reported(methods[::-1], {}, work_limit=2)

    # Only the quota's worth of implementations actually ran.
    assert events == ["m0", "m1"]
    assert result == [1, 1]
    assert report["work_done"] == 2
    assert report["stop_reason"] is _StopReason.WORK_LIMIT


def test_work_limit_equal_to_count_runs_every_item() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    result, report = MC_reported(methods[::-1], {}, work_limit=3)

    # The quota is only exhausted *after* the last item, so the call completes.
    assert events == ["m0", "m1", "m2"]
    assert result == [1, 1, 1]
    assert report["work_done"] == 3
    assert report["stop_reason"] is _StopReason.COMPLETED


def test_work_limit_larger_than_count_completes() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    _, report = MC_reported(methods[::-1], {}, work_limit=10)

    assert events == ["m0", "m1", "m2"]
    assert report["work_done"] == 3
    assert report["stop_reason"] is _StopReason.COMPLETED


def test_work_limit_zero_calls_no_impl_but_runs_teardowns() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(2)]
    wrapper = _make_wrapper(events, "w")

    result, report = MC_reported([*methods, wrapper], {}, work_limit=0)

    # Wrappers do not consume the quota: it was set up before the limit bit.
    assert events == ["w init", "w finish"]
    assert result == []
    assert report["work_done"] == 0
    assert report["wrapper_setups"] == 1
    assert report["teardowns_run"] == 1
    assert report["stop_reason"] is _StopReason.WORK_LIMIT


def test_firstresult_stops_on_first_non_none() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    result, report = MC_reported(methods[::-1], {}, firstresult=True)

    # The very first implementation returns non-None, so the call ends early.
    assert events == ["m0"]
    assert result == 1
    assert report["work_done"] == 1
    assert report["stop_reason"] is _StopReason.FIRSTRESULT


def test_firstresult_runs_to_last_item_when_results_are_none() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}", value=None) for i in range(3)]

    result, report = MC_reported(methods[::-1], {}, firstresult=True)

    # No non-None result ever short-circuits the loop; it reaches the last item.
    assert events == ["m0", "m1", "m2"]
    assert result is None
    assert report["work_done"] == 3
    assert report["stop_reason"] is _StopReason.COMPLETED


def test_firstresult_beats_work_limit() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]

    result, report = MC_reported(methods[::-1], {}, firstresult=True, work_limit=2)

    # The first result ends the call before the two-unit quota is exhausted.
    assert events == ["m0"]
    assert result == 1
    assert report["work_done"] == 1
    assert report["stop_reason"] is _StopReason.FIRSTRESULT


def test_wrappers_ignore_quota_but_their_teardowns_complete() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(3)]
    outer = _make_wrapper(events, "outer")
    inner = _make_wrapper(events, "inner")

    result, report = MC_reported([*methods, inner, outer], {}, work_limit=1)

    # Both wrappers are set up regardless of the quota; only one impl runs
    # (the last-registered one, as the multicall iterates in reverse), and
    # every started wrapper is fully torn down in reverse order.
    assert events == [
        "outer init",
        "inner init",
        "m2",
        "inner finish",
        "outer finish",
    ]
    assert result == [1]
    assert report["work_done"] == 1
    assert report["wrapper_setups"] == 2
    assert report["teardowns_run"] == 2
    assert report["stop_reason"] is _StopReason.WORK_LIMIT


def test_work_limit_teardowns_complete_on_exception() -> None:
    events: list[str] = []

    @hookimpl
    def boom():
        events.append("boom")
        raise ValueError("boom")

    @hookimpl(wrapper=True)
    def wrap():
        events.append("w init")
        try:
            result = yield
        finally:
            # Runs even though the wrapped implementation raised.
            events.append("w finish")
        return result  # pragma: no cover

    with pytest.raises(ValueError, match="boom"):
        MC_reported([boom, wrap], {}, work_limit=1)

    # The wrapper was started before the impl raised, so it is still torn down.
    assert events == ["w init", "boom", "w finish"]


def test_work_limit_is_per_call() -> None:
    events: list[str] = []
    methods = [_make_counter(events, f"m{i}") for i in range(2)]

    # Each multicall gets its own quota and counters.
    first_result, first_report = MC_reported(methods[::-1], {}, work_limit=1)
    second_result, second_report = MC_reported(methods[::-1], {}, work_limit=1)

    assert first_result == [1]
    assert second_result == [1]
    assert first_report["work_done"] == 1
    assert second_report["work_done"] == 1
    assert events == ["m0", "m0"]


def test_work_limit_old_style_hookwrapper_teardown_completes() -> None:
    events: list[str] = []

    @hookimpl(hookwrapper=True)
    def old_wrap():
        events.append("old init")
        yield
        events.append("old finish")

    methods = [_make_counter(events, f"m{i}") for i in range(2)]

    result, report = MC_reported([*methods, old_wrap], {}, work_limit=1)

    # Old-style hook wrappers do not consume the quota, and their teardown
    # still runs once the single allowed implementation has been called.
    assert events == ["old init", "m1", "old finish"]
    assert result == [1]
    assert report["work_done"] == 1
    assert report["wrapper_setups"] == 1
    assert report["teardowns_run"] == 1
    assert report["stop_reason"] is _StopReason.WORK_LIMIT
