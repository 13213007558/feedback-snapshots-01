"""
Hook call execution (multicall) machinery.
"""

from __future__ import annotations

from collections.abc import Generator
from collections.abc import Mapping
from collections.abc import Sequence
from enum import Enum
from typing import cast
from typing import NoReturn
from typing import TYPE_CHECKING
from typing import TypeAlias
from typing import TypedDict
import warnings

from ._impl import HookImpl
from ._result import HookCallError
from ._result import Result
from ._warnings import PluggyTeardownRaisedWarning


# Need to distinguish between old- and new-style hook wrappers.
# Wrapping with a tuple is the fastest type-safe way I found to do it.
Teardown: TypeAlias = Generator[None, object, object]


class _StopReason(str, Enum):
    """Why a multicall stopped invoking non-wrapper hook implementations.

    Only used for the optional internal ``report`` of :func:`_multicall`;
    it is not part of the public API.
    """

    #: Every hook implementation was processed.
    COMPLETED = "completed"
    #: A ``firstresult`` hook produced a non-``None`` result.
    FIRSTRESULT = "firstresult"
    #: The optional work quota was exhausted.
    WORK_LIMIT = "work_limit"
    #: A hook implementation or wrapper setup raised.
    EXCEPTION = "exception"


class _MultiCallReport(TypedDict):
    """Internal bookkeeping filled in by :func:`_multicall` when a ``report``
    mapping is passed in.

    The counters count hook implementations for a single multicall: wrappers
    (including old-style hook wrappers) are kept separate from the ordinary
    implementations that consume the optional work quota.
    """

    #: Number of ordinary (non-wrapper) hook implementations actually called.
    work_done: int
    #: Number of wrapper/hookwrapper setups run (their pre-``yield`` blocks).
    wrapper_setups: int
    #: Number of wrapper/hookwrapper teardowns run (their post-``yield`` blocks).
    teardowns_run: int
    #: Why the call stopped invoking ordinary hook implementations.
    stop_reason: _StopReason


def run_old_style_hookwrapper(
    hook_impl: HookImpl,
    hook_name: str,
    args: Sequence[object],
    kwargs: Mapping[str, object] | None,
) -> Teardown:
    """
    backward compatibility wrapper to run a old style hookwrapper as a wrapper
    """
    if kwargs is None:
        res = hook_impl.function(*args)
    else:
        res = hook_impl.function(*args, **kwargs)
    if TYPE_CHECKING:
        teardown = cast(Teardown, res)
    else:
        teardown = res
    try:
        next(teardown)
    except StopIteration:
        _raise_wrapfail(teardown, "did not yield")
    try:
        res = yield
        result = Result(res, None)
    except BaseException as exc:
        result = Result(None, exc)
    try:
        teardown.send(result)
    except StopIteration:
        pass
    except BaseException as e:
        _warn_teardown_exception(hook_name, hook_impl, e)
        raise
    else:
        _raise_wrapfail(teardown, "has second yield")
    finally:
        teardown.close()
    return result.get_result()


def _raise_wrapfail(
    wrap_controller: Generator[None, object, object],
    msg: str,
) -> NoReturn:
    co = wrap_controller.gi_code  # type: ignore[attr-defined]
    raise RuntimeError(
        f"wrap_controller at {co.co_name!r} {co.co_filename}:{co.co_firstlineno} {msg}"
    )


def _warn_teardown_exception(
    hook_name: str, hook_impl: HookImpl, e: BaseException
) -> None:
    msg = (
        f"A plugin raised an exception during an old-style hookwrapper teardown.\n"
        f"Plugin: {hook_impl.plugin_name}, Hook: {hook_name}\n"
        f"{type(e).__name__}: {e}\n"
        f"For more information see https://pluggy.readthedocs.io/en/stable/api_reference.html#pluggy.PluggyTeardownRaisedWarning"
    )
    warnings.warn(PluggyTeardownRaisedWarning(msg), stacklevel=6)


def _multicall(
    hook_name: str,
    hook_impls: Sequence[HookImpl],
    caller_kwargs: Mapping[str, object],
    firstresult: bool,
    work_limit: int | None = None,
    report: _MultiCallReport | None = None,
) -> object | list[object]:
    """Execute a call into multiple python functions/methods and return the
    result(s).

    ``caller_kwargs`` comes from HookCaller.__call__().

    ``work_limit`` optionally caps how many ordinary (non-wrapper) hook
    implementations are invoked by this call. Wrappers and old-style hook
    wrappers do not consume the quota. When the quota is exhausted the call
    stops invoking further ordinary implementations, but every wrapper
    teardown that was already started still runs to completion. When it is
    ``None`` (the default) the call behaves exactly as without a quota.

    When ``report`` is given, it is populated with the counters and the stop
    reason of this single call. It is an internal, non-public mechanism.
    """
    __tracebackhide__ = True
    results: list[object] = []
    exception = None
    teardowns: list[Teardown] = []
    work_done = 0
    wrapper_setups = 0
    teardowns_run = 0
    stop_reason = _StopReason.COMPLETED
    try:  # run impl and wrapper setup functions in a loop
        for hook_impl in reversed(hook_impls):
            try:
                args = [caller_kwargs[argname] for argname in hook_impl.argnames]
                if hook_impl.kwargnames:
                    kwargs = {
                        argname: caller_kwargs[argname]
                        for argname in hook_impl.kwargnames
                        if argname in caller_kwargs
                    } or None
                else:
                    kwargs = None
            except KeyError as e:
                raise HookCallError(
                    f"hook call must provide argument {e.args[0]!r}"
                ) from e

            if hook_impl.hookwrapper:
                function_gen = run_old_style_hookwrapper(
                    hook_impl, hook_name, args, kwargs
                )

                next(function_gen)  # first yield
                teardowns.append(function_gen)
                wrapper_setups += 1

            elif hook_impl.wrapper:
                if kwargs is None:
                    res = hook_impl.function(*args)
                else:
                    res = hook_impl.function(*args, **kwargs)
                # If this cast is not valid, a type error is raised below,
                # which is the desired response.
                if TYPE_CHECKING:
                    function_gen = cast(Generator[None, object, object], res)
                else:
                    function_gen = res
                try:
                    next(function_gen)  # first yield
                except StopIteration:
                    _raise_wrapfail(function_gen, "did not yield")
                teardowns.append(function_gen)
                wrapper_setups += 1
            else:
                # Ordinary implementations are the only ones that consume the
                # optional work quota. Wrappers surrounding them were already
                # set up and must still be torn down below.
                if work_limit is not None and work_done >= work_limit:
                    stop_reason = _StopReason.WORK_LIMIT
                    break
                if kwargs is None:
                    res = hook_impl.function(*args)
                else:
                    res = hook_impl.function(*args, **kwargs)
                work_done += 1
                if res is not None:
                    results.append(res)
                    if firstresult:  # halt further impl calls
                        stop_reason = _StopReason.FIRSTRESULT
                        break
    except BaseException as exc:
        exception = exc
        stop_reason = _StopReason.EXCEPTION
    finally:
        if firstresult:  # first result hooks return a single value
            result = results[0] if results else None
        else:
            result = results

        # run all wrapper post-yield blocks
        for teardown in reversed(teardowns):
            teardowns_run += 1
            try:
                if exception is not None:
                    try:
                        teardown.throw(exception)
                    except RuntimeError as re:
                        # StopIteration from generator causes RuntimeError
                        # even for coroutine usage - see #544
                        if (
                            isinstance(exception, StopIteration)
                            and re.__cause__ is exception
                        ):
                            teardown.close()
                            continue
                        else:
                            raise
                else:
                    teardown.send(result)
                # Following is unreachable for a well behaved hook wrapper.
                # Try to force finalizers otherwise postponed till GC action.
                # Note: close() may raise if generator handles GeneratorExit.
                teardown.close()
            except StopIteration as si:
                result = si.value
                exception = None
                continue
            except BaseException as e:
                exception = e
                continue
            _raise_wrapfail(teardown, "has second yield")

        if report is not None:
            report["work_done"] = work_done
            report["wrapper_setups"] = wrapper_setups
            report["teardowns_run"] = teardowns_run
            report["stop_reason"] = stop_reason

    if exception is not None:
        raise exception
    else:
        return result
