from __future__ import annotations

import contextlib
import contextvars
import sys
import weakref
from math import inf
from types import AsyncGeneratorType
from typing import TYPE_CHECKING, NoReturn, TypedDict

import pytest

import trio

from ... import _core
from .tutil import gc_collect_harder, restore_unraisablehook

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Callable

# Sentinel recorded when an async generator's cleanup cannot see the owner
# ContextVar. Reclamation under trio.run() runs in a fresh context, while an
# explicit aclose() re-enters the generator's own captured context.
_MISSING_CONTEXT = "<contextvar not visible>"


class _CleanupObservation(TypedDict):
    label: str
    context: str
    deadline: float
    task: str


def test_asyncgen_basics() -> None:
    collected = []

    async def example(cause: str) -> AsyncGenerator[int, None]:
        try:
            with contextlib.suppress(GeneratorExit):
                # we *want* to test what happens to delayed `await`
                yield 42  # noqa: ASYNC119
            await _core.checkpoint()
        except _core.Cancelled:
            assert "exhausted" not in cause
            task_name = _core.current_task().name
            assert cause in task_name or task_name == "<init>"
            assert _core.current_effective_deadline() == -inf
            with pytest.raises(_core.Cancelled):
                await _core.checkpoint()
            collected.append(cause)
        else:
            assert "async_main" in _core.current_task().name
            assert "exhausted" in cause
            assert _core.current_effective_deadline() == inf
            await _core.checkpoint()
            collected.append(cause)

    saved = []

    async def async_main() -> None:
        # GC'ed before exhausted
        with pytest.warns(  # noqa: PT031
            ResourceWarning,
            match="Async generator.*collected before.*exhausted",
        ):
            assert await example("abandoned").asend(None) == 42
            gc_collect_harder()
        await _core.wait_all_tasks_blocked()
        assert collected.pop() == "abandoned"

        aiter_ = example("exhausted 1")
        try:
            assert await aiter_.asend(None) == 42
        finally:
            await aiter_.aclose()
        assert collected.pop() == "exhausted 1"

        # Also fine if you exhaust it at point of use
        async for val in example("exhausted 2"):
            assert val == 42
        assert collected.pop() == "exhausted 2"

        gc_collect_harder()

        # No problems saving the geniter when using either of these patterns
        aiter_ = example("exhausted 3")
        try:
            saved.append(aiter_)
            assert await aiter_.asend(None) == 42
        finally:
            await aiter_.aclose()
        assert collected.pop() == "exhausted 3"

        # Also fine if you exhaust it at point of use
        saved.append(example("exhausted 4"))
        async for val in saved[-1]:
            assert val == 42
        assert collected.pop() == "exhausted 4"

        # Leave one referenced-but-unexhausted and make sure it gets cleaned up
        saved.append(example("outlived run"))
        assert await saved[-1].asend(None) == 42
        assert collected == []

    _core.run(async_main)
    assert collected.pop() == "outlived run"
    for agen in saved:
        assert isinstance(agen, AsyncGeneratorType)
        assert agen.ag_frame is None  # all should now be exhausted


async def test_asyncgen_throws_during_finalization(
    caplog: pytest.LogCaptureFixture,
) -> None:
    record = []

    async def agen() -> AsyncGenerator[int, None]:
        try:
            yield 1
        finally:
            await _core.cancel_shielded_checkpoint()
            record.append("crashing")
            raise ValueError("oops")

    with restore_unraisablehook():
        await agen().asend(None)
        gc_collect_harder()
    await _core.wait_all_tasks_blocked()
    assert record == ["crashing"]
    # Following type ignore is because typing for LogCaptureFixture is wrong
    exc_type, exc_value, _exc_traceback = caplog.records[0].exc_info  # type: ignore[misc]
    assert exc_type is ValueError
    assert str(exc_value) == "oops"
    assert "during finalization of async generator" in caplog.records[0].message


def test_firstiter_after_closing() -> None:
    saved = []
    record = []

    async def funky_agen() -> AsyncGenerator[int, None]:
        try:
            yield 1
        except GeneratorExit:
            record.append("cleanup 1")
            raise
        try:
            yield 2
        finally:
            record.append("cleanup 2")
            await funky_agen().asend(None)

    async def async_main() -> None:
        aiter_ = funky_agen()
        saved.append(aiter_)
        assert await aiter_.asend(None) == 1
        assert await aiter_.asend(None) == 2

    _core.run(async_main)
    assert record == ["cleanup 2", "cleanup 1"]


def test_interdependent_asyncgen_cleanup_order() -> None:
    saved: list[AsyncGenerator[int, None]] = []
    record: list[int | str] = []

    async def innermost() -> AsyncGenerator[int, None]:
        try:
            yield 1
        finally:
            await _core.cancel_shielded_checkpoint()
            record.append("innermost")

    async def agen(
        label: int,
        inner: AsyncGenerator[int, None],
    ) -> AsyncGenerator[int, None]:
        try:
            yield await inner.asend(None)
        finally:
            # Either `inner` has already been cleaned up, or
            # we're about to exhaust it. Either way, we wind
            # up with `record` containing the labels in
            # innermost-to-outermost order.
            with pytest.raises(StopAsyncIteration):
                await inner.asend(None)
            record.append(label)

    async def async_main() -> None:
        # This makes a chain of 101 interdependent asyncgens:
        # agen(99)'s cleanup will iterate agen(98)'s will iterate
        # ... agen(0)'s will iterate innermost()'s
        ag_chain = innermost()
        for idx in range(100):
            ag_chain = agen(idx, ag_chain)
        saved.append(ag_chain)
        assert await ag_chain.asend(None) == 1
        assert record == []

    _core.run(async_main)
    assert record == ["innermost", *range(100)]


@restore_unraisablehook()
def test_last_minute_gc_edge_case() -> None:
    saved: list[AsyncGenerator[int, None]] = []
    record = []
    needs_retry = True

    async def agen() -> AsyncGenerator[int, None]:
        try:
            yield 1
        finally:
            record.append("cleaned up")

    def collect_at_opportune_moment(token: _core._entry_queue.TrioToken) -> None:
        runner = _core._run.GLOBAL_RUN_CONTEXT.runner
        assert runner.system_nursery is not None
        if runner.system_nursery._closed and isinstance(
            runner.asyncgens.alive,
            weakref.WeakSet,
        ):
            saved.clear()
            record.append("final collection")
            gc_collect_harder()
            record.append("done")
        else:
            try:
                token.run_sync_soon(collect_at_opportune_moment, token)
            except _core.RunFinishedError:  # pragma: no cover
                nonlocal needs_retry
                needs_retry = True

    async def async_main() -> None:
        token = _core.current_trio_token()
        token.run_sync_soon(collect_at_opportune_moment, token)
        saved.append(agen())
        await saved[-1].asend(None)

    ATTEMPT_AMOUNT = 50

    # Actually running into the edge case requires that the run_sync_soon task
    # execute in between the system nursery's closure and the strong-ification
    # of runner.asyncgens. There's about a 25% chance that it doesn't
    # (if the run_sync_soon task runs before init on one tick and after init
    # on the next tick); if we try enough times, we can make the chance of
    # failure as small as we want.
    for _ in range(ATTEMPT_AMOUNT):
        needs_retry = False
        record.clear()
        saved.clear()
        _core.run(async_main)
        if needs_retry:  # pragma: no cover
            assert record == ["cleaned up"]
        else:
            assert record == ["final collection", "done", "cleaned up"]
            break
    else:  # pragma: no cover
        pytest.fail(
            "Didn't manage to hit the trailing_finalizer_asyncgens case "
            f"despite trying {ATTEMPT_AMOUNT} times",
        )


async def step_outside_async_context(aiter_: AsyncGenerator[int, None]) -> None:
    # abort_fns run outside of task context, at least if they're
    # triggered by a deadline expiry rather than a direct
    # cancellation.  Thus, an asyncgen first iterated inside one
    # will appear non-Trio, and since no other hooks were installed,
    # will use the last-ditch fallback handling (that tries to mimic
    # CPython's behavior with no hooks).
    #
    # NB: the strangeness with aiter being an attribute of abort_fn is
    # to make it as easy as possible to ensure we don't hang onto a
    # reference to aiter inside the guts of the run loop.
    def abort_fn(_: _core.RaiseCancelT) -> _core.Abort:
        with pytest.raises(StopIteration, match="42"):
            abort_fn.aiter.asend(None).send(None)  # type: ignore[attr-defined]  # Callables don't have attribute "aiter"
        del abort_fn.aiter  # type: ignore[attr-defined]
        return _core.Abort.SUCCEEDED

    abort_fn.aiter = aiter_  # type: ignore[attr-defined]

    async with _core.open_nursery() as nursery:
        nursery.start_soon(_core.wait_task_rescheduled, abort_fn)
        await _core.wait_all_tasks_blocked()
        nursery.cancel_scope.deadline = _core.current_time()


async def test_fallback_when_no_hook_claims_it(
    capsys: pytest.CaptureFixture[str],
) -> None:
    async def well_behaved() -> AsyncGenerator[int, None]:
        yield 42

    # these noqas are because we *want* to test delayed yield/await!
    async def yields_after_yield() -> AsyncGenerator[int, None]:
        with pytest.raises(GeneratorExit):
            yield 42  # noqa: ASYNC119
        yield 100

    async def awaits_after_yield() -> AsyncGenerator[int, None]:
        with pytest.raises(GeneratorExit):
            yield 42  # noqa: ASYNC119
        await _core.cancel_shielded_checkpoint()

    with restore_unraisablehook():
        await step_outside_async_context(well_behaved())
        gc_collect_harder()
        assert capsys.readouterr().err == ""

        await step_outside_async_context(yields_after_yield())
        gc_collect_harder()
        assert "ignored GeneratorExit" in capsys.readouterr().err

        await step_outside_async_context(awaits_after_yield())
        gc_collect_harder()
        assert "awaited something during finalization" in capsys.readouterr().err


def test_delegation_to_existing_hooks() -> None:
    record = []

    def my_firstiter(agen: AsyncGenerator[object, NoReturn]) -> None:
        assert isinstance(agen, AsyncGeneratorType)
        assert agen.ag_frame is not None
        record.append("firstiter " + agen.ag_frame.f_locals["arg"])

    def my_finalizer(agen: AsyncGenerator[object, NoReturn]) -> None:
        assert isinstance(agen, AsyncGeneratorType)
        assert agen.ag_frame is not None
        record.append("finalizer " + agen.ag_frame.f_locals["arg"])

    async def example(arg: str) -> AsyncGenerator[int, None]:
        try:
            yield 42
        finally:
            with pytest.raises(_core.Cancelled):
                await _core.checkpoint()
            record.append("trio collected " + arg)

    async def async_main() -> None:
        await step_outside_async_context(example("theirs"))
        assert await example("ours").asend(None) == 42
        gc_collect_harder()
        assert record == ["firstiter theirs", "finalizer theirs"]
        record[:] = []
        await _core.wait_all_tasks_blocked()
        assert record == ["trio collected ours"]

    with restore_unraisablehook():
        old_hooks = sys.get_asyncgen_hooks()
        sys.set_asyncgen_hooks(my_firstiter, my_finalizer)
        try:
            _core.run(async_main)
        finally:
            assert sys.get_asyncgen_hooks() == (my_firstiter, my_finalizer)
            sys.set_asyncgen_hooks(*old_hooks)


def _make_tracked_resource(
    owner_var: contextvars.ContextVar[str],
    observations: list[_CleanupObservation],
    cleanups: list[str],
    fail: bool = False,
) -> Callable[[str], AsyncGenerator[str, None]]:
    async def tracked_resource(label: str) -> AsyncGenerator[str, None]:
        # The value is stored on the generator's own captured context, so an
        # explicit aclose() sees it but trio.run() reclamation (a fresh
        # context) does not.
        owner_var.set(f"ctx-{label}")
        try:
            yield f"item-{label}"  # noqa: ASYNC119
        finally:
            observations.append(
                {
                    "label": label,
                    "context": owner_var.get(_MISSING_CONTEXT),
                    "deadline": _core.current_effective_deadline(),
                    "task": _core.current_task().name,
                },
            )
            cleanups.append(label)
            if fail:
                # The surrounding scope is cancelled during run-end
                # finalization; shielding keeps the expected error from being
                # masked by a Cancelled raised at the checkpoint.
                with _core.CancelScope(shield=True):
                    await _core.checkpoint()
                    raise RuntimeError(f"expected failure while cleaning {label}")

    return tracked_resource


def test_explicit_aclose_reclaims_in_generator_context_and_task() -> None:
    # First reclamation entry point: a consumer takes the first item in one
    # task, then explicitly closes the generator. Controlled events make the
    # producer create it, the consumer consume and close it, and the producer
    # give up its reference only after cleanup has happened.
    owner_var: contextvars.ContextVar[str] = contextvars.ContextVar(
        "explicit_owner",
        default=_MISSING_CONTEXT,
    )
    observations: list[_CleanupObservation] = []
    cleanups: list[str] = []
    tracked_resource = _make_tracked_resource(owner_var, observations, cleanups)
    holder: dict[str, AsyncGenerator[str, None]] = {}
    created = trio.Event()
    closed = trio.Event()

    async def producer() -> None:
        owner_var.set("producer-context")
        holder["agen"] = tracked_resource("explicit")
        created.set()
        # Hold the only strong reference until the consumer is done with it.
        await closed.wait()
        del holder["agen"]

    async def consumer() -> None:
        await created.wait()
        agen = holder["agen"]
        assert await agen.asend(None) == "item-explicit"
        # The nursery can exit without the generator being cleaned up, so do
        # not treat scope exit as proof that the resource was returned.
        assert cleanups == []
        await agen.aclose()
        assert cleanups == ["explicit"]
        assert isinstance(agen, AsyncGeneratorType)
        assert agen.ag_frame is None
        closed.set()

    async def async_main() -> None:
        async with _core.open_nursery() as nursery:
            nursery.start_soon(producer)
            nursery.start_soon(consumer)

    _core.run(async_main)

    # Concrete proof of reclamation, rather than inference from nursery exit.
    assert cleanups == ["explicit"]
    (observation,) = observations
    # Explicit aclose() resumes the generator inside its own captured context.
    assert observation["context"] == "ctx-explicit"
    # No cancellation is in effect, and the consumer task owns the cleanup.
    assert observation["deadline"] == inf
    assert "consumer" in observation["task"]

    # A subsequent, unrelated run must still work and see a fresh context,
    # showing the previous run left no dangling generator or context state.
    async def later_run() -> None:
        assert owner_var.get() == _MISSING_CONTEXT
        await _core.checkpoint()

    _core.run(later_run)


def test_run_end_finalization_reclaims_all_abandoned_generators() -> None:
    # Second reclamation entry point: tasks create and consume the first item
    # from generators they then abandon. Nursery exit must not be treated as
    # cleanup; trio.run() reclaims both once the run ends.
    owner_var: contextvars.ContextVar[str] = contextvars.ContextVar(
        "abandoned_owner",
        default=_MISSING_CONTEXT,
    )
    observations: list[_CleanupObservation] = []
    cleanups: list[str] = []
    tracked_resource = _make_tracked_resource(owner_var, observations, cleanups)
    abandoned: list[AsyncGenerator[str, None]] = []

    async def use_then_abandon(label: str) -> None:
        agen = tracked_resource(label)
        abandoned.append(agen)
        assert await agen.asend(None) == f"item-{label}"

    async def async_main() -> None:
        async with _core.open_nursery() as nursery:
            nursery.start_soon(use_then_abandon, "abandoned-a")
            nursery.start_soon(use_then_abandon, "abandoned-b")
        # Both tasks are gone but neither generator has been closed yet.
        assert cleanups == []

    _core.run(async_main)

    # Finalization order across the retained set is arbitrary, so compare as a
    # set while requiring every resource to be returned exactly once.
    assert sorted(cleanups) == ["abandoned-a", "abandoned-b"]
    assert sorted(ob["label"] for ob in observations) == [
        "abandoned-a",
        "abandoned-b",
    ]
    for observation in observations:
        # Run-end reclamation uses a fresh context that cannot see the
        # generator's ContextVar value.
        assert observation["context"] == _MISSING_CONTEXT
        # It runs under a cancelled, shielded scope on the init task.
        assert observation["deadline"] == -inf
        assert observation["task"] == "<init>"
    assert all(
        isinstance(agen, AsyncGeneratorType) and agen.ag_frame is None
        for agen in abandoned
    )

    # A fresh run after reclamation must behave normally.
    async def later_run() -> None:
        assert owner_var.get() == _MISSING_CONTEXT
        await _core.checkpoint()

    _core.run(later_run)


def test_failing_finalizer_does_not_skip_other_generators(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # One generator's cleanup reports an expected error inside a shielded
    # section. Run-end reclamation must swallow it and still close the other
    # generator, instead of letting one failure suppress the other cleanup.
    owner_var: contextvars.ContextVar[str] = contextvars.ContextVar(
        "failing_owner",
        default=_MISSING_CONTEXT,
    )
    observations: list[_CleanupObservation] = []
    cleanups: list[str] = []
    good = _make_tracked_resource(owner_var, observations, cleanups)
    bad = _make_tracked_resource(
        owner_var,
        observations,
        cleanups,
        fail=True,
    )
    held: list[AsyncGenerator[str, None]] = []

    async def async_main() -> None:
        good_gen = good("good")
        bad_gen = bad("bad")
        held.extend((good_gen, bad_gen))
        assert await good_gen.asend(None) == "item-good"
        assert await bad_gen.asend(None) == "item-bad"

    _core.run(async_main)

    # Both resources are returned even though one finalizer raised.
    assert sorted(cleanups) == ["bad", "good"]
    assert sorted(ob["label"] for ob in observations) == ["bad", "good"]
    assert all(
        isinstance(agen, AsyncGeneratorType) and agen.ag_frame is None for agen in held
    )
    for observation in observations:
        assert observation["context"] == _MISSING_CONTEXT
        assert observation["deadline"] == -inf
        assert observation["task"] == "<init>"

    # The expected error is reported rather than silently dropped.
    finalization_records = [
        record
        for record in caplog.records
        if record.name == _core._asyncgens.ASYNCGEN_LOGGER.name
    ]
    assert len(finalization_records) == 1
    assert finalization_records[0].exc_info is not None
    exc_type, exc_value, _traceback = finalization_records[0].exc_info
    assert exc_type is RuntimeError
    assert str(exc_value) == "expected failure while cleaning bad"

    # The run remains usable after a failed finalization.
    async def later_run() -> None:
        await _core.checkpoint()

    _core.run(later_run)
