"""
Helpers for deciding whether a task may be handed off to another process.

A *transferable* task is one whose callable can be named by a persistent
``module:qualname`` reference and whose reference resolves back to the very same
callable. Such tasks are safe to publish to a shared data store where another
scheduler process may pick them up. A *local-only* task is deliberately kept in
the registering scheduler's own plan and is never published to the shared store.
"""

from __future__ import annotations

from collections.abc import Callable

from . import _marshalling
from ._exceptions import SerializationError, TaskNotTransferableError


def callable_to_reference(func: Callable[..., object]) -> str | None:
    """
    Return the persistent reference for *func*, or ``None`` if there is none.

    This is a non-raising probe used while classifying a locally configured task.
    """
    try:
        return _marshalling.callable_to_ref(func)
    except SerializationError:
        return None


def resolve_reference(ref: str) -> Callable[..., object]:
    """
    Resolve *ref* back to a callable.

    :raises TaskNotTransferableError: if the reference cannot be resolved
    """
    try:
        func = _marshalling.callable_from_ref(ref)
    except Exception as exc:
        raise TaskNotTransferableError(
            ref, f"the approved reference {ref!r} could not be resolved ({exc})"
        ) from exc

    if not callable(func):
        raise TaskNotTransferableError(
            ref, f"the approved reference {ref!r} does not point to a callable"
        )

    return func


def _same_callable(
    expected: Callable[..., object], resolved: Callable[..., object]
) -> bool:
    if expected is resolved:
        return True

    # Bound classmethods are recreated on every lookup; compare their underlying
    # function identity instead. Everything else must be the same callable: matching
    # names alone would let a same-named substitute pass verification.
    expected_func = getattr(expected, "__func__", expected)
    resolved_func = getattr(resolved, "__func__", resolved)
    return expected_func is resolved_func


def verify_transferable_callable(
    func: Callable[..., object],
    *,
    task_id: str,
    registered_ref: str | None = None,
) -> str:
    """
    Verify that *func* may be published as a transferable task.

    The callable must:

    * have a persistent ``module:qualname`` reference,
    * match the already registered reference (if any), and
    * resolve back to the same callable, so a worker in another process would
      receive the intended action rather than a same-named local implementation.

    :return: the verified reference
    :raises TaskNotTransferableError: if any of the checks fail
    """
    ref = callable_to_reference(func)
    if ref is None:
        raise TaskNotTransferableError(
            task_id,
            "the local callable has no persistable reference (lambdas, nested "
            "functions, partials and instance methods cannot be transferred)",
        )

    if registered_ref is not None and registered_ref != ref:
        raise TaskNotTransferableError(
            task_id,
            f"the registered reference {registered_ref!r} does not match the local "
            f"callable reference {ref!r}; a same-named local implementation cannot "
            f"replace an approved task",
        )

    resolved = resolve_reference(ref)
    if not _same_callable(func, resolved):
        raise TaskNotTransferableError(
            task_id,
            f"the reference {ref!r} resolves to a different callable than the one "
            f"being registered; refusing to publish an action that workers would not "
            f"reproduce",
        )

    return ref


def verify_registered_reference(task_id: str, ref: str | None) -> str:
    """
    Verify an existing registered transferable reference.

    :return: the verified reference
    :raises TaskNotTransferableError: if the task has no resolvable reference
    """
    if not ref:
        raise TaskNotTransferableError(
            task_id, "the task has no persistent callable reference"
        )

    resolve_reference(ref)
    return ref


def callable_is_transferable(func: Callable[..., object]) -> bool:
    """Return ``True`` if *func* carries a persistent, resolvable reference."""
    ref = callable_to_reference(func)
    if ref is None:
        return False

    try:
        return _same_callable(func, resolve_reference(ref))
    except TaskNotTransferableError:
        return False


__all__ = [
    "callable_is_transferable",
    "callable_to_reference",
    "resolve_reference",
    "verify_registered_reference",
    "verify_transferable_callable",
]
