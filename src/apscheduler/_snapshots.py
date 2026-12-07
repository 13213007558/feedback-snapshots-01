from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from typing import Any

import attrs

from ._exceptions import ArgumentSnapshotError


def deep_snapshot(value: Any, *, owner: str | None = None) -> Any:
    """
    Return a fully independent deep copy of *value*.

    The returned object and every nested mutable slot (containers, user-defined
    objects with mutable state, ...) are copied, so later mutations made to either
    the original value or the snapshot cannot leak between the two.

    :param value: the value to snapshot
    :param owner: optional human readable description of where the value came from,
        used in the error message if the value cannot be copied
    :raises ArgumentSnapshotError: if the value cannot be deep-copied
    """
    try:
        return copy.deepcopy(value)
    except Exception as exc:
        target = f" for {owner}" if owner else ""
        raise ArgumentSnapshotError(
            f"Could not create an isolated argument snapshot{target}: "
            f"{type(exc).__name__}: {exc}"
        ) from exc


def snapshot_arguments(
    args: Iterable[Any] | None,
    kwargs: Mapping[str, Any] | None,
) -> tuple[tuple[Any, ...], dict[str, Any]]:
    """
    Create independent deep copies of the positional and keyword arguments of a job.

    This is the snapshot boundary used when an explicitly opt-in
    ``snapshot_arguments`` registration is normalized. Each nested value is copied
    separately so that the caller's reusable configuration object can be mutated
    after registration without affecting the registered job, and so that deliveries
    derived from the same registration do not share mutable slots.

    :param args: positional arguments to copy
    :param kwargs: keyword arguments to copy
    :return: a ``(args, kwargs)`` pair containing only deep copies
    :raises ArgumentSnapshotError: if any argument cannot be deep-copied
    """
    snapshot_args = tuple(
        deep_snapshot(argument, owner=f"positional argument #{index}")
        for index, argument in enumerate(args or ())
    )
    snapshot_kwargs = {
        key: deep_snapshot(value, owner=f"keyword argument {key!r}")
        for key, value in (kwargs or {}).items()
    }
    return snapshot_args, snapshot_kwargs


def snapshot_job_arguments(job: Any) -> Any:
    """
    Return a copy of *job* whose ``args`` and ``kwargs`` are independent snapshots.

    All other job fields (including ``id`` and lease metadata) are carried over with
    :func:`attrs.evolve`; only the argument containers and their nested values are
    duplicated. This gives each execution its own private delivery generation without
    changing the identity of the job managed by the data store.
    """
    snapshot_args, snapshot_kwargs = snapshot_arguments(job.args, job.kwargs)
    return attrs.evolve(job, args=snapshot_args, kwargs=snapshot_kwargs)
