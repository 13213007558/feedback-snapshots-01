# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Atomic, time-limited backup handoff built on top of :meth:`Connection.backup`.

The reviewer needs a local copy that is only *published* once the whole
database has been copied and the request is still authorized.  A plain
``sqlite3`` backup writes straight into the destination, so an interrupted or
revoked run leaves a partial file behind.  This module instead copies into a
private staging database and only atomically replaces the published copy once
the copy is provably complete and still approved.

Three distinct moments are tracked so callers can tell them apart:

* **page progress** -- the ``progress`` callback fires after each page group,
  including after the very first page, while nothing is published yet;
* **copy complete** -- every page has been copied into the *staging* database,
  which still has no name the caller can rely on;
* **deliverable** -- staging was atomically renamed onto the destination and
  the returned :class:`BackupResult` reports :data:`BackupState.DELIVERED`.
"""

import asyncio
import enum
import os
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Optional, Union

from .core import Connection

__all__ = [
    "BackupError",
    "BackupRevokedError",
    "BackupApproval",
    "BackupState",
    "BackupResult",
    "StagingKind",
    "publish_backup",
]

ProgressCallback = Callable[[int, int, int], None]


class BackupError(sqlite3.Error):
    """Base class for errors raised while publishing a backup."""


class BackupRevokedError(BackupError):
    """Raised when authorization is withdrawn before the copy is delivered."""


class BackupState(enum.Enum):
    """Lifecycle of a backup handoff.

    A returned :class:`BackupResult` only ever reports :data:`DELIVERED`: a
    revoked or cancelled run raises and never produces a result, so the caller
    cannot mistake an unfinished staging copy for a published one.
    """

    DELIVERED = "delivered"


class StagingKind(enum.Enum):
    """Which kind of connection drives the staging database."""

    SQLITE = "sqlite"
    AIOSQLITE = "aiosqlite"


@dataclass
class BackupApproval:
    """
    A revokable, time-limited grant to publish a backup.

    The grant starts valid and can be withdrawn at any moment with
    :meth:`revoke`, for example when a reviewer's access window expires.  The
    backup checkpoint consults :meth:`granted` after every page group, so a
    withdrawal that lands while pages are still being copied aborts the run
    before anything is published.
    """

    reason: str = "authorization withdrawn"
    _revoked: asyncio.Event = field(default_factory=asyncio.Event, init=False)

    def revoke(self) -> None:
        """Withdraw the grant; subsequent checkpoints abort the backup."""
        self._revoked.set()

    @property
    def revoked(self) -> bool:
        return self._revoked.is_set()

    def granted(self) -> bool:
        """Return whether publication is still authorized."""
        return not self._revoked.is_set()


@dataclass
class BackupResult:
    """
    Public outcome of a backup handoff.

    ``pages`` counts the progress checkpoints observed (page progress),
    ``complete`` records whether every page reached the staging database, and
    ``state``/``destination`` describe what (if anything) was delivered.
    """

    state: BackupState
    destination: Optional[Path]
    pages: int = 0
    complete: bool = False

    @property
    def delivered(self) -> bool:
        """True only when a new copy was actually published."""
        return self.state is BackupState.DELIVERED and (
            self.destination is not None
        )


def _cancellation_pending(task: Optional[asyncio.Task]) -> bool:
    """
    Detect a cancellation requested against ``task`` without awaiting it.

    ``Task.cancelling`` only exists on Python 3.11+, so fall back to the
    cancelled flag on older interpreters.
    """
    if task is None:
        return False
    cancelling = getattr(task, "cancelling", None)
    if cancelling is not None:
        # Python 3.11+: number of pending cancellation requests.
        return cancelling() > 0
    return task.cancelled()


async def publish_backup(
    source: Connection,
    destination: Union[str, Path],
    approval: BackupApproval,
    *,
    pages: int = 0,
    progress: Optional[ProgressCallback] = None,
    name: str = "main",
    sleep: float = 0.25,
    staging: StagingKind = StagingKind.AIOSQLITE,
    cancel_event: Optional[asyncio.Event] = None,
) -> BackupResult:
    """
    Copy ``source`` into a private staging database, then atomically publish it.

    The destination is never touched until the copy is both complete and still
    approved: staging lives in a temporary file in the same directory and is
    ``os.replace``-d onto ``destination`` as the single publishing step.  On
    cancellation, withdrawal or failure the staging file is removed and any
    previously published copy at ``destination`` is left untouched, while the
    source database remains usable throughout.

    Cancellation is observed at the per-page checkpoints from either direction:
    a caller-owned ``cancel_event`` that gets set, or the awaiting task being
    cancelled.  Either way :class:`asyncio.CancelledError` is raised before the
    new copy is published; :class:`BackupRevokedError` is raised when
    ``approval`` is withdrawn before delivery.
    """
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    task = asyncio.current_task()
    checkpoints = 0

    staging_file = NamedTemporaryFile(
        prefix=f".{destination.name}.",
        suffix=".part",
        dir=destination.parent,
        delete=False,
    )
    staging_path = Path(staging_file.name)
    staging_file.close()

    async def cleanup() -> None:
        try:
            os.unlink(staging_path)
        except FileNotFoundError:
            pass

    def checkpoint(remaining: int, page_count: int, total: int) -> None:
        nonlocal checkpoints
        checkpoints += 1
        if progress is not None:
            progress(remaining, page_count, total)
        if not approval.granted():
            raise BackupRevokedError(approval.reason)
        if (cancel_event is not None and cancel_event.is_set()) or (
            _cancellation_pending(task)
        ):
            raise asyncio.CancelledError()

    try:
        if staging is StagingKind.SQLITE:
            target = sqlite3.connect(staging_path)
            try:
                await source.backup(
                    target,
                    pages=pages,
                    progress=checkpoint,
                    name=name,
                    sleep=sleep,
                )
            finally:
                target.close()
        else:
            async with Connection(
                lambda: sqlite3.connect(staging_path), source._iter_chunk_size
            ) as target:
                await source.backup(
                    target,
                    pages=pages,
                    progress=checkpoint,
                    name=name,
                    sleep=sleep,
                )
    except BaseException:
        await cleanup()
        raise

    if not approval.granted():
        await cleanup()
        raise BackupRevokedError(approval.reason)
    if (cancel_event is not None and cancel_event.is_set()) or (
        _cancellation_pending(task)
    ):
        await cleanup()
        raise asyncio.CancelledError()

    os.replace(staging_path, destination)

    return BackupResult(
        state=BackupState.DELIVERED,
        destination=destination,
        pages=checkpoints,
        complete=True,
    )
