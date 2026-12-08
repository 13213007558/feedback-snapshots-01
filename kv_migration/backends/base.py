"""Backend protocol shared by the in-memory simulator and the NATS adapter."""

from __future__ import annotations

import inspect
from dataclasses import dataclass
from typing import AsyncIterator, Protocol, runtime_checkable


class RevisionConflict(Exception):
    """Native compare-and-swap rejection (expected revision mismatch)."""

    def __init__(self, key: str, expected_revision: int, actual_revision: int) -> None:
        self.key = key
        self.expected_revision = expected_revision
        self.actual_revision = actual_revision
        super().__init__(f"revision conflict on {key!r}: expected {expected_revision}, actual {actual_revision}")


class BackendUnavailable(Exception):
    """The domain cannot currently serve a request (disconnected/frozen)."""


@dataclass(frozen=True, slots=True)
class RawEntry:
    """One raw record as seen inside a single domain."""

    key: str
    value: bytes
    revision: int
    op: str  # "put" | "delete"
    epoch: int


@runtime_checkable
class Backend(Protocol):
    """The transport contract the migration client relies on.

    Implementations model an independent JetStream KV domain: revisions are
    local to the domain and restart from one, so two domains can hand out the
    same revision number for unrelated values.
    """

    epoch: int

    async def get(self, key: str) -> RawEntry | None:
        """Return the latest raw entry for a key, or None if absent."""

    async def put(self, key: str, value: bytes, *, expected_revision: int) -> RawEntry:
        """Write if and only if the key's current revision equals expected.

        ``expected_revision == 0`` means the key must not currently exist.
        Raises :class:`RevisionConflict` on mismatch, :class:`BackendUnavailable`
        when the domain cannot accept writes.
        """

    async def delete(self, key: str, *, expected_revision: int, tombstone: bytes) -> RawEntry:
        """Place a delete marker with the same compare-and-swap semantics.

        ``tombstone`` is the encoded envelope to store as the marker, so the
        logical version remains present and monotonic through deletion.
        """

    async def watch(self, *, resume_from_revision: int = 0) -> AsyncIterator[RawEntry]:
        """Return (or resolve to) an iterator of records after a resume token.

        Implementations may be either an async-generator function (calling it
        yields an async iterator directly) or a coroutine that returns an async
        iterator, because the NATS adapter must create/resume an ordered
        JetStream consumer before iteration. Use :func:`open_watch` to normalise
        the two forms. The iterator can be torn down mid-stream to model a
        watcher that breaks during cut-over and then re-established.
        """

    async def replay(self, *, after_revision: int) -> AsyncIterator[RawEntry]:
        """Finite replay of records with revision greater than ``after_revision``.

        Terminates once every record present at call time has been yielded; it
        does not block waiting for future writes. Used for bounded catch-up, as
        opposed to the long-lived :meth:`watch` used by mirroring watchers.
        """

    async def latest_revision(self) -> int:
        """Highest stream revision currently stored in the domain."""


async def open_watch(backend: Backend, *, resume_from_revision: int = 0) -> AsyncIterator[RawEntry]:
    """Normalise the two valid ``watch`` shapes into an async iterator."""
    result = backend.watch(resume_from_revision=resume_from_revision)
    if inspect.isasyncgen(result):
        return result
    return await result


async def open_replay(backend: Backend, *, after_revision: int) -> AsyncIterator[RawEntry]:
    """Normalise the two valid ``replay`` shapes into an async iterator."""
    result = backend.replay(after_revision=after_revision)
    if inspect.isasyncgen(result):
        return result
    return await result
