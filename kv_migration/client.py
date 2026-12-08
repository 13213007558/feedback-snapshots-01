"""Domain-aware compare-and-swap KV client.

``MigrationKV`` sits on top of a primary (old) and a secondary (new) backend.
The application always conditions writes on a *logical version* obtained from a
prior read, never on a raw NATS revision. Logical versions are stored inside the
envelope and advance globally per key, so they stay meaningful even though each
domain keeps its own independent revision sequence.

Two failure modes are kept rigorously separate:

* :class:`LogicalConflictError` - the data changed; expected logical version no
  longer matches. Caller re-reads and retries.
* :class:`CutoverError` - the domain topology blocked the op (frozen domain,
  unavailable during switch). Caller re-resolves the active domain and retries;
  no data merge is implied.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from kv_migration.backends.base import (
    Backend,
    BackendUnavailable,
    RawEntry,
    RevisionConflict,
    open_replay,
)
from kv_migration.envelope import (
    OP_DELETE,
    OP_PUT,
    Envelope,
    decode_envelope,
    encode_envelope,
)
from kv_migration.errors import (
    CutoverError,
    EnvelopeDecodeError,
    LogicalConflictError,
)


@dataclass(frozen=True, slots=True)
class ObservedState:
    """The caller's view of one key, used as the fencing token for writes."""

    key: str
    envelope: Envelope | None
    # Native revision inside whichever domain produced ``envelope``. Kept so the
    # client can issue the transport-level expected-revision check.
    native_revision: int

    @property
    def version(self) -> int:
        """Logical version to present on the next conditional write."""
        return 0 if self.envelope is None else self.envelope.version

    @property
    def exists(self) -> bool:
        return self.envelope is not None and not self.envelope.is_tombstone


@dataclass(slots=True)
class WriteResult:
    """Outcome of an accepted mutation."""

    key: str
    version: int
    epoch: int
    native_revision: int
    op: str


@dataclass(slots=True)
class MigrationKV:
    """Compare-and-swap KV client that can migrate between two domains."""

    old: Backend
    new: Backend
    # Epoch that currently owns writes. ``None`` means the cut-over barrier is
    # active (no domain accepts writes until the switch completes).
    active_epoch: int | None = 0
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _epochs: dict[int, Backend] = field(init=False, default_factory=dict)
    _active_backend: Backend | None = field(init=False, default=None)

    def __post_init__(self) -> None:
        self._epochs = {self.old.epoch: self.old, self.new.epoch: self.new}
        if self.active_epoch is None:
            self._active_backend = None
        else:
            self._active_backend = self._epochs[self.active_epoch]

    # --- topology control -------------------------------------------------

    def activate(self, epoch: int | None) -> None:
        """Point writes at an epoch, or ``None`` to enter the freeze barrier."""
        if epoch is None:
            self.active_epoch = None
            self._active_backend = None
            return
        if epoch not in self._epochs:
            raise CutoverError(f"unknown epoch {epoch}")
        self.active_epoch = epoch
        self._active_backend = self._epochs[epoch]

    def _require_active(self) -> Backend:
        if self._active_backend is None:
            raise CutoverError("cut-over barrier active: no domain is accepting writes")
        return self._active_backend

    # --- reads ------------------------------------------------------------

    @staticmethod
    def _to_observed(key: str, raw: RawEntry | None) -> ObservedState:
        if raw is None:
            return ObservedState(key=key, envelope=None, native_revision=0)
        return ObservedState(
            key=key,
            envelope=decode_envelope(raw.value),
            native_revision=raw.revision,
        )

    async def read(self, key: str) -> ObservedState:
        """Read from the active domain, falling back across the boundary.

        During/after cut-over a key may only exist (or be newest) in one domain.
        Reads try the active domain first and then the other, returning the
        record with the highest logical version.
        """
        candidates: list[Backend] = []
        if self._active_backend is not None:
            candidates.append(self._active_backend)
        for backend in self._epochs.values():
            if backend not in candidates:
                candidates.append(backend)

        observed: list[ObservedState] = []
        last_unavailable: BackendUnavailable | None = None
        for backend in candidates:
            try:
                raw = await backend.get(key)
            except BackendUnavailable as exc:
                last_unavailable = exc
                continue
            observed.append(self._to_observed(key, raw))

        if not observed:
            raise CutoverError(f"no reachable domain for read of {key!r}: {last_unavailable}")

        observed.sort(key=lambda state: state.version)
        return observed[-1]

    # --- writes -----------------------------------------------------------

    async def _cas(
        self,
        backend: Backend,
        key: str,
        envelope: Envelope,
        expected_native_revision: int,
        *,
        delete: bool,
    ) -> WriteResult:
        raw_value = encode_envelope(envelope)
        try:
            if delete:
                entry = await backend.delete(key, expected_revision=expected_native_revision, tombstone=raw_value)
            else:
                entry = await backend.put(key, raw_value, expected_revision=expected_native_revision)
        except RevisionConflict as exc:
            # Native revision moved. Translate to a *logical* conflict and
            # report the current logical version so callers can retry cleanly.
            current = await self._safe_read(backend, key)
            actual_version = current.version
            raise LogicalConflictError(
                key,
                expected_version=envelope.version - 1,
                actual_version=actual_version,
                epoch=backend.epoch,
            ) from exc
        except BackendUnavailable as exc:
            raise CutoverError(str(exc)) from exc
        return WriteResult(
            key=key,
            version=envelope.version,
            epoch=envelope.epoch,
            native_revision=entry.revision,
            op=OP_DELETE if delete else OP_PUT,
        )

    async def _safe_read(self, backend: Backend, key: str) -> ObservedState:
        try:
            raw = await backend.get(key)
        except BackendUnavailable:
            return ObservedState(key=key, envelope=None, native_revision=0)
        return self._to_observed(key, raw)

    async def write(self, key: str, payload: bytes, observed: ObservedState) -> WriteResult:
        """Conditionally store ``payload`` if the logical version still matches.

        ``observed`` is the :class:`ObservedState` the caller based its update
        on. The new record's logical version is ``observed.version + 1`` and is
        stamped with the active epoch. A mismatch raises
        :class:`LogicalConflictError`; an unusable topology raises
        :class:`CutoverError`.
        """
        if observed.key != key:
            raise ValueError(f"observed state is for {observed.key!r}, not {key!r}")
        backend = self._require_active()
        async with self._lock:
            # Re-read inside the lock to pin the native revision in THIS domain.
            current = await self._safe_read(backend, key)
            if current.version != observed.version:
                raise LogicalConflictError(
                    key,
                    expected_version=observed.version,
                    actual_version=current.version,
                    epoch=backend.epoch,
                )
            envelope = Envelope(
                version=current.version + 1,
                epoch=backend.epoch,
                op=OP_PUT,
                payload=payload,
            )
            return await self._cas(backend, key, envelope, current.native_revision, delete=False)

    async def remove(self, key: str, observed: ObservedState) -> WriteResult:
        """Conditionally tombstone a key; mirrors :meth:`write` semantics."""
        if observed.key != key:
            raise ValueError(f"observed state is for {observed.key!r}, not {key!r}")
        backend = self._require_active()
        async with self._lock:
            current = await self._safe_read(backend, key)
            if current.version != observed.version:
                raise LogicalConflictError(
                    key,
                    expected_version=observed.version,
                    actual_version=current.version,
                    epoch=backend.epoch,
                )
            if current.envelope is None or current.envelope.is_tombstone:
                # Nothing live to delete; treat as a no-op conflict signal.
                raise LogicalConflictError(
                    key,
                    expected_version=observed.version,
                    actual_version=current.version,
                    epoch=backend.epoch,
                )
            envelope = Envelope(
                version=current.version + 1,
                epoch=backend.epoch,
                op=OP_DELETE,
                payload=b"",
            )
            return await self._cas(backend, key, envelope, current.native_revision, delete=True)

    # --- replay / bootstrap ----------------------------------------------

    async def apply_replica(self, backend: Backend, key: str, envelope: Envelope) -> WriteResult | None:
        """Idempotently apply a replicated, already-versioned record.

        Used by cut-over replication. The record keeps its source logical
        version rather than taking a fresh one. It is applied only if it is
        newer than what the target currently holds for the key, which makes
        repeated replay safe and lets an interrupted catch-up resume without
        double-applying.
        """
        async with self._lock:
            current = await self._safe_read(backend, key)
            if current.envelope is not None and current.envelope.version >= envelope.version:
                return None
            try:
                entry = await backend.put(key, encode_envelope(envelope), expected_revision=current.native_revision)
            except RevisionConflict:
                # Another writer/replayer landed first; a later pass will
                # converge via the version comparison above.
                return None
            except BackendUnavailable as exc:
                raise CutoverError(str(exc)) from exc
            return WriteResult(
                key=key,
                version=envelope.version,
                epoch=envelope.epoch,
                native_revision=entry.revision,
                op=envelope.op,
            )

    async def reconcile(self) -> dict[str, Envelope]:
        """Return the highest-version envelope per key across both domains."""
        merged: dict[str, Envelope] = {}
        for backend in self._epochs.values():
            for raw in await self._dump(backend):
                try:
                    envelope = decode_envelope(raw.value)
                except EnvelopeDecodeError:
                    continue
                existing = merged.get(raw.key)
                if existing is None or envelope.version > existing.version:
                    merged[raw.key] = envelope
        return merged

    async def _dump(self, backend: Backend) -> list[RawEntry]:
        # Bounded replay of every stored record. The NATS adapter implements the
        # same via an all-history ordered consumer drained to its current head.
        if await backend.latest_revision() == 0:
            return []
        records: list[RawEntry] = []
        async for raw in await open_replay(backend, after_revision=0):
            records.append(raw)
        return records
