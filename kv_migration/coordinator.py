"""Cut-over coordination between the old and new KV domains.

The switch is deliberately staged so that in-flight writers never straddle two
writable domains and so the new domain is provably caught up before any client
is told to use it:

    RUNNING_OLD  - only the old epoch accepts writes; new epoch is a replica.
    BARRIER      - neither epoch accepts writes (freeze). In-flight writes
                   finish or fail loudly with CutoverError; nothing is lost.
    CATCHING_UP  - every record from the old domain is replicated to the new
                   one (idempotent, resumable) until revisions match.
    RUNNING_NEW  - only the new epoch accepts writes; old epoch stays readable
                   for stragglers but is frozen.

Writers observe the barrier as a :class:`CutoverError` and simply re-resolve the
active domain (``client.activate(new_epoch)``) and retry; they never mistake it
for a data conflict.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from enum import Enum

from kv_migration.backends.base import (
    Backend,
    BackendUnavailable,
    RawEntry,
    open_replay,
)
from kv_migration.client import MigrationKV
from kv_migration.envelope import decode_envelope
from kv_migration.errors import CutoverError


class CutoverPhase(str, Enum):
    RUNNING_OLD = "running_old"
    BARRIER = "barrier"
    CATCHING_UP = "catching_up"
    RUNNING_NEW = "running_new"


@dataclass(slots=True)
class CutoverReport:
    phase: CutoverPhase
    replicated: int = 0
    skipped: int = 0
    old_latest_revision: int = 0
    new_latest_revision: int = 0
    caught_up: bool = False


@dataclass(slots=True)
class CutoverCoordinator:
    kv: MigrationKV
    old: Backend
    new: Backend
    phase: CutoverPhase = CutoverPhase.RUNNING_OLD
    _replicated_revision: int = field(default=0)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def replicate_once(self) -> int:
        """Copy any not-yet-replicated old-domain records into the new domain.

        Returns the number of records newly applied. Safe to call repeatedly;
        records already present with an equal/higher logical version are
        skipped, giving at-least-once replication with exactly-once effect.
        The replay is bounded to the source head observed when it begins.
        """
        applied = 0
        head = await self.old.latest_revision()
        if self._replicated_revision >= head:
            return 0
        try:
            async for raw in await open_replay(self.old, after_revision=self._replicated_revision):
                applied += await self._apply(raw)
                self._replicated_revision = raw.revision
        except BackendUnavailable as exc:
            raise CutoverError(f"source domain lost during replication: {exc}") from exc
        return applied

    async def _apply(self, raw: RawEntry) -> int:
        envelope = decode_envelope(raw.value)
        result = await self.kv.apply_replica(self.new, raw.key, envelope)
        return 1 if result is not None else 0

    async def start_cutover(self) -> CutoverReport:
        """Freeze writes, fully catch up the new domain, then activate it."""
        async with self._lock:
            if self.phase != CutoverPhase.RUNNING_OLD:
                raise CutoverError(f"cannot start cut-over from phase {self.phase.value}")

            # 1. Barrier: stop accepting writes on the old epoch.
            self.phase = CutoverPhase.BARRIER
            self.kv.activate(None)
            self._freeze_old()
            # Give in-flight requests a tick to observe the barrier.
            await asyncio.sleep(0)

            # 2. Catch-up: drain the frozen old domain into the new one. Because
            # the old domain rejects writes now, one bounded replay reaches the
            # source head; run a confirming pass to prove nothing else remains.
            self.phase = CutoverPhase.CATCHING_UP
            replicated_total = await self.replicate_once()
            confirming = await self.replicate_once()
            assert confirming == 0, "frozen source must not gain records during catch-up"

            # 3. Verify logical convergence before promoting the new epoch.
            merged = await self.kv.reconcile()
            if not await self._new_domain_matches(merged):
                raise CutoverError("new domain failed convergence check before promotion")

            # 4. Promote the new epoch as the sole write target.
            self.kv.activate(self.new.epoch)
            self.phase = CutoverPhase.RUNNING_NEW

            return CutoverReport(
                phase=self.phase,
                replicated=replicated_total,
                old_latest_revision=await self.old.latest_revision(),
                new_latest_revision=await self.new.latest_revision(),
                caught_up=True,
            )

    def _freeze_old(self) -> None:
        # The in-memory domain exposes freeze(); the NATS adapter maps this to
        # disabling writes (read-only KV / deny publish) on the old bucket.
        freeze = getattr(self.old, "freeze", None)
        if callable(freeze):
            freeze()

    async def _new_domain_matches(self, merged: dict) -> bool:
        # Every highest-version logical record must be visible in the new domain.
        for key, envelope in merged.items():
            raw = await self.new.get(key)
            if raw is None:
                return False
            if decode_envelope(raw.value).version != envelope.version:
                return False
        return True
