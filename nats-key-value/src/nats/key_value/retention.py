"""Versioned cleanup contract for old Key-Value tombstones.

A retention sweep happens in two phases that are not atomic:

1. ``scan`` walks the bucket and records every delete/purge marker that is
   old enough to be removed.
2. ``execute`` asks the backend to remove each observed marker.

Between the two phases another writer can recreate a key with the same name.
Purging by key name alone would then destroy that fresh value. The types in
this module make the contract explicit: a :class:`CleanupClaim` pins the
exact tombstone revision observed during the scan, and the backend only acts
when that revision is still the current message for the key. Every
:class:`CleanupOutcome` echoes the revision it acted on, so a report can
never silently endorse a newer generation that appeared after the scan.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from nats.jetstream.consumer import OrderedConsumerConfig
from nats.jetstream.errors import MessageNotFoundError
from nats.key_value.errors import RetryableCleanupError

if TYPE_CHECKING:
    from nats.key_value import KeyValue, KeyValueEntry

logger = logging.getLogger(__name__)

# Operation identifiers, mirrored from KeyValueOp so this module stays import
# safe without importing the package entry point at runtime.
OP_DELETE = "DEL"
OP_PURGE = "PURGE"
_TOMBSTONE_OPS = frozenset({OP_DELETE, OP_PURGE})


class CleanupOutcomeKind(Enum):
    """What happened when a single cleanup claim was executed."""

    PURGED = "purged"
    """The observed tombstone revision was still current and got removed."""

    ALREADY_CLEANED = "already_cleaned"
    """The tombstone revision no longer exists; a previous run removed it."""

    SUPERSEDED = "superseded"
    """A newer revision now leads the key; the scan-time tombstone was left alone."""

    RETRYABLE = "retryable"
    """A transient backend failure stopped the claim; the same claim is safe to retry."""


@dataclass(frozen=True, slots=True)
class TombstoneObservation:
    """A tombstone noticed during the scan phase.

    Holds the state observed at scan time. It never refreshes itself from the
    backend, so it remains a faithful record of what the sweep saw.
    """

    key: str
    """The bucket key the tombstone belongs to."""

    tombstone_revision: int
    """Stream sequence of the delete/purge marker observed during the scan."""

    operation: str
    """The tombstone operation, ``DEL`` or ``PURGE``."""

    observed_at: datetime
    """When the scan observed this tombstone."""

    created: datetime
    """When the tombstone itself was written."""


@dataclass(slots=True)
class CleanupClaim:
    """A versioned instruction to remove one observed tombstone.

    The claim binds the cleanup to the tombstone revision seen during the
    scan. Replaying an old claim can never target a newer generation because
    the backend re-checks the current revision before acting.
    """

    key: str
    subject: str
    tombstone_revision: int
    operation: str
    observed_at: datetime
    created: datetime
    attempts: int = 0
    """Number of backend execution attempts made against this claim."""

    @classmethod
    def from_observation(cls, observation: TombstoneObservation, subject_prefix: str) -> CleanupClaim:
        return cls(
            key=observation.key,
            subject=f"{subject_prefix}{observation.key}",
            tombstone_revision=observation.tombstone_revision,
            operation=observation.operation,
            observed_at=observation.observed_at,
            created=observation.created,
        )

    def record_attempt(self) -> None:
        self.attempts += 1


@dataclass(frozen=True, slots=True)
class CleanupOutcome:
    """The verdict for one executed claim.

    All revision fields describe the claim the outcome belongs to. A
    superseding revision is reported explicitly instead of being treated as
    the purged revision, so the latest generation can never vouch for an old
    result.
    """

    key: str
    kind: CleanupOutcomeKind
    observed_tombstone_revision: int
    """Tombstone revision captured during the scan."""

    purged_revision: int | None = None
    """Revision actually removed; only set for ``PURGED`` and equal to the observed one."""

    current_revision: int | None = None
    """Revision leading the key at execution time, when one exists."""

    superseding_revision: int | None = None
    """Newer revision that replaced the tombstone; only set for ``SUPERSEDED``."""

    attempts: int = 0
    error: str | None = None

    def __post_init__(self) -> None:
        if self.kind is CleanupOutcomeKind.PURGED:
            if self.purged_revision != self.observed_tombstone_revision:
                raise ValueError("a purge can only remove the revision named in the claim")
            if self.superseding_revision is not None:
                raise ValueError("a purged tombstone cannot have a superseding revision")
        elif self.kind is CleanupOutcomeKind.SUPERSEDED:
            if self.superseding_revision is None:
                raise ValueError("a superseded outcome must name the superseding revision")
            if self.purged_revision is not None:
                raise ValueError("a superseded tombstone is not purged")
        elif self.kind is CleanupOutcomeKind.ALREADY_CLEANED:
            if self.purged_revision is not None or self.superseding_revision is not None:
                raise ValueError("an already-cleaned tombstone has no removed or superseding revision")
        elif self.kind is CleanupOutcomeKind.RETRYABLE:
            if self.error is None:
                raise ValueError("a retryable outcome must carry the failure reason")
            if self.purged_revision is not None or self.superseding_revision is not None:
                raise ValueError("a failed attempt neither purges nor supersedes")

    @property
    def succeeded(self) -> bool:
        """Whether the observed tombstone is now gone without harming a newer value."""
        return self.kind in (CleanupOutcomeKind.PURGED, CleanupOutcomeKind.ALREADY_CLEANED)


@dataclass(frozen=True, slots=True)
class CleanupReport:
    """The full, immutable result of executing one batch of claims."""

    scanned_at: datetime
    claims: tuple[CleanupClaim, ...]
    outcomes: tuple[CleanupOutcome, ...]

    def __post_init__(self) -> None:
        claim_keys = [claim.key for claim in self.claims]
        outcome_keys = [outcome.key for outcome in self.outcomes]
        if claim_keys != outcome_keys:
            raise ValueError("every claim must produce exactly one outcome, in order")

    @property
    def purged(self) -> tuple[CleanupOutcome, ...]:
        return tuple(o for o in self.outcomes if o.kind is CleanupOutcomeKind.PURGED)

    @property
    def already_cleaned(self) -> tuple[CleanupOutcome, ...]:
        return tuple(o for o in self.outcomes if o.kind is CleanupOutcomeKind.ALREADY_CLEANED)

    @property
    def superseded(self) -> tuple[CleanupOutcome, ...]:
        return tuple(o for o in self.outcomes if o.kind is CleanupOutcomeKind.SUPERSEDED)

    @property
    def retryable(self) -> tuple[CleanupOutcome, ...]:
        return tuple(o for o in self.outcomes if o.kind is CleanupOutcomeKind.RETRYABLE)

    @property
    def is_complete(self) -> bool:
        """True when no claim still needs a retry."""
        return not self.retryable

    def outcome_for(self, key: str) -> CleanupOutcome:
        for outcome in self.outcomes:
            if outcome.key == key:
                return outcome
        raise KeyError(key)


@runtime_checkable
class CleanupBackend(Protocol):
    """Storage boundary for the versioned cleanup contract.

    Implementations must make ``purge_if_current`` atomic: the current-revision
    check and the purge have to happen as one indivisible step.
    """

    subject_prefix: str
    """Subject prefix prepended to bucket keys, e.g. ``$KV.bucket.``."""

    def list_tombstones(self, *, older_than: timedelta) -> AsyncIterator[TombstoneObservation]:
        """Return an async iterator of tombstones older than ``older_than``.

        A non-positive ``older_than`` disables the age filter.
        """
        ...

    async def purge_if_current(self, claim: CleanupClaim) -> CleanupOutcome:
        """Remove the claimed tombstone only if it still leads the key."""
        ...


class CleanupManager:
    """Drives the scan/execute contract against a :class:`CleanupBackend`."""

    def __init__(self, backend: CleanupBackend) -> None:
        self._backend = backend

    async def scan(self, *, older_than: timedelta = timedelta(minutes=30)) -> tuple[CleanupClaim, ...]:
        """Observe eligible tombstones and turn them into versioned claims."""
        now = datetime.now(timezone.utc)
        prefix = self._backend.subject_prefix
        claims: list[CleanupClaim] = []
        async for observation in self._backend.list_tombstones(older_than=older_than):
            claims.append(CleanupClaim.from_observation(observation, prefix))
        logger.debug("retention scan observed %d tombstone(s)", len(claims))
        return tuple(claims)

    async def execute(self, claims: Sequence[CleanupClaim]) -> CleanupReport:
        """Execute every claim once, recording a verdict for each.

        Retryable failures are captured as outcomes; they do not abort the
        batch, so healthy claims still complete.
        """
        now = datetime.now(timezone.utc)
        outcomes: list[CleanupOutcome] = []
        for claim in claims:
            claim.record_attempt()
            try:
                outcome = await self._backend.purge_if_current(claim)
            except RetryableCleanupError as exc:
                outcome = CleanupOutcome(
                    key=claim.key,
                    kind=CleanupOutcomeKind.RETRYABLE,
                    observed_tombstone_revision=claim.tombstone_revision,
                    attempts=claim.attempts,
                    error=str(exc),
                )
            outcomes.append(outcome)
        return CleanupReport(scanned_at=now, claims=tuple(claims), outcomes=tuple(outcomes))

    async def retry_failed(self, report: CleanupReport) -> CleanupReport:
        """Replay only the claims that ended in a retryable failure."""
        failed = tuple(claim_for(report, outcome) for outcome in report.retryable)
        return await self.execute(failed)

    async def run(
        self,
        *,
        older_than: timedelta = timedelta(minutes=30),
        max_attempts: int = 3,
    ) -> tuple[CleanupReport, ...]:
        """Scan once, then execute with bounded retries until the batch settles."""
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        claims = await self.scan(older_than=older_than)
        reports: list[CleanupReport] = []
        pending = claims
        for _ in range(max_attempts):
            report = await self.execute(pending)
            reports.append(report)
            if report.is_complete:
                return tuple(reports)
            pending = tuple(claim_for(report, outcome) for outcome in report.retryable)
        return tuple(reports)


def claim_for(report: CleanupReport, outcome: CleanupOutcome) -> CleanupClaim:
    """Return the claim in ``report`` that produced ``outcome``."""
    for claim in report.claims:
        if claim.key == outcome.key:
            return claim
    raise KeyError(outcome.key)


class JetStreamCleanupBackend:
    """Cleanup backend backed by a real JetStream Key-Value bucket."""

    def __init__(self, kv: KeyValue) -> None:
        self._kv = kv
        self._stream = kv._stream
        self.subject_prefix = kv._pre

    async def list_tombstones(self, *, older_than: timedelta) -> AsyncIterator[TombstoneObservation]:
        # Local import: the package entry point imports this module, so a
        # module-level import would be circular.
        from nats.key_value import KeyHistory

        now = datetime.now(timezone.utc)
        filter_age = older_than.total_seconds() > 0
        config = OrderedConsumerConfig(
            filter_subjects=[f"{self.subject_prefix}>"],
            deliver_policy="all",
        )
        consumer = await self._kv._js.ordered_consumer(self._stream.name, config)
        try:
            info = await consumer.get_info()
            if info.num_pending == 0:
                return
            history: KeyHistory = KeyHistory(
                consumer,
                (await consumer.messages()).__aiter__(),
                self.subject_prefix,
                self._kv.bucket,
            )
            entry: KeyValueEntry
            async for entry in history:
                if entry.operation.value not in _TOMBSTONE_OPS:
                    continue
                if filter_age and now - entry.created < older_than:
                    continue
                yield TombstoneObservation(
                    key=entry.key,
                    tombstone_revision=entry.revision,
                    operation=entry.operation.value,
                    observed_at=now,
                    created=entry.created,
                )
        finally:
            await consumer.close()

    async def purge_if_current(self, claim: CleanupClaim) -> CleanupOutcome:
        try:
            message = await self._stream.get_last_message_for_subject(claim.subject)
        except MessageNotFoundError:
            return CleanupOutcome(
                key=claim.key,
                kind=CleanupOutcomeKind.ALREADY_CLEANED,
                observed_tombstone_revision=claim.tombstone_revision,
                current_revision=None,
                attempts=claim.attempts,
            )

        if message.sequence != claim.tombstone_revision:
            return CleanupOutcome(
                key=claim.key,
                kind=CleanupOutcomeKind.SUPERSEDED,
                observed_tombstone_revision=claim.tombstone_revision,
                current_revision=message.sequence,
                superseding_revision=message.sequence,
                attempts=claim.attempts,
            )

        # JetStream's purge ``seq`` is an inclusive bound: the server removes
        # subject messages at or below that stream sequence. Because the claim
        # is still the current revision, only the tombstone and its ancestors
        # are in range; any revision written after the scan carries a higher
        # sequence and stays outside the blast radius.
        await self._stream.purge(filter=claim.subject, sequence=claim.tombstone_revision)
        return CleanupOutcome(
            key=claim.key,
            kind=CleanupOutcomeKind.PURGED,
            observed_tombstone_revision=claim.tombstone_revision,
            purged_revision=claim.tombstone_revision,
            current_revision=claim.tombstone_revision,
            attempts=claim.attempts,
        )


__all__ = [
    "CleanupBackend",
    "CleanupClaim",
    "CleanupManager",
    "CleanupOutcome",
    "CleanupOutcomeKind",
    "CleanupReport",
    "JetStreamCleanupBackend",
    "TombstoneObservation",
    "claim_for",
]
