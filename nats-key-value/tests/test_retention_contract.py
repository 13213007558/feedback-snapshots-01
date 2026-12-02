"""Versioned tombstone-cleanup contract tests on the local JetStream stand-in.

These tests need no ``nats-server`` binary: the in-process stand-in plays the
JetStream role, while the production :class:`CleanupManager` and cleanup
contract types run unchanged.
"""

from datetime import datetime, timedelta, timezone

import pytest

from nats.key_value.retention import (
    CleanupClaim,
    CleanupManager,
    CleanupOutcome,
    CleanupOutcomeKind,
    claim_for,
)
from tests.jetstream_standin import (
    FailingCleanupBackend,
    InMemoryJetStreamKV,
    StandInCleanupBackend,
)

EPOCH = datetime(2026, 1, 1, tzinfo=timezone.utc)
PARTITION_A = "alpha"
PARTITION_B = "beta"


class FakeClock:
    """Deterministic, manually advanced clock."""

    def __init__(self, start: datetime) -> None:
        self._now = start

    def __call__(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(EPOCH)


@pytest.fixture
def kv(clock: FakeClock) -> InMemoryJetStreamKV:
    return InMemoryJetStreamKV("SWEEP", history=5, clock=clock)


def _outcome(reports, key: str) -> CleanupOutcome:
    for report in reversed(reports):
        if any(outcome.key == key for outcome in report.outcomes):
            return report.outcome_for(key)
    raise KeyError(key)


async def test_scan_records_observed_tombstones_across_two_partitions(kv, clock):
    """The scan pins one claim per leading tombstone, tagged with its revision."""
    await kv.put(f"{PARTITION_A}.key", b"v1")
    tomb_a = await kv.delete(f"{PARTITION_A}.key")
    await kv.put(f"{PARTITION_B}.key", b"v1")
    tomb_b = await kv.purge(f"{PARTITION_B}.key")

    manager = CleanupManager(StandInCleanupBackend(kv))
    claims = await manager.scan(older_than=timedelta(seconds=-1))

    assert sorted(claim.key for claim in claims) == [f"{PARTITION_A}.key", f"{PARTITION_B}.key"]
    by_key = {claim.key: claim for claim in claims}
    assert by_key[f"{PARTITION_A}.key"].tombstone_revision == tomb_a
    assert by_key[f"{PARTITION_B}.key"].tombstone_revision == tomb_b
    assert by_key[f"{PARTITION_A}.key"].operation == "DEL"
    assert by_key[f"{PARTITION_B}.key"].operation == "PURGE"
    assert kv.partitions() == {PARTITION_A, PARTITION_B}


async def test_age_filter_keeps_fresh_tombstones(kv, clock):
    """Markers younger than the retention window are not claimed yet."""
    await kv.put("alpha.k", b"v")
    await kv.delete("alpha.k")

    manager = CleanupManager(StandInCleanupBackend(kv))
    assert await manager.scan(older_than=timedelta(minutes=30)) == ()

    clock.advance(timedelta(minutes=31))
    claims = await manager.scan(older_than=timedelta(minutes=30))
    assert [claim.key for claim in claims] == ["alpha.k"]


async def test_resurrected_key_is_superseded_and_kept(kv, clock):
    """A value written back between scan and execute must survive the sweep."""
    await kv.put("alpha.rewritten", b"original")
    tombstone_rev = await kv.delete("alpha.rewritten")
    clock.advance(timedelta(hours=1))

    backend = StandInCleanupBackend(kv)
    manager = CleanupManager(backend)
    claims = await manager.scan(older_than=timedelta(minutes=30))
    assert [claim.tombstone_revision for claim in claims] == [tombstone_rev]

    # Another writer recreates the same key before the sweep commits.
    fresh_rev = await kv.put("alpha.rewritten", b"rewritten")
    assert fresh_rev > tombstone_rev

    report = (await manager.execute(claims))
    outcome = report.outcome_for("alpha.rewritten")
    assert outcome.kind is CleanupOutcomeKind.SUPERSEDED
    assert outcome.observed_tombstone_revision == tombstone_rev
    assert outcome.superseding_revision == fresh_rev
    assert outcome.purged_revision is None

    # The live value reads back normally and its history stays intact.
    current = await kv.get("alpha.rewritten")
    assert current.value == b"rewritten"
    assert current.sequence == fresh_rev
    history = await kv.history_of("alpha.rewritten")
    assert [message.sequence for message in history] == [1, tombstone_rev, fresh_rev]


async def test_retryable_failure_does_not_block_sibling_and_succeeds_on_retry(kv, clock):
    """One item's transient failure isolates the other item and is retryable."""
    await kv.put("alpha.ok", b"a")
    tomb_ok = await kv.delete("alpha.ok")
    await kv.put("beta.flaky", b"b")
    tomb_flaky = await kv.delete("beta.flaky")
    clock.advance(timedelta(hours=1))

    inner = StandInCleanupBackend(kv)
    backend = FailingCleanupBackend(inner, fail_times={"beta.flaky": 1})
    manager = CleanupManager(backend)
    claims = await manager.scan(older_than=timedelta(minutes=30))

    first = await manager.execute(claims)
    assert first.outcome_for("alpha.ok").kind is CleanupOutcomeKind.PURGED
    flaky = first.outcome_for("beta.flaky")
    assert flaky.kind is CleanupOutcomeKind.RETRYABLE
    assert flaky.observed_tombstone_revision == tomb_flaky
    assert flaky.purged_revision is None
    assert flaky.error is not None
    assert not first.is_complete

    # The healthy claim already took effect.
    assert await kv.history_of("alpha.ok") == []
    with pytest.raises(LookupError):
        await kv.last_message("alpha.ok")

    retry = await manager.retry_failed(first)
    retried = retry.outcome_for("beta.flaky")
    assert retried.kind is CleanupOutcomeKind.PURGED
    assert retried.purged_revision == tomb_flaky
    assert retried.attempts == 2
    assert retry.is_complete
    assert backend.failures_seen == {"beta.flaky": 1}


async def test_successful_purge_stays_within_the_checked_revision(kv, clock):
    """Only the subject and the observed tombstone revision are removed."""
    await kv.put("alpha.target", b"v1")
    await kv.put("alpha.target", b"v2")
    tomb = await kv.delete("alpha.target")
    await kv.put("beta.neighbour", b"keep")
    neighbour = (await kv.last_message("beta.neighbour")).sequence
    clock.advance(timedelta(hours=1))

    manager = CleanupManager(StandInCleanupBackend(kv))
    claims = await manager.scan(older_than=timedelta(minutes=30))
    report = await manager.execute(claims)

    outcome = report.outcome_for("alpha.target")
    assert outcome.kind is CleanupOutcomeKind.PURGED
    assert outcome.observed_tombstone_revision == tomb
    assert outcome.purged_revision == tomb
    assert await kv.history_of("alpha.target") == []
    assert (await kv.get("beta.neighbour")).sequence == neighbour


async def test_repeated_cleanup_is_idempotent_and_detects_rewrite(kv, clock):
    """Replaying the same stale contract never endorses a newer generation."""
    await kv.put("alpha.steady", b"v")
    tomb_steady = await kv.delete("alpha.steady")
    await kv.put("beta.again", b"v")
    tomb_again = await kv.delete("beta.again")
    clock.advance(timedelta(hours=1))

    manager = CleanupManager(StandInCleanupBackend(kv))
    claims = await manager.scan(older_than=timedelta(minutes=30))
    first = await manager.execute(claims)
    assert first.is_complete

    # Re-run with the exact claims captured by the first scan.
    second = await manager.execute(claims)
    steady = second.outcome_for("alpha.steady")
    again = second.outcome_for("beta.again")
    assert steady.kind is CleanupOutcomeKind.ALREADY_CLEANED
    assert again.kind is CleanupOutcomeKind.ALREADY_CLEANED
    assert steady.purged_revision is None
    assert steady.observed_tombstone_revision == tomb_steady

    # If beta.again is recreated, replaying its old tombstone claim is rejected.
    fresh = await kv.put("beta.again", b"fresh")
    third = await manager.execute((claim_for(first, first.outcome_for("beta.again")),))
    rewritten = third.outcome_for("beta.again")
    assert rewritten.kind is CleanupOutcomeKind.SUPERSEDED
    assert rewritten.observed_tombstone_revision == tomb_again
    assert rewritten.superseding_revision == fresh
    assert (await kv.get("beta.again")).value == b"fresh"


async def test_run_settles_after_transient_failure(kv, clock):
    """The convenience run loop retries until every claim settles."""
    await kv.put("alpha.one", b"v")
    await kv.delete("alpha.one")
    await kv.put("beta.two", b"v")
    await kv.delete("beta.two")
    clock.advance(timedelta(hours=1))

    backend = FailingCleanupBackend(StandInCleanupBackend(kv), fail_times={"beta.two": 2})
    reports = await CleanupManager(backend).run(older_than=timedelta(minutes=30), max_attempts=3)

    assert len(reports) == 3
    assert not reports[0].is_complete
    assert not reports[1].is_complete
    assert reports[2].is_complete
    assert _outcome(reports, "alpha.one").kind is CleanupOutcomeKind.PURGED
    beta_final = _outcome(reports, "beta.two")
    assert beta_final.kind is CleanupOutcomeKind.PURGED
    assert beta_final.attempts == 3


async def test_outcome_constructor_rejects_falsified_purge(kv):
    """A report cannot pair an old observation with a different purged revision."""
    with pytest.raises(ValueError):
        CleanupOutcome(
            key="alpha.x",
            kind=CleanupOutcomeKind.PURGED,
            observed_tombstone_revision=5,
            purged_revision=6,
        )
    with pytest.raises(ValueError):
        CleanupOutcome(
            key="alpha.x",
            kind=CleanupOutcomeKind.SUPERSEDED,
            observed_tombstone_revision=5,
        )


async def test_report_requires_one_outcome_per_claim(clock):
    """The report refuses batches where claims and outcomes drift apart."""
    from nats.key_value.retention import CleanupReport, TombstoneObservation

    observation = TombstoneObservation(
        key="alpha.k",
        tombstone_revision=1,
        operation="DEL",
        observed_at=EPOCH,
        created=EPOCH,
    )
    claim = CleanupClaim.from_observation(observation, "$KV.SWEEP.")
    with pytest.raises(ValueError):
        CleanupReport(scanned_at=EPOCH, claims=(claim,), outcomes=())


async def test_purge_marker_rolls_up_prior_history(kv, clock):
    """A PURGE tombstone only keeps the marker, and its cleanup removes it."""
    await kv.put("alpha.p", b"v1")
    await kv.put("alpha.p", b"v2")
    tomb = await kv.purge("alpha.p")
    assert [message.sequence for message in await kv.history_of("alpha.p")] == [tomb]
    clock.advance(timedelta(hours=1))

    manager = CleanupManager(StandInCleanupBackend(kv))
    claims = await manager.scan(older_than=timedelta(minutes=30))
    report = await manager.execute(claims)
    assert report.outcome_for("alpha.p").kind is CleanupOutcomeKind.PURGED
    assert await kv.history_of("alpha.p") == []


async def test_trimmed_history_keeps_claim_revision_consistent(clock):
    """History trimming drops old revisions but the claim still pins the live marker."""
    shallow = InMemoryJetStreamKV("SHALLOW", history=2, clock=clock)
    revisions = [await shallow.put("alpha.k", f"v{i}".encode()) for i in range(4)]
    tomb = await shallow.delete("alpha.k")

    history = await shallow.history_of("alpha.k")
    # Only the last PUT and the tombstone survive the per-subject history cap.
    assert [message.sequence for message in history] == [revisions[-1], tomb]

    clock.advance(timedelta(hours=1))
    manager = CleanupManager(StandInCleanupBackend(shallow))
    claims = await manager.scan(older_than=timedelta(minutes=30))
    assert [claim.tombstone_revision for claim in claims] == [tomb]
    report = await manager.execute(claims)
    assert report.outcome_for("alpha.k").purged_revision == tomb
    assert await shallow.history_of("alpha.k") == []
