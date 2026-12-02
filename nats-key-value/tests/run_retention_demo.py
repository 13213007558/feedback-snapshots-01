"""Runnable demonstration of the versioned tombstone-cleanup contract.

Run without pytest or a NATS server::

    PYTHONPATH=src:tests python tests/run_retention_demo.py

It lays tombstones down in two partitions on the local JetStream stand-in,
rewrites one key between scan and commit, injects a retryable failure for the
other, then verifies live reads, the history window, blast radius and
repeated/idempotent cleanup.
"""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = PACKAGE_ROOT.parent
SRC = PACKAGE_ROOT / "src"
for path in (SRC, PACKAGE_ROOT, WORKSPACE_ROOT / "nats-core" / "src", WORKSPACE_ROOT / "nats-jetstream" / "src"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

from nats.key_value.retention import CleanupManager, CleanupOutcomeKind  # noqa: E402
from tests.jetstream_standin import (  # noqa: E402
    FailingCleanupBackend,
    InMemoryJetStreamKV,
    StandInCleanupBackend,
)

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


class Clock:
    def __init__(self, start: datetime) -> None:
        self._now = start

    def __call__(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta


def check(label: str, condition: bool, detail: str = "") -> None:
    if not condition:
        raise AssertionError(f"{label} failed {detail}".rstrip())
    print(f"  ok  {label}{(' — ' + detail) if detail else ''}")


async def main() -> None:
    clock = Clock(START)
    kv = InMemoryJetStreamKV("SWEEP", history=5, clock=clock)

    # Two partitions, each with a tombstone. Partition alpha also keeps an
    # untouched live neighbour so we can prove the blast radius is bounded.
    alpha_original = await kv.put("alpha.rewritten", b"original")
    tomb_alpha = await kv.delete("alpha.rewritten")
    alpha_neighbour = await kv.put("alpha.keep", b"neighbour")
    beta_value = await kv.put("beta.flaky", b"beta-value")
    tomb_beta = await kv.delete("beta.flaky")
    print(f"arranged: alpha tombstone seq={tomb_alpha}, beta tombstone seq={tomb_beta}")
    print(f"          alpha neighbour seq={alpha_neighbour}, beta prior value seq={beta_value}")

    clock.advance(timedelta(hours=1))
    inner = StandInCleanupBackend(kv)
    backend = FailingCleanupBackend(inner, fail_times={"beta.flaky": 1})
    manager = CleanupManager(backend)

    print("scan: observing old tombstones in both partitions")
    claims = await manager.scan(older_than=timedelta(minutes=30))
    check("two versioned claims", len(claims) == 2)
    check(
        "claims pin observed tombstone revisions",
        {claim.key: claim.tombstone_revision for claim in claims}
        == {"alpha.rewritten": tomb_alpha, "beta.flaky": tomb_beta},
    )

    print("writer: recreating alpha.rewritten before the cleanup commits")
    fresh_alpha = await kv.put("alpha.rewritten", b"rewritten")
    check("fresh revision is newer than the tombstone", fresh_alpha > tomb_alpha)

    print("execute: first pass, beta fails with a retryable error")
    first = await manager.execute(claims)
    alpha_outcome = first.outcome_for("alpha.rewritten")
    beta_outcome = first.outcome_for("beta.flaky")
    check("alpha reported superseded", alpha_outcome.kind is CleanupOutcomeKind.SUPERSEDED)
    check("alpha outcome names the new generation", alpha_outcome.superseding_revision == fresh_alpha)
    check("alpha outcome never claims a purge", alpha_outcome.purged_revision is None)
    check("beta reported retryable", beta_outcome.kind is CleanupOutcomeKind.RETRYABLE)
    check("beta keeps its observed revision", beta_outcome.observed_tombstone_revision == tomb_beta)
    check("batch is marked incomplete", not first.is_complete)

    print("verify: normal read of the recreated value and its history window")
    live = await kv.get("alpha.rewritten")
    check("live value reads back", live.value == b"rewritten" and live.sequence == fresh_alpha)
    alpha_history = await kv.history_of("alpha.rewritten")
    check(
        "history window retains original, tombstone and fresh value",
        [message.sequence for message in alpha_history] == [alpha_original, tomb_alpha, fresh_alpha],
        str([message.sequence for message in alpha_history]),
    )

    print("retry: replay only the failed claim")
    retry = await manager.retry_failed(first)
    beta_retry = retry.outcome_for("beta.flaky")
    check("beta purges on retry", beta_retry.kind is CleanupOutcomeKind.PURGED)
    check("purged revision equals the observed one", beta_retry.purged_revision == tomb_beta)
    check("retry attempts are counted", beta_retry.attempts == 2)
    check("retry report is complete", retry.is_complete)
    check("one transient failure was injected", backend.failures_seen == {"beta.flaky": 1})

    print("blast radius: neighbours and the other partition are untouched")
    neighbour = await kv.get("alpha.keep")
    check("alpha neighbour survives", neighbour.sequence == alpha_neighbour and neighbour.value == b"neighbour")
    check("beta tombstone history is gone", await kv.history_of("beta.flaky") == [])

    print("idempotency: replay the original stale claims")
    second = await manager.execute(claims)
    check(
        "both stale claims now report already-cleaned or superseded without purging",
        second.outcome_for("beta.flaky").kind is CleanupOutcomeKind.ALREADY_CLEANED
        and second.outcome_for("alpha.rewritten").kind is CleanupOutcomeKind.SUPERSEDED,
    )
    check("no outcome manufactures a purged revision", all(o.purged_revision is None for o in second.outcomes))
    still_live = await kv.get("alpha.rewritten")
    check("the live value still reads normally", still_live.value == b"rewritten")

    print("\nall contract checks passed")


if __name__ == "__main__":
    asyncio.run(main())
