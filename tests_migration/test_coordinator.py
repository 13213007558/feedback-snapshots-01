from __future__ import annotations

import pytest

from rq_migration.coordinator import (
    CancelOutcome,
    InvalidPhaseTransition,
    MigrationCoordinator,
    MigrationPhase,
    Reservation,
)
from rq_migration.memredis import MemoryRedis


def make_coordinator(clock_values=None):
    current = {'t': 1000.0}
    if clock_values:
        seq = iter(clock_values)

        def clock():
            return next(seq)
    else:

        def clock():
            return current['t']

    coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=clock)
    return coordinator, current


def reserve(coordinator, job_id, run_at, **payload):
    return coordinator.reserve(Reservation(job_id=job_id, run_at=run_at, payload=payload or {}))


def test_phase_transitions_are_ordered():
    coordinator, _ = make_coordinator()
    assert coordinator.phase == MigrationPhase.OLD_ONLY
    coordinator.enter_overlap()
    assert coordinator.phase == MigrationPhase.OVERLAP
    coordinator.activate_new()
    assert coordinator.phase == MigrationPhase.NEW_ACTIVE
    coordinator.mark_drained()
    assert coordinator.phase == MigrationPhase.DRAINED


def test_cannot_skip_overlap():
    coordinator, _ = make_coordinator()
    with pytest.raises(InvalidPhaseTransition):
        coordinator.activate_new()


def test_old_only_writes_to_old_only():
    coordinator, _ = make_coordinator()
    reserve(coordinator, 'j1', 2000)
    assert coordinator.waiting_ids('old') == ['j1']
    assert coordinator.waiting_ids('new') == []


def test_overlap_dual_writes_and_new_only_after_activation():
    coordinator, _ = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    assert coordinator.waiting_ids('old') == ['j1']
    assert coordinator.waiting_ids('new') == ['j1']

    coordinator.activate_new()
    reserve(coordinator, 'j2', 2001)
    assert coordinator.waiting_ids('new') == ['j1', 'j2']
    assert coordinator.waiting_ids('old') == ['j1']


def test_job_never_promoted_early():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    current['t'] = 1999.0
    assert coordinator.tick_scheduler('old') == []
    assert coordinator.tick_scheduler('new') == []
    assert coordinator.waiting_ids('old') == ['j1']


def test_claim_fence_prevents_duplicate_promotion():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    current['t'] = 2001.0

    promoted_by_old = coordinator.tick_scheduler('old')
    promoted_by_new = coordinator.tick_scheduler('new')
    total = promoted_by_old + promoted_by_new

    assert total == ['j1']
    assert coordinator.new.llen(coordinator.ready_key) == 1
    assert coordinator.new.lpop(coordinator.ready_key) == b'j1'
    assert coordinator.waiting_ids('old') == [] and coordinator.waiting_ids('new') == []


def test_migrator_is_idempotent_and_keeps_newer_copy():
    coordinator, current = make_coordinator()
    reserve(coordinator, 'j1', 2000, v='old')
    assert coordinator.migrate_due_and_pending() == 1
    # Second pass while nothing changed must not duplicate or clobber.
    assert coordinator.migrate_due_and_pending() == 1
    new_payload = coordinator.new.hget(coordinator.payload_key, 'j1')
    assert Reservation.from_json(new_payload).payload == {'v': 'old'}
    assert coordinator.new.zcard(coordinator.scheduled_key) == 1


def test_migrator_skips_entries_already_claimed():
    coordinator, current = make_coordinator()
    reserve(coordinator, 'j1', 2000)
    coordinator.enter_overlap()
    current['t'] = 2001.0
    coordinator.tick_scheduler('old')  # claimed and removed from old scheduled set
    assert coordinator.migrate_due_and_pending() == 0


def test_cancel_before_due_is_effective():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    current['t'] = 1500.0
    assert coordinator.cancel('j1') == CancelOutcome.CANCELED
    assert coordinator.waiting_ids('old') == [] and coordinator.waiting_ids('new') == []
    assert coordinator.state_of('j1') == 'canceled'
    # Idempotent: cancelling again reports the job is gone.
    assert coordinator.cancel('j1') == CancelOutcome.NOT_SCHEDULED


def test_cancel_after_claim_reports_already_running():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    current['t'] = 2001.0
    coordinator.tick_scheduler('new')
    assert coordinator.cancel('j1') == CancelOutcome.ALREADY_RUNNING


def test_cancel_unknown_job():
    coordinator, _ = make_coordinator()
    assert coordinator.cancel('ghost') == CancelOutcome.NOT_SCHEDULED


def test_old_drained_detection():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'j1', 2000)
    assert coordinator.old_drained() is False
    current['t'] = 2001.0
    coordinator.tick_scheduler('old')
    assert coordinator.old_drained() is True


def test_dreaded_gap_job_is_still_cancelable_then_runs_if_not_canceled():
    """Reproduce the feared cut-over gap explicitly.

    A due job is removed from the OLD scheduled set (as the old scheduler would
    on promotion) but, before the NEW side picks it up, a cancel arrives. The
    reservation must not be silently lost: it is either validly canceled while a
    waiting copy survives, or runs exactly once once the new side drains it.
    """
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'gap', 2000, v=1)
    current['t'] = 2001.0

    # Old side drops its copy as part of a promotion attempt that loses the
    # fence to a restart; the new-store authoritative copy still waits.
    coordinator.old.zrem(coordinator.scheduled_key, 'gap')
    assert coordinator.waiting_ids('old') == []
    assert coordinator.waiting_ids('new') == ['gap']

    # Cancel while the entry is gone from old but present and unclaimed in new.
    assert coordinator.cancel('gap') == CancelOutcome.CANCELED
    assert coordinator.waiting_ids('new') == []
    assert coordinator.has_claim('gap') is True
    assert coordinator.state_of('gap') == 'canceled'


def test_dreaded_gap_job_runs_once_when_not_canceled():
    coordinator, current = make_coordinator()
    coordinator.enter_overlap()
    reserve(coordinator, 'gap2', 2000, v=2)
    current['t'] = 2001.0

    # Old copy vanished; new copy is the only surviving scheduled entry.
    coordinator.old.zrem(coordinator.scheduled_key, 'gap2')
    promoted = coordinator.tick_scheduler('new')
    assert promoted == ['gap2']
    assert coordinator.new.lpop(coordinator.ready_key) == b'gap2'
    # Old scheduler has nothing left and must not double-promote.
    assert coordinator.tick_scheduler('old') == []
    assert coordinator.old_drained() is True
