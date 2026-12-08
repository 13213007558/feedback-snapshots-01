from __future__ import annotations

import threading
import time

from rq_migration.coordinator import CancelOutcome, MigrationCoordinator, Reservation
from rq_migration.memredis import MemoryRedis
from rq_migration.runtime import CancelRequester, ResultLedger


def make_coordinator():
    return MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)


def seed(coordinator, job_id, run_at):
    coordinator.enter_overlap()
    coordinator.reserve(Reservation(job_id=job_id, run_at=run_at, payload={'n': job_id}))


def test_cancel_well_before_due_is_effective():
    coordinator = make_coordinator()
    future = time.time() + 60
    seed(coordinator, 'early-cancel', future)

    outcome = coordinator.cancel('early-cancel')
    assert outcome == CancelOutcome.CANCELED
    assert coordinator.waiting_ids('old') == []
    assert coordinator.waiting_ids('new') == []
    assert coordinator.state_of('early-cancel') == 'canceled'


def test_cancel_after_due_but_before_promotion_is_effective():
    """The due instant has passed, yet no scheduler claimed the job.

    This is the feared cut-over gap: the entry may already be gone from the old
    scheduled set while the new side has not promoted it. The coordinator still
    classifies it as a valid cancel as long as some waiting copy survives and no
    claim fence exists.
    """
    coordinator = make_coordinator()
    past = time.time() - 1
    seed(coordinator, 'gap-cancel', past)

    outcome = coordinator.cancel('gap-cancel')
    assert outcome == CancelOutcome.CANCELED
    assert coordinator.has_claim('gap-cancel') is True
    assert coordinator.state_of('gap-cancel') == 'canceled'


def test_cancel_after_it_started_is_rejected():
    coordinator = make_coordinator()
    past = time.time() - 1
    seed(coordinator, 'running-cancel', past)

    coordinator.tick_scheduler('new')  # scheduler claims and enqueues
    outcome = coordinator.cancel('running-cancel')
    assert outcome == CancelOutcome.ALREADY_RUNNING
    assert coordinator.new.llen(coordinator.ready_key) == 1


def test_ten_concurrent_cancels_partition_into_three_classes():
    coordinator = make_coordinator()
    ledger = ResultLedger()
    now = time.time()

    waiting_ids = {f'w{i}' for i in range(5)}          # will cancel before due
    racing_ids = {f'r{i}' for i in range(5)}           # cancel right around due

    for job_id in waiting_ids:
        coordinator.reserve(Reservation(job_id=job_id, run_at=now + 60, payload={}))
        ledger.register(Reservation(job_id=job_id, run_at=now + 60))
    for job_id in racing_ids:
        coordinator.reserve(Reservation(job_id=job_id, run_at=now - 1, payload={}))
        ledger.register(Reservation(job_id=job_id, run_at=now - 1))

    barrier = threading.Barrier(10 + 1)

    def cancel_worker(job_id):
        barrier.wait()
        outcome = coordinator.cancel(job_id)
        ledger.record_cancel(job_id, outcome)

    threads = []
    for job_id in waiting_ids | racing_ids:
        thread = threading.Thread(target=cancel_worker, args=(job_id,))
        thread.start()
        threads.append(thread)
    barrier.wait()
    for thread in threads:
        thread.join()

    outcomes = ledger.cancel_outcomes
    # The five not-due jobs must all be effective cancels.
    assert all(outcomes[j] == CancelOutcome.CANCELED for j in waiting_ids)
    # The five due jobs are either validly canceled before a scheduler touched
    # them or reported already running — never silently lost or mislabeled.
    assert set(outcomes) == waiting_ids | racing_ids
    assert all(outcomes[j] in (CancelOutcome.CANCELED, CancelOutcome.ALREADY_RUNNING) for j in racing_ids)


def test_duplicate_concurrent_cancel_only_one_wins():
    coordinator = make_coordinator()
    ledger = ResultLedger()
    job_id = 'once'
    future = time.time() + 30
    coordinator.enter_overlap()
    reservation = Reservation(job_id=job_id, run_at=future)
    ledger.register(reservation)
    coordinator.reserve(reservation)

    requesters = [CancelRequester(coordinator, ledger, job_id, name=f'cancel-{i}') for i in range(10)]
    for requester in requesters:
        requester.start()
    for requester in requesters:
        requester.join()

    effective = sum(1 for r in requesters if r.outcome == CancelOutcome.CANCELED)
    rejected = sum(1 for r in requesters if r.outcome == CancelOutcome.NOT_SCHEDULED)
    assert effective == 1
    assert rejected == 9
