"""End-to-end migration test on two independent Redis keyspaces.

Two scheduler threads (old + new), multiple writer threads and multiple worker
threads overlap in time while the coordinator walks OLD_ONLY -> OVERLAP ->
NEW_ACTIVE -> DRAINED. Cancellations are deliberately placed in three positions
so all documented outcomes are exercised:

* jobs still in the future, canceled before their due instant -> CANCELED;
* jobs whose due instant has passed and which a scheduler has claimed ->
  ALREADY_RUNNING;
* an id that was never reserved -> NOT_SCHEDULED.

Assertions: every non-canceled reservation runs exactly once and never early;
nothing is lost across the cut-over; operations keep returning throughout; the
extra worst-case start lag versus an equivalent single-store run stays under
200 ms.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from rq_migration.coordinator import CancelOutcome, MigrationCoordinator, Reservation
from rq_migration.memredis import MemoryRedis
from rq_migration.runtime import ResultLedger, SchedulerProcess, WorkerProcess, WriterContainer

NUM_RESERVATIONS = 200
NUM_CANCELS = 10
TIME_SPREAD = 1.0
SCHED_INTERVAL = 0.004
WORKER_POLL = 0.002
LATENCY_BUDGET_MS = 200.0


def _build_reservations(start: float, count: int = NUM_RESERVATIONS) -> list[Reservation]:
    return [
        Reservation(job_id=f'job-{i:04d}', run_at=start + (i / max(count - 1, 1)) * TIME_SPREAD, payload={'i': i})
        for i in range(count)
    ]


def _start_runtime(coordinator: MigrationCoordinator, ledger: ResultLedger, workers: int = 3):
    schedulers = [
        SchedulerProcess(coordinator, 'old', interval=SCHED_INTERVAL),
        SchedulerProcess(coordinator, 'new', interval=SCHED_INTERVAL),
    ]
    worker_threads = [
        WorkerProcess(coordinator, ledger, f'worker-{i}', poll_interval=WORKER_POLL) for i in range(workers)
    ]
    for process in schedulers + worker_threads:
        process.start()
    return schedulers, worker_threads


def _stop(schedulers, workers) -> None:
    for process in schedulers + workers:
        process.stop()
    for process in schedulers + workers:
        process.join(timeout=2)


def _wait_idle(coordinator: MigrationCoordinator, ledger: ResultLedger, t0: float) -> None:
    deadline = t0 + 30
    while time.time() < deadline:
        pending = [r for r in ledger.all() if r.state in ('scheduled', 'claimed', 'running')]
        if not pending and coordinator.old_drained() and coordinator.new.llen(coordinator.ready_key) == 0:
            return
        time.sleep(0.01)


def _run_full_migration(reservations: list[Reservation], ledger: ResultLedger) -> MigrationCoordinator:
    coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)
    schedulers, workers = _start_runtime(coordinator, ledger)
    t0 = time.time()

    # Phase 1: traffic on the old store while schedulers are already live.
    midpoint = len(reservations) // 2
    writer_a = WriterContainer(coordinator, ledger, reservations[:midpoint], name='writer-a')
    writer_a.start()
    writer_a.join()
    assert writer_a.errors == []

    # Phase 2: overlap. Remaining writers dual-write while the migrator copies
    # every still-waiting old entry into the new store.
    coordinator.enter_overlap()
    assert coordinator.migrate_due_and_pending() >= 0

    writer_b = WriterContainer(coordinator, ledger, reservations[midpoint:], name='writer-b')
    writer_b.start()
    writer_b.join()
    assert writer_b.errors == []

    # Phase 3: the new store takes all new traffic.
    coordinator.activate_new()
    _wait_idle(coordinator, ledger, t0)
    coordinator.mark_drained()
    _stop(schedulers, workers)
    return coordinator


def _run_baseline(reservations: list[Reservation], ledger: ResultLedger) -> None:
    only = MemoryRedis('single')
    coordinator = MigrationCoordinator(only, only, clock=time.time)
    schedulers, workers = _start_runtime(coordinator, ledger)
    t0 = time.time()
    writer = WriterContainer(coordinator, ledger, reservations)
    writer.start()
    writer.join()
    assert writer.errors == []
    _wait_idle(coordinator, ledger, t0)
    _stop(schedulers, workers)


def _concurrent_cancel(coordinator: MigrationCoordinator, ledger: ResultLedger, job_ids: list[str]) -> None:
    def do_cancel(job_id: str):
        outcome = coordinator.cancel(job_id)
        ledger.record_cancel(job_id, outcome)
        return job_id, outcome

    with ThreadPoolExecutor(max_workers=max(1, len(job_ids))) as pool:
        list(pool.map(do_cancel, job_ids))


def test_full_migration_correctness_and_three_cancel_classes():
    start = time.time() + 0.4
    reservations = _build_reservations(start)

    # Four future jobs canceled before they are due.
    early_cancel_ids = [reservations[i].job_id for i in (120, 140, 160, 180)]
    # Five jobs scheduled firmly in the past; a scheduler claims them first.
    past = [
        Reservation(job_id=f'past-{i:02d}', run_at=time.time() - 0.5 - i * 0.01, payload={'past': i})
        for i in range(5)
    ]
    unknown_id = 'never-reserved'
    cancel_ids = set(early_cancel_ids) | {r.job_id for r in past} | {unknown_id}
    assert len(cancel_ids) == NUM_CANCELS

    coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)
    ledger = ResultLedger()
    schedulers, workers = _start_runtime(coordinator, ledger)
    t0 = time.time()

    # Seed the past-due jobs and let a scheduler claim them before canceling.
    coordinator.enter_overlap()
    for reservation in past:
        ledger.register(reservation)
        coordinator.reserve(reservation)
    deadline = time.time() + 5
    while time.time() < deadline and not all(coordinator.has_claim(r.job_id) for r in past):
        time.sleep(0.005)
    assert all(coordinator.has_claim(r.job_id) for r in past)

    # Meanwhile normal reservations keep flowing, dual-written during overlap.
    midpoint = len(reservations) // 2
    writer_a = WriterContainer(coordinator, ledger, reservations[:midpoint], name='writer-a')
    writer_a.start()
    writer_a.join()
    assert coordinator.migrate_due_and_pending() >= 0
    writer_b = WriterContainer(coordinator, ledger, reservations[midpoint:], name='writer-b')
    writer_b.start()
    writer_b.join()
    assert writer_a.errors == [] and writer_b.errors == []

    # Ten concurrent cancellation requests covering all three classes.
    _concurrent_cancel(coordinator, ledger, sorted(cancel_ids))

    coordinator.activate_new()
    _wait_idle(coordinator, ledger, t0)
    coordinator.mark_drained()
    _stop(schedulers, workers)

    outcomes = ledger.cancel_outcomes
    assert len(outcomes) == NUM_CANCELS
    assert all(outcomes[j] == CancelOutcome.CANCELED for j in early_cancel_ids)
    assert all(outcomes[r.job_id] == CancelOutcome.ALREADY_RUNNING for r in past)
    assert outcomes[unknown_id] == CancelOutcome.NOT_SCHEDULED

    records = {record.job_id: record for record in ledger.all()}
    finished_ids = {record.job_id for record in ledger.all() if record.state == 'finished'}
    canceled_ids = {jid for jid, outcome in outcomes.items() if outcome == CancelOutcome.CANCELED}

    # Exact partition: every real reservation either ran once or was canceled.
    assert finished_ids.isdisjoint(canceled_ids)
    assert len(finished_ids) + len(canceled_ids) == NUM_RESERVATIONS + len(past)

    for record in ledger.all():
        if record.state == 'finished':
            assert record.run_count == 1
            assert record.started_early is False
            assert record.started_at is not None and record.started_at >= record.run_at - 1e-9
        elif record.state == 'canceled':
            assert record.run_count == 0


def test_latency_overhead_versus_single_store_within_budget():
    # Each topology gets a freshly anchored batch: the second run must not
    # inherit run-at timestamps that already slipped into the past while the
    # first topology was draining.
    dual_ledger = ResultLedger()
    _run_full_migration(_build_reservations(time.time() + 0.3), dual_ledger)
    baseline_ledger = ResultLedger()
    _run_baseline(_build_reservations(time.time() + 0.3), baseline_ledger)

    def worst_lag_ms(ledger: ResultLedger) -> float:
        lags = [
            (record.started_at - record.run_at) * 1000.0
            for record in ledger.all()
            if record.state == 'finished' and record.started_at is not None
        ]
        assert lags
        return max(lags)

    assert all(record.run_count == 1 and not record.started_early for record in dual_ledger.all())
    penalty = worst_lag_ms(dual_ledger) - worst_lag_ms(baseline_ledger)
    assert penalty <= LATENCY_BUDGET_MS, penalty


def test_no_job_lost_when_cut_over_happens_mid_flight():
    start = time.time() + 0.5
    reservations = _build_reservations(start, count=60)
    ledger = ResultLedger()
    _run_full_migration(reservations, ledger)

    finished = [record for record in ledger.all() if record.state == 'finished']
    assert len(finished) == 60
    assert all(record.run_count == 1 for record in finished)
    assert all(not record.started_early for record in finished)
