"""Focused latency micro-benchmark for the migration coordination overhead.

Both topologies are given the *same* load and the *same* scheduler capacity, so
the difference in worst-case start lag isolates the cost of dual-store
coordination rather than scheduling throughput. The dual-store run additionally
walks the full overlap -> activate transition while jobs are coming due.
"""

from __future__ import annotations

import time

from rq_migration.coordinator import MigrationCoordinator, Reservation
from rq_migration.memredis import MemoryRedis
from rq_migration.runtime import ResultLedger, SchedulerProcess, WorkerProcess, WriterContainer

COUNT = 200
WINDOW = 0.25
SCHED_INTERVAL = 0.001
WORKER_POLL = 0.001
BUDGET_MS = 200.0


def _reservations(start: float) -> list[Reservation]:
    return [
        Reservation(job_id=f'j{i:04d}', run_at=start + (i / (COUNT - 1)) * WINDOW, payload={'i': i})
        for i in range(COUNT)
    ]


def _run(dual: bool, reservations: list[Reservation]) -> ResultLedger:
    if dual:
        coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)
    else:
        only = MemoryRedis('single')
        coordinator = MigrationCoordinator(only, only, clock=time.time)

    ledger = ResultLedger()
    # Identical scheduler capacity in both topologies for an apples-to-apples
    # comparison. On the single store the second scheduler simply races and
    # loses the same SET-NX fence it would lose across two stores.
    schedulers = [
        SchedulerProcess(coordinator, 'old', interval=SCHED_INTERVAL),
        SchedulerProcess(coordinator, 'new', interval=SCHED_INTERVAL),
    ]
    workers = [WorkerProcess(coordinator, ledger, f'w{i}', poll_interval=WORKER_POLL) for i in range(4)]
    for process in schedulers + workers:
        process.start()

    if dual:
        coordinator.enter_overlap()
        coordinator.migrate_due_and_pending()
        coordinator.activate_new()

    writer = WriterContainer(coordinator, ledger, reservations)
    writer.start()
    writer.join()

    deadline = time.time() + 20
    while time.time() < deadline:
        if all(r.state == 'finished' for r in ledger.all()) and coordinator.new.llen(coordinator.ready_key) == 0:
            break
        time.sleep(0.005)

    for process in schedulers + workers:
        process.stop()
    for process in schedulers + workers:
        process.join(timeout=2)
    return ledger


def _worst_lag_ms(ledger: ResultLedger) -> float:
    return max((r.started_at - r.run_at) * 1000.0 for r in ledger.all() if r.state == 'finished')


def test_dual_store_worst_lag_within_budget_across_trials():
    penalties = []
    for _ in range(5):
        # Freshly anchored batches: the second topology must not inherit
        # run-at timestamps that already elapsed during the first run.
        dual = _run(True, _reservations(time.time() + 0.2))
        baseline = _run(False, _reservations(time.time() + 0.2))

        assert len([r for r in dual.all() if r.state == 'finished']) == COUNT
        assert all(r.run_count == 1 and not r.started_early for r in dual.all())
        penalty = _worst_lag_ms(dual) - _worst_lag_ms(baseline)
        penalties.append(penalty)

    assert max(penalties) <= BUDGET_MS, penalties
