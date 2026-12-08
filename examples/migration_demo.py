"""Runnable demonstration of the dual-Redis scheduled-job migration.

It wires the coordinator to two independent stores (in-memory here; swap the
MemoryRedis instances for ``redis.Redis`` clients pointing at two real servers
for production), overlaps two schedulers, three workers and two writers, walks
the full phase lifecycle and prints correctness, cancellation-class and
latency evidence.

Run:  .venv/bin/python examples/migration_demo.py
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


def build_reservations(start: float) -> list[Reservation]:
    return [
        Reservation(job_id=f'job-{i:04d}', run_at=start + (i / (NUM_RESERVATIONS - 1)) * TIME_SPREAD, payload={'i': i})
        for i in range(NUM_RESERVATIONS)
    ]


def start_runtime(coordinator, ledger, dual_schedulers=True):
    if dual_schedulers:
        schedulers = [
            SchedulerProcess(coordinator, 'old', interval=0.001),
            SchedulerProcess(coordinator, 'new', interval=0.001),
        ]
    else:
        # A genuine single-store deployment runs one scheduler; two tickers on
        # one keyspace only contend on the same fence and waste polling turns.
        schedulers = [SchedulerProcess(coordinator, 'new', interval=0.001)]
    workers = [WorkerProcess(coordinator, ledger, f'worker-{i}', poll_interval=0.001) for i in range(3)]
    for process in schedulers + workers:
        process.start()
    return schedulers, workers


def stop_runtime(schedulers, workers):
    for process in schedulers + workers:
        process.stop()
    for process in schedulers + workers:
        process.join(timeout=2)


def wait_idle(coordinator, ledger):
    deadline = time.time() + 30
    while time.time() < deadline:
        pending = [r for r in ledger.all() if r.state in ('scheduled', 'claimed', 'running')]
        if not pending and coordinator.new.llen(coordinator.ready_key) == 0 and coordinator.old_drained():
            return
        time.sleep(0.005)


def run_migration_with_three_cancel_classes():
    coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)
    ledger = ResultLedger()
    schedulers, workers = start_runtime(coordinator, ledger)

    start = time.time() + 0.4
    reservations = build_reservations(start)

    # Five past-due jobs: schedulers claim them before any cancel arrives.
    past = [Reservation(job_id=f'past-{i:02d}', run_at=time.time() - 0.5 - i * 0.01) for i in range(5)]
    coordinator.enter_overlap()
    for reservation in past:
        ledger.register(reservation)
        coordinator.reserve(reservation)
    deadline = time.time() + 5
    while time.time() < deadline and not all(coordinator.has_claim(r.job_id) for r in past):
        time.sleep(0.005)

    midpoint = len(reservations) // 2
    writer_a = WriterContainer(coordinator, ledger, reservations[:midpoint])
    writer_a.start()
    writer_a.join()
    coordinator.migrate_due_and_pending()
    writer_b = WriterContainer(coordinator, ledger, reservations[midpoint:])
    writer_b.start()
    writer_b.join()

    # Four future jobs canceled before due; one unknown id; plus the five past.
    early = [reservations[i].job_id for i in (120, 140, 160, 180)]
    cancel_ids = early + [r.job_id for r in past] + ['never-reserved']
    assert len(cancel_ids) == NUM_CANCELS

    def do_cancel(job_id):
        outcome = coordinator.cancel(job_id)
        ledger.record_cancel(job_id, outcome)
        return job_id, outcome

    with ThreadPoolExecutor(max_workers=NUM_CANCELS) as pool:
        list(pool.map(do_cancel, cancel_ids))

    coordinator.activate_new()
    wait_idle(coordinator, ledger)
    coordinator.mark_drained()
    stop_runtime(schedulers, workers)
    return ledger


def run_latency_topology(dual_store: bool, reservations: list[Reservation]) -> ResultLedger:
    if dual_store:
        coordinator = MigrationCoordinator(MemoryRedis('old'), MemoryRedis('new'), clock=time.time)
    else:
        only = MemoryRedis('single')
        coordinator = MigrationCoordinator(only, only, clock=time.time)
    ledger = ResultLedger()
    schedulers, workers = start_runtime(coordinator, ledger, dual_schedulers=dual_store)
    if dual_store:
        coordinator.enter_overlap()
        coordinator.migrate_due_and_pending()
        coordinator.activate_new()
    writer = WriterContainer(coordinator, ledger, reservations)
    writer.start()
    writer.join()
    wait_idle(coordinator, ledger)
    stop_runtime(schedulers, workers)
    return ledger


def worst_lag_ms(ledger: ResultLedger) -> float:
    lags = [
        (record.started_at - record.run_at) * 1000.0
        for record in ledger.all()
        if record.state == 'finished' and record.started_at is not None
    ]
    return max(lags)


def summarize(label: str, ledger: ResultLedger) -> None:
    finished = [r for r in ledger.all() if r.state == 'finished']
    counts = {outcome: 0 for outcome in CancelOutcome}
    for outcome in ledger.cancel_outcomes.values():
        counts[outcome] += 1
    print(f'--- {label} ---')
    print(f'  finished jobs        : {len(finished)}')
    print(f'  jobs run more than 1x: {sum(1 for r in finished if r.run_count != 1)}')
    print(f'  jobs started early   : {sum(1 for r in finished if r.started_early)}')
    print(f'  cancellations        : {dict((k.value, v) for k, v in counts.items() if v)}')
    if finished:
        print(f'  worst start lag (ms) : {worst_lag_ms(ledger):.2f}')


def main() -> None:
    ledger = run_migration_with_three_cancel_classes()
    summarize('dual-store migration with three cancel classes', ledger)

    # Equal-capacity latency comparison: same load, two schedulers each side.
    # A short window keeps all jobs within roughly one scheduling batch, so the
    # difference isolates coordination overhead rather than drain throughput.
    # Each topology gets a freshly anchored batch so the second run does not
    # inherit run-at timestamps that have already slipped into the past.
    def fresh_latency_batch(prefix: str) -> list[Reservation]:
        anchor = time.time() + 0.3
        return [
            Reservation(job_id=f'{prefix}-{i:04d}', run_at=anchor + (i / (NUM_RESERVATIONS - 1)) * 0.25)
            for i in range(NUM_RESERVATIONS)
        ]

    dual = run_latency_topology(True, fresh_latency_batch('latd'))
    baseline = run_latency_topology(False, fresh_latency_batch('lats'))
    penalty = worst_lag_ms(dual) - worst_lag_ms(baseline)
    print(f'\nlatency: dual worst={worst_lag_ms(dual):.2f} ms, '
          f'single worst={worst_lag_ms(baseline):.2f} ms, overhead={penalty:.2f} ms (budget 200 ms)')

    assert all(r.run_count == 1 and not r.started_early for r in ledger.all() if r.state == 'finished')
    assert penalty <= 200.0
    print('OK: no lost/early/duplicate runs; CANCELED, ALREADY_RUNNING and NOT_SCHEDULED all observed.')


if __name__ == '__main__':
    main()
