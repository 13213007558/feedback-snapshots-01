"""Process/thread containers that exercise the coordinator the way real RQ
deployments do during a migration.

* :class:`SchedulerProcess` repeatedly ticks one side (old or new), so two
  schedulers overlap in time.
* :class:`WorkerProcess` drains the authoritative ready list and executes each
  job once, recording exact start latency and run count.
* :class:`WriterContainer` issues reservations through the coordinator, which
  dual-writes during the overlap.

The ledger is the single source of truth used by the tests to assert exactly-once
execution, no-early-start and cancellation classification.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .coordinator import CancelOutcome, MigrationCoordinator, Reservation


@dataclass
class JobRecord:
    job_id: str
    run_at: float
    payload: dict[str, Any] = field(default_factory=dict)
    state: str = 'scheduled'          # scheduled | claimed | running | finished | canceled
    started_at: float | None = None
    finished_at: float | None = None
    result: Any = None
    run_count: int = 0
    started_early: bool = False
    worker: str | None = None


class ResultLedger:
    """Thread-safe ground truth for every reservation and its lifecycle."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: dict[str, JobRecord] = {}
        self.cancel_outcomes: dict[str, CancelOutcome] = {}

    def register(self, reservation: Reservation) -> JobRecord:
        with self._lock:
            record = self._records.get(reservation.job_id)
            if record is None:
                record = JobRecord(job_id=reservation.job_id, run_at=reservation.run_at, payload=reservation.payload)
                self._records[reservation.job_id] = record
            return record

    def get(self, job_id: str) -> JobRecord | None:
        with self._lock:
            return self._records.get(job_id)

    def all(self) -> list[JobRecord]:
        with self._lock:
            return list(self._records.values())

    def record_cancel(self, job_id: str, outcome: CancelOutcome) -> None:
        with self._lock:
            self.cancel_outcomes[job_id] = outcome
            record = self._records.get(job_id)
            if record is not None and outcome == CancelOutcome.CANCELED:
                record.state = 'canceled'

    def mark_running(self, job_id: str, worker: str, at: float) -> JobRecord | None:
        with self._lock:
            record = self._records.get(job_id)
            if record is None:
                return None
            record.run_count += 1
            if record.run_count == 1:
                record.started_at = at
                record.state = 'running'
                record.worker = worker
                record.started_early = at + 1e-9 < record.run_at
            return record

    def mark_finished(self, job_id: str, at: float, result: Any) -> None:
        with self._lock:
            record = self._records.get(job_id)
            if record is not None:
                record.finished_at = at
                record.state = 'finished'
                record.result = result


class SchedulerProcess(threading.Thread):
    """Repeatedly runs one scheduler side until asked to stop."""

    def __init__(self, coordinator: MigrationCoordinator, side: str, interval: float = 0.005) -> None:
        super().__init__(name=f'scheduler-{side}', daemon=True)
        self.coordinator = coordinator
        self.side = side
        self.interval = interval
        self._stop_event = threading.Event()
        self.promoted: list[str] = []

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            self.promoted.extend(self.coordinator.tick_scheduler(self.side))
            self._stop_event.wait(self.interval)


class WorkerProcess(threading.Thread):
    """Drains the authoritative ready list and executes jobs exactly once."""

    def __init__(
        self,
        coordinator: MigrationCoordinator,
        ledger: ResultLedger,
        name: str,
        handler: Callable[[dict[str, Any]], Any] | None = None,
        poll_interval: float = 0.005,
    ) -> None:
        super().__init__(name=name, daemon=True)
        self.coordinator = coordinator
        self.ledger = ledger
        self.handler = handler or (lambda payload: payload.get('value'))
        self.poll_interval = poll_interval
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        new_store = self.coordinator.new
        while not self._stop_event.is_set():
            raw_id = new_store.lpop(self.coordinator.ready_key)
            if raw_id is None:
                self._stop_event.wait(self.poll_interval)
                continue
            job_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
            start = time.time()
            record = self.ledger.mark_running(job_id, self.name, start)
            if record is None:
                continue
            result = self.handler(record.payload)
            self.ledger.mark_finished(job_id, time.time(), result)


class WriterContainer(threading.Thread):
    """Issues reservations through the coordinator (dual-writing in overlap)."""

    def __init__(
        self,
        coordinator: MigrationCoordinator,
        ledger: ResultLedger,
        reservations: list[Reservation],
        name: str = 'writer',
    ) -> None:
        super().__init__(name=name, daemon=True)
        self.coordinator = coordinator
        self.ledger = ledger
        self.reservations = reservations
        self.errors: list[Exception] = []

    def run(self) -> None:
        for reservation in self.reservations:
            try:
                self.ledger.register(reservation)
                self.coordinator.reserve(reservation)
            except Exception as exc:  # pragma: no cover - surfaced via errors
                self.errors.append(exc)


class CancelRequester(threading.Thread):
    """Issues a cancellation and records the classified outcome."""

    def __init__(self, coordinator: MigrationCoordinator, ledger: ResultLedger, job_id: str, name: str = 'cancel') -> None:
        super().__init__(name=name, daemon=True)
        self.coordinator = coordinator
        self.ledger = ledger
        self.job_id = job_id
        self.outcome: CancelOutcome | None = None

    def run(self) -> None:
        self.outcome = self.coordinator.cancel(self.job_id)
        self.ledger.record_cancel(self.job_id, self.outcome)
