"""Business-id traceability, cooperative cancellation and permit bookkeeping.

The incident acceptance requires slow jobs, cancellations and normal
completions to be queryable by their own business number.  The ledger is
the single source of truth for terminal and in-flight business state; it
is thread-safe because WorkerThreads, consumer threads and the operator
thread all update it concurrently.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass(frozen=True)
class LedgerEvent:
    """One state transition for a business item."""

    state: str
    elapsed: float
    wall_time: float
    thread: str
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class BusinessRecord:
    """Full event history of one business item keyed by business id."""

    business_id: str
    queue: str = ""
    events: list[LedgerEvent] = field(default_factory=list)

    @property
    def state(self) -> Optional[str]:
        return self.events[-1].state if self.events else None

    def states(self) -> list[str]:
        return [event.state for event in self.events]

    def to_dict(self) -> dict[str, Any]:
        return {
            "business_id": self.business_id,
            "queue": self.queue,
            "state": self.state,
            "events": [
                {
                    "state": event.state,
                    "elapsed_ms": round(event.elapsed * 1000, 3),
                    "thread": event.thread,
                    "detail": event.detail,
                }
                for event in self.events
            ],
        }


class BusinessLedger:
    """Append-only event ledger indexed by business id."""

    def __init__(self, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._t0 = clock()
        self._condition = threading.Condition()
        self._records: dict[str, BusinessRecord] = {}

    def _elapsed(self) -> float:
        return self._clock() - self._t0

    def submit(self, business_id: str, *, queue: str = "", **detail: Any) -> BusinessRecord:
        with self._condition:
            record = self._records.get(business_id)
            if record is None:
                record = BusinessRecord(business_id=business_id, queue=queue)
                self._records[business_id] = record
            elif queue:
                record.queue = queue
            self._append_locked(record, "submitted", detail)
            self._condition.notify_all()
            return record

    def record(self, business_id: str, state: str, *, queue: str = "", **detail: Any) -> None:
        with self._condition:
            record = self._records.get(business_id)
            if record is None:
                record = BusinessRecord(business_id=business_id, queue=queue)
                self._records[business_id] = record
            elif queue and not record.queue:
                record.queue = queue
            self._append_locked(record, state, detail)
            self._condition.notify_all()

    def _append_locked(self, record: BusinessRecord, state: str, detail: dict[str, Any]) -> None:
        record.events.append(
            LedgerEvent(
                state=state,
                elapsed=self._elapsed(),
                wall_time=time.time(),
                thread=threading.current_thread().name,
                detail=dict(detail),
            )
        )

    def get(self, business_id: str) -> Optional[BusinessRecord]:
        with self._condition:
            record = self._records.get(business_id)
            return (
                None
                if record is None
                else BusinessRecord(
                    business_id=record.business_id,
                    queue=record.queue,
                    events=list(record.events),
                )
            )

    def state(self, business_id: str) -> Optional[str]:
        with self._condition:
            record = self._records.get(business_id)
            return record.state if record else None

    def events(self, business_id: str) -> list[LedgerEvent]:
        record = self.get(business_id)
        return list(record.events) if record else []

    def ids(self) -> list[str]:
        with self._condition:
            return list(self._records)

    def by_state(self, state: str) -> list[str]:
        with self._condition:
            return [bid for bid, record in self._records.items() if record.state == state]

    def snapshot(self) -> dict[str, str]:
        with self._condition:
            return {bid: record.state or "" for bid, record in self._records.items()}

    def wait_for_state(
        self,
        business_id: str,
        state: str,
        timeout: float = 10.0,
        *,
        terminal_states: Optional[set[str]] = None,
    ) -> bool:
        """Wait until the item reaches ``state`` (or a terminal state set)."""
        deadline = self._clock() + timeout
        targets = terminal_states or {state}
        with self._condition:
            while True:
                record = self._records.get(business_id)
                current = record.state if record else None
                if current == state or (terminal_states and current in targets):
                    return True
                remaining = deadline - self._clock()
                if remaining <= 0:
                    return False
                self._condition.wait(remaining)

    def wait_for_all(self, business_ids: list[str], terminal: set[str], timeout: float = 30.0) -> dict[str, bool]:
        """Wait for every id to reach one of ``terminal`` states."""
        deadline = self._clock() + timeout
        result: dict[str, bool] = {}
        for bid in business_ids:
            remaining = max(0.0, deadline - self._clock())
            result[bid] = self.wait_for_state(bid, "", timeout=remaining, terminal_states=terminal)
        return result


class CancellationRegistry:
    """Cooperative cancellation signals keyed by business id.

    A cancel request only sets an event; the running job observes it at
    its next I/O slice and records its own terminal ``cancelled`` event,
    so the ledger always reflects the actual execution outcome.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[str, threading.Event] = {}

    def event(self, business_id: str) -> threading.Event:
        with self._lock:
            event = self._events.get(business_id)
            if event is None:
                event = threading.Event()
                self._events[business_id] = event
            return event

    def request(self, business_id: str) -> threading.Event:
        event = self.event(business_id)
        event.set()
        return event

    def is_cancelled(self, business_id: str) -> bool:
        with self._lock:
            event = self._events.get(business_id)
            return bool(event and event.is_set())

    def clear(self, business_id: Optional[str] = None) -> None:
        with self._lock:
            if business_id is None:
                self._events.clear()
            else:
                self._events.pop(business_id, None)


class InflightRegistry:
    """Track execution permits currently held by started jobs.

    These permits represent thread/execution occupancy and are independent
    of the per-second start gate.  A permit acquired before a throttle is
    held until the job finishes; pausing the rate gate never releases it.
    """

    def __init__(self, limit: int) -> None:
        if limit <= 0:
            raise ValueError("limit must be positive")
        self._semaphore = threading.BoundedSemaphore(limit)
        self._limit = limit
        self._lock = threading.Lock()
        self._holders: dict[str, dict[str, Any]] = {}

    @property
    def limit(self) -> int:
        return self._limit

    def acquire(self, business_id: str, timeout: Optional[float] = None) -> bool:
        acquired = self._semaphore.acquire(timeout=timeout)
        if not acquired:
            return False
        with self._lock:
            self._holders[business_id] = {
                "since": time.monotonic(),
                "thread": threading.current_thread().name,
            }
        return True

    def release(self, business_id: str) -> None:
        with self._lock:
            self._holders.pop(business_id, None)
        try:
            self._semaphore.release()
        except ValueError:
            # Balanced release even if bookkeeping raced with shutdown.
            pass

    def active_ids(self) -> list[str]:
        with self._lock:
            return list(self._holders)

    def count(self) -> int:
        with self._lock:
            return len(self._holders)
