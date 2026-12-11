"""RateControlService: the corrected online rate-control topology.

Topology (all inside one process, one PID):

* ``controlled_worker`` is the Dramatiq execution group that is throttled
  and later released.  Its queue is gated by a single shared
  :class:`dramatiq.rate_limits.PacedRateLimiter` via
  :class:`dramatiq.middleware.RateLimitMiddleware`.  Every WorkerThread of
  the group shares that one schedule -- there is no per-thread bucket and
  no per-thread release of accumulated state.
* ``neighbor_worker`` consumes an independent neighbor queue with no gate.
  It has its own work queue and thread pool, so a throttle on the group
  cannot occupy the neighbor's threads or delay its deliveries.

Control actions (``throttle`` / ``restore`` / ``set_rate`` / ``cancel`` /
``release_slow_io``) only mutate shared coordination state.  Workers and
their threads are started once and never restarted; jobs already running
when a throttle is applied keep executing.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from dramatiq import Worker
from dramatiq.brokers.stub import StubBroker
from dramatiq.middleware.rate_limit import RateLimitMiddleware
from dramatiq.rate_limits.paced import PacedRateLimiter

from .actors import build_controlled_actor, build_neighbor_actor
from .ledger import BusinessLedger, CancellationRegistry, InflightRegistry


@dataclass
class StartEvent:
    """One actual group start observed at the rate gate."""

    business_id: str
    at: float
    thread: str
    queue: str


@dataclass
class NeighborSample:
    business_id: str
    started_at: float
    finished_at: float

    @property
    def latency(self) -> float:
        return self.finished_at - self.started_at


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class ScenarioReport:
    """Observable evidence collected by a narrative run."""

    release_at: float
    throttle_at: Optional[float] = None
    starts: list[StartEvent] = field(default_factory=list)
    neighbor_samples: list[NeighborSample] = field(default_factory=list)
    slow_ids: list[str] = field(default_factory=list)
    cancel_id: Optional[str] = None
    normal_ids: list[str] = field(default_factory=list)
    thread_idents_before: dict[str, set[int]] = field(default_factory=dict)
    thread_idents_after: dict[str, set[int]] = field(default_factory=dict)
    pid: int = 0
    gate_snapshot: dict[str, Any] = field(default_factory=dict)
    checks: list[Check] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return all(check.passed for check in self.checks)

    def histogram(self, bucket_seconds: float = 0.5) -> list[tuple[float, int]]:
        """Start counts per bucket relative to the release instant."""
        relative = [event.at - self.release_at for event in self.starts]
        if not relative:
            return []
        last_bucket = int(max(0.0, max(relative)) // bucket_seconds) + 1
        result = []
        for index in range(last_bucket):
            lo = index * bucket_seconds
            hi = lo + bucket_seconds
            count = sum(1 for value in relative if lo <= value < hi)
            result.append((lo, count))
        return result

    def per_second_counts(self) -> list[int]:
        return [count for _, count in self.histogram(1.0)]

    def rolling_max(self, window_seconds: float = 1.0) -> int:
        """Largest number of post-release starts inside any trailing window."""
        times = sorted(event.at - self.release_at for event in self.starts if event.at >= self.release_at - 1e-9)
        if not times:
            return 0
        best = 0
        left = 0
        for right, value in enumerate(times):
            while value - times[left] >= window_seconds:
                left += 1
            best = max(best, right - left + 1)
        return best

    def max_gap(self) -> Optional[float]:
        # Only starts at/after the release instant describe the post-peak
        # cadence; pre-pause slow jobs intentionally predate the release.
        times = sorted(event.at - self.release_at for event in self.starts if event.at >= self.release_at - 1e-9)
        if len(times) < 2:
            return None
        return max(b - a for a, b in zip(times, times[1:]))

    def p99_neighbor_latency(self) -> Optional[float]:
        latencies = sorted(sample.latency for sample in self.neighbor_samples)
        if not latencies:
            return None
        index = min(len(latencies) - 1, int(round(0.99 * (len(latencies) - 1))))
        return latencies[index]


class RateControlService:
    """A running rate-controlled Dramatiq group plus a neighbor group."""

    def __init__(
        self,
        *,
        rate: int = 10,
        controlled_threads: int = 8,
        neighbor_threads: int = 3,
        controlled_queue: str = "rc-controlled",
        neighbor_queue: str = "rc-neighbor",
        broker: Optional[Any] = None,
        ledger: Optional[BusinessLedger] = None,
        clock: Callable[[], float] = time.monotonic,
        worker_timeout: int = 50,
        gate: Optional[PacedRateLimiter] = None,
    ) -> None:
        self.rate = int(rate)
        self.controlled_queue = controlled_queue
        self.neighbor_queue = neighbor_queue
        self.clock = clock

        self.broker = broker or StubBroker()
        self.ledger = ledger or BusinessLedger(clock)
        self.gate = gate or PacedRateLimiter(limit=self.rate, clock=clock)
        self.cancellations = CancellationRegistry()
        self.inflight = InflightRegistry(controlled_threads)

        self._start_events: list[StartEvent] = []
        self._start_lock = threading.Lock()
        self._neighbor_samples: list[NeighborSample] = []
        self._neighbor_lock = threading.Lock()

        self.slow_release = threading.Event()
        self._io_gates: dict[str, threading.Event] = {}
        self._io_gates_lock = threading.Lock()

        self.rate_middleware = RateLimitMiddleware(
            gate=self.gate,
            queues={controlled_queue},
            business_id_fn=self._business_id_from_message,
            on_admit=self._record_start,
        )
        self.broker.add_middleware(self.rate_middleware)

        # Declaring the actors also declares their queues on the broker.
        self.controlled_actor = build_controlled_actor(self)
        self.neighbor_actor = build_neighbor_actor(self)

        self.controlled_worker = Worker(
            self.broker,
            queues={controlled_queue},
            worker_threads=controlled_threads,
            worker_timeout=worker_timeout,
        )
        self.neighbor_worker = Worker(
            self.broker,
            queues={neighbor_queue},
            worker_threads=neighbor_threads,
            worker_timeout=worker_timeout,
        )

        self._started = False
        self._stopped = False
        self.pid = os.getpid()

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> "RateControlService":
        if self._started:
            return self
        self.controlled_worker.start()
        self.neighbor_worker.start()
        self._started = True
        return self

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        # Release blocked I/O jobs and cancellation waits so workers drain.
        self.slow_release.set()
        with self._io_gates_lock:
            for event in self._io_gates.values():
                event.set()
        for event in self.cancellations._events.values():  # noqa: SLF001 - test harness
            event.set()

        self.controlled_worker.stop()
        self.neighbor_worker.stop()
        self.gate.close()
        try:
            self.broker.close()
        except Exception:  # pragma: no cover - broker-specific cleanup
            pass
        self._started = False

    def __enter__(self) -> "RateControlService":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- operator control plane -------------------------------------------

    def throttle(self) -> None:
        """Apply the device throttle: block all new group starts."""
        self.gate.pause()

    def restore(self, rate: Optional[int] = None) -> None:
        """Lift the throttle (on-call recovery) with the effective limit."""
        self.gate.resume(rate)
        self.rate = int(self.gate.limit)

    def set_rate(self, rate: int) -> None:
        """Tune the effective limit while the group is running."""
        self.gate.set_limit(rate)
        self.rate = rate

    def cancel(self, business_id: str) -> bool:
        """Request cooperative cancellation of a business item by id."""
        record = self.ledger.get(business_id)
        active_states = {"submitted", "started", "io", "slow_io", "cancel_requested", "running"}
        if record is not None and record.state not in active_states and record.state is not None:
            return False
        self.cancellations.request(business_id)
        self.ledger.record(business_id, "cancel_requested")
        return True

    def release_slow_io(self) -> None:
        """Release every hold-mode (pre-pause permit) I/O job."""
        self.slow_release.set()

    def release_io(self, business_id: str) -> None:
        """Release a single hold-mode I/O job."""
        self._io_gate_for(business_id).set()

    # -- submission --------------------------------------------------------

    def submit_controlled(
        self,
        business_id: str,
        *,
        mode: str = "normal",
        duration: float = 0.08,
        hold: bool = False,
    ) -> Any:
        self.ledger.submit(
            business_id,
            queue=self.controlled_queue,
            mode=mode,
            duration=duration,
            hold=hold,
        )
        return self.controlled_actor.send(
            business_id,
            mode=mode,
            duration=duration,
            hold=hold,
        )

    def submit_neighbor(self, business_id: str, duration: float = 0.02) -> Any:
        self.ledger.submit(business_id, queue=self.neighbor_queue, duration=duration)
        return self.neighbor_actor.send(business_id, duration=duration)

    # -- observability -----------------------------------------------------

    def start_events(self) -> list[StartEvent]:
        with self._start_lock:
            return list(self._start_events)

    def neighbor_samples(self) -> list[NeighborSample]:
        with self._neighbor_lock:
            return list(self._neighbor_samples)

    def worker_thread_idents(self) -> dict[str, set[int]]:
        return {
            "controlled": {thread.ident for thread in self.controlled_worker.workers if thread.ident},
            "neighbor": {thread.ident for thread in self.neighbor_worker.workers if thread.ident},
        }

    def query(self, business_id: str) -> Optional[dict[str, Any]]:
        record = self.ledger.get(business_id)
        return record.to_dict() if record else None

    # -- actor bodies (executed on WorkerThreads) --------------------------

    @staticmethod
    def _business_id_from_message(message: Any) -> Any:
        args = getattr(message, "args", None)
        return args[0] if args else message.message_id

    def _record_start(self, business_id: Any, at: float, message: Any) -> None:
        event = StartEvent(
            business_id=str(business_id),
            at=at,
            thread=threading.current_thread().name,
            queue=getattr(message, "queue_name", ""),
        )
        with self._start_lock:
            self._start_events.append(event)

    def _io_gate_for(self, business_id: str) -> threading.Event:
        with self._io_gates_lock:
            gate = self._io_gates.get(business_id)
            if gate is None:
                gate = threading.Event()
                self._io_gates[business_id] = gate
            return gate

    @staticmethod
    def _interruptible_sleep(duration: float, cancel_event: threading.Event, slice_seconds: float = 0.01) -> bool:
        """Sleep for ``duration`` in slices; return True if cancelled."""
        deadline = time.monotonic() + max(0.0, duration)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False
            if cancel_event.wait(min(slice_seconds, remaining)):
                return True

    def _wait_hold(self, business_id: str, cancel_event: threading.Event) -> None:
        gate = self._io_gate_for(business_id)
        while not self.slow_release.is_set() and not gate.is_set():
            if cancel_event.wait(0.02):
                return

    def run_controlled(
        self,
        business_id: str,
        mode: str = "normal",
        duration: float = 0.08,
        hold: bool = False,
    ) -> dict[str, Any]:
        self.ledger.record(
            business_id,
            "started",
            queue=self.controlled_queue,
            thread=threading.current_thread().name,
            thread_ident=threading.get_ident(),
            mode=mode,
        )

        if not self.inflight.acquire(business_id, timeout=60.0):
            self.ledger.record(business_id, "failed", reason="inflight_permit_timeout")
            return {"business_id": business_id, "outcome": "failed", "reason": "inflight_timeout"}

        try:
            cancel_event = self.cancellations.event(business_id)
            if cancel_event.is_set():
                self.ledger.record(business_id, "cancelled", reason="before_io")
                return {"business_id": business_id, "outcome": "cancelled"}

            if hold:
                self.ledger.record(business_id, "slow_io", kind="hold", thread=threading.current_thread().name)
                self._wait_hold(business_id, cancel_event)
            else:
                self.ledger.record(business_id, "io", duration=duration)
                self._interruptible_sleep(duration, cancel_event)

            if cancel_event.is_set():
                self.ledger.record(business_id, "cancelled", reason="during_io")
                return {"business_id": business_id, "outcome": "cancelled"}

            self.ledger.record(
                business_id,
                "completed",
                duration=duration,
                hold=hold,
                thread=threading.current_thread().name,
            )
            return {"business_id": business_id, "outcome": "completed"}

        except Exception as exc:  # pragma: no cover - defensive
            self.ledger.record(business_id, "failed", error=f"{type(exc).__name__}: {exc}")
            return {"business_id": business_id, "outcome": "failed", "error": repr(exc)}
        finally:
            self.inflight.release(business_id)

    def run_neighbor(self, business_id: str, duration: float = 0.02) -> dict[str, Any]:
        started_at = self.clock()
        self.ledger.record(
            business_id,
            "started",
            queue=self.neighbor_queue,
            thread=threading.current_thread().name,
            duration=duration,
        )
        try:
            time.sleep(max(0.0, duration))
            finished_at = self.clock()
            with self._neighbor_lock:
                self._neighbor_samples.append(NeighborSample(business_id, started_at, finished_at))
            self.ledger.record(
                business_id,
                "completed",
                queue=self.neighbor_queue,
                latency_ms=round((finished_at - started_at) * 1000, 3),
            )
            return {"business_id": business_id, "outcome": "completed"}
        except Exception as exc:  # pragma: no cover - defensive
            self.ledger.record(business_id, "failed", queue=self.neighbor_queue, error=repr(exc))
            return {"business_id": business_id, "outcome": "failed", "error": repr(exc)}
