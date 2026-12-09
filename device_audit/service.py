"""Device-group audit service with same-PID scoped temporary audit.

The service owns three Loguru destinations:

* ``public``    -- every accepted request of every group (the public log);
* ``standing`` -- the permanent audit with its fixed historical group scope;
* ``temp``      -- a scoped temporary audit attached only while an operator
                   enables it for exactly one device group.

Routing is decided from an immutable :class:`~device_audit.rules.RuleSnapshot`
captured at acceptance time and carried in the Loguru record's ``extra``.
Per-sink filters only read that frozen decision, so a rule switch with a
backlog cannot re-route queued records.

Revocation is linearizable with respect to acceptance: an
:class:`_AcceptBarrier` lets accepts run concurrently as read leases covering
snapshot capture through Loguru dispatch, while revoke takes the exclusive
barrier after publishing the revoked rule.  It therefore removes the temp
handler only after every accept that captured the old snapshot has finished
dispatching; ``Handler.stop`` then drains the handler queue and joins its
writer thread.  Every accepted scoped number is collected before revoke
returns.
"""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional, Sequence

from .ledger import AcceptanceLedger, DeliveryLedger, ReconciliationReport
from .rules import (
    DEST_PUBLIC,
    DEST_STANDING,
    DEST_TEMP,
    RuleTable,
)
from .sinks import OutputSink

__all__ = [
    "DEST_PUBLIC",
    "DEST_STANDING",
    "DEST_TEMP",
    "DeviceAuditService",
    "ServiceClosedError",
    "AcceptanceOutcome",
    "TempScope",
    "RevocationResult",
    "create_service_logger",
]

AUDIT_FORMAT = "{message}"


class ServiceClosedError(RuntimeError):
    """Raised when the service is used after ``close()``."""


def create_service_logger():
    """Create an isolated Loguru logger backed by a fresh :class:`Core`.

    The public ``loguru.logger`` is a process-wide singleton; an isolated
    logger lets a service (and independent probes) own exactly its handlers
    and writer threads without touching other logging configuration.  This
    mirrors the reset used by Loguru's own test suite.
    """
    from loguru._logger import Core, Logger

    return Logger(Core(), None, 0, False, False, False, False, True, [], {})


class _AcceptBarrier:
    """Reader/writer barrier around the accept decision and dispatch.

    Accepts hold a shared read lease for the whole snapshot->dispatch critical
    section.  A revocation takes the exclusive side: it marks the barrier
    writing (new accepts wait) and waits for all outstanding read leases.
    """

    def __init__(self):
        self._condition = threading.Condition(threading.RLock())
        self._readers = 0
        self._writing = False

    @contextmanager
    def read_lease(self):
        with self._condition:
            while self._writing:
                self._condition.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._condition:
                self._readers -= 1
                if self._readers == 0:
                    self._condition.notify_all()

    @contextmanager
    def exclusive(self, timeout: Optional[float] = None):
        acquired = True
        with self._condition:
            self._writing = True
            if self._readers > 0:
                acquired = self._condition.wait_for(
                    lambda: self._readers == 0, timeout=timeout
                )
            if not acquired:
                self._writing = False
                self._condition.notify_all()
                raise TimeoutError("accept leases did not quiesce within %.1fs" % timeout)
        try:
            yield
        finally:
            with self._condition:
                self._writing = False
                self._condition.notify_all()


@dataclass(frozen=True)
class AcceptanceOutcome:
    request_id: str
    global_seq: int
    group: str
    group_seq: int
    rule_version: int
    planned: tuple
    pid: int


@dataclass(frozen=True)
class TempScope:
    group: str
    handler_id: int
    rule_version: int
    pid: int


@dataclass(frozen=True)
class RevocationResult:
    group: Optional[str]
    handler_id: Optional[int]
    rule_version: int
    pid: int
    drained: bool


class DeviceAuditService:
    """Thread-safe device-group audit router and reconciliation front door."""

    def __init__(
        self,
        *,
        logger=None,
        standing_groups: Sequence[str] = (),
        state_dir: Optional[os.PathLike] = None,
        enqueue: bool = True,
        sink_delays: Optional[Dict[str, float]] = None,
        use_files: bool = True,
    ):
        self.pid = os.getpid()
        self._logger = logger if logger is not None else create_service_logger()
        self._uses_external_logger = logger is not None
        self._enqueue = bool(enqueue)
        self._state_dir = Path(state_dir) if state_dir is not None else None
        if self._state_dir is not None:
            self._state_dir.mkdir(parents=True, exist_ok=True)
        self._use_files = bool(use_files) and self._state_dir is not None
        delays = dict(sink_delays or {})
        self._delays = {
            DEST_PUBLIC: float(delays.get(DEST_PUBLIC, 0.0)),
            DEST_STANDING: float(delays.get(DEST_STANDING, 0.0)),
            DEST_TEMP: float(delays.get(DEST_TEMP, 0.0)),
        }

        self.rules = RuleTable(standing_groups=list(standing_groups))
        self.acceptance = AcceptanceLedger(pid=self.pid)
        self.deliveries = DeliveryLedger()
        self._barrier = _AcceptBarrier()
        self._control_lock = threading.RLock()
        self._closed = False

        self._sinks: Dict[str, OutputSink] = {}
        self._handler_ids: Dict[str, int] = {}
        self._temp_group: Optional[str] = None

        self._add_permanent_destination(DEST_PUBLIC)
        self._add_permanent_destination(DEST_STANDING)

    # ------------------------------------------------------------------ setup

    def _jsonl_path(self, destination: str) -> Optional[Path]:
        if not self._use_files or self._state_dir is None:
            return None
        return self._state_dir / ("%s.jsonl" % destination)

    def _make_sink(self, destination: str) -> OutputSink:
        return OutputSink(
            destination,
            self.deliveries,
            path=self._jsonl_path(destination),
            delay_seconds=self._delays.get(destination, 0.0),
        )

    @staticmethod
    def _route_filter(flag: str) -> Callable[[dict], bool]:
        def filter_record(record: dict) -> bool:
            extra = record.get("extra") or {}
            return bool(extra.get(flag, False))

        filter_record.__name__ = "route_filter_%s" % flag
        return filter_record

    def _add_handler(self, destination: str, sink: OutputSink, filter_func) -> int:
        return self._logger.add(
            sink,
            level="INFO",
            format=AUDIT_FORMAT,
            filter=filter_func,
            serialize=True,
            enqueue=self._enqueue,
            catch=True,
            colorize=False,
        )

    def _add_permanent_destination(self, destination: str) -> None:
        sink = self._make_sink(destination)
        self._sinks[destination] = sink
        flag = "audit_route_%s" % destination
        handler_id = self._add_handler(destination, sink, self._route_filter(flag))
        self._handler_ids[destination] = handler_id

    # ------------------------------------------------------------- acceptance

    def accept(
        self,
        group: str,
        message: Optional[str] = None,
        *,
        request_id: Optional[str] = None,
        payload: Optional[dict] = None,
    ) -> AcceptanceOutcome:
        """Accept one device request and route it per the current rule snapshot.

        The sequence number and routing plan are fixed here, synchronously,
        inside a read lease that also covers the Loguru dispatch.  The call
        returns once the record has been handed to every matching handler
        (and queued when ``enqueue=True``).
        """
        if not isinstance(group, str) or not group.strip():
            raise ValueError("group must be a non-empty device-group string")
        group = group.strip()

        with self._barrier.read_lease():
            if self._closed:
                raise ServiceClosedError("DeviceAuditService is closed")

            snapshot = self.rules.snapshot()
            record = self.acceptance.register(group, snapshot, request_id=request_id)
            planned = record.planned

            extra_fields = {
                "audit_request_id": record.request_id,
                "audit_global_seq": record.global_seq,
                "audit_group": record.group,
                "audit_group_seq": record.group_seq,
                "audit_rule_version": record.rule_version,
                "audit_route_%s" % DEST_PUBLIC: DEST_PUBLIC in planned,
                "audit_route_%s" % DEST_STANDING: DEST_STANDING in planned,
                "audit_route_%s" % DEST_TEMP: DEST_TEMP in planned,
            }
            if payload:
                for key, value in payload.items():
                    extra_fields["audit_payload_%s" % key] = value

            if message is None:
                message = (
                    "device request accepted group=%s group_seq=%d request_id=%s "
                    "rule_version=%d routes=%s"
                    % (
                        record.group,
                        record.group_seq,
                        record.request_id,
                        record.rule_version,
                        ",".join(planned) or "-",
                    )
                )

            bound = self._logger.bind(**extra_fields)
            bound.info(message)

            return AcceptanceOutcome(
                request_id=record.request_id,
                global_seq=record.global_seq,
                group=record.group,
                group_seq=record.group_seq,
                rule_version=record.rule_version,
                planned=planned,
                pid=self.pid,
            )

    # ------------------------------------------------------- temporary audit

    @property
    def temp_group(self) -> Optional[str]:
        return self._temp_group

    @property
    def rule_version(self) -> int:
        return self.rules.snapshot().version

    def enable_temporary_audit(self, group: str) -> TempScope:
        """Attach the scoped temp output and publish the group rule.

        The handler is installed first; the rule version is published only
        afterwards, so no record can be routed to a missing destination.
        """
        if self._closed:
            raise ServiceClosedError("DeviceAuditService is closed")
        if not isinstance(group, str) or not group.strip():
            raise ValueError("group must be a non-empty device-group string")
        group = group.strip()
        with self._control_lock:
            if DEST_TEMP in self._handler_ids:
                raise RuntimeError(
                    "temporary audit already active for group=%r; revoke it first"
                    % self._temp_group
                )
            sink = self._make_sink(DEST_TEMP)
            self._sinks[DEST_TEMP] = sink
            handler_id = self._add_handler(
                DEST_TEMP, sink, self._route_filter("audit_route_temp")
            )
            self._handler_ids[DEST_TEMP] = handler_id
            snapshot = self.rules.enable_temp(group)
            self._temp_group = group
            return TempScope(
                group=group,
                handler_id=handler_id,
                rule_version=snapshot.version,
                pid=self.pid,
            )

    def revoke_temporary_audit(
        self, *, quiesce_timeout: float = 30.0
    ) -> Optional[RevocationResult]:
        """Revoke the scoped temp audit in this same PID and drain it."""
        with self._control_lock:
            return self._revoke_locked(quiesce_timeout=quiesce_timeout)

    def _revoke_locked(self, *, quiesce_timeout: float) -> Optional[RevocationResult]:
        handler_id = self._handler_ids.pop(DEST_TEMP, None)
        sink = self._sinks.pop(DEST_TEMP, None)
        previous_group = self._temp_group
        snapshot = self.rules.revoke_temp()
        self._temp_group = None

        if handler_id is None:
            return None

        # Exclusive barrier: wait for accepts still dispatching under the old
        # snapshot and block new accepts until the handler is removed+drained.
        with self._barrier.exclusive(timeout=quiesce_timeout):
            # remove() marks the handler stopped, enqueues the sentinel and
            # joins the writer after every queued record reached the sink.
            self._logger.remove(handler_id)
        if sink is not None:
            sink.close()
        return RevocationResult(
            group=previous_group,
            handler_id=handler_id,
            rule_version=snapshot.version,
            pid=self.pid,
            drained=True,
        )

    # ------------------------------------------------------------ operations

    def get_sink(self, destination: str) -> Optional[OutputSink]:
        return self._sinks.get(destination)

    def set_output_delay(self, destination: str, seconds: float) -> None:
        sink = self._sinks.get(destination)
        if sink is None:
            raise KeyError("destination %r has no active sink" % destination)
        sink.set_delay(seconds)
        self._delays[destination] = float(seconds)

    def block_output(self, destination: str) -> None:
        sink = self._sinks.get(destination)
        if sink is None:
            raise KeyError("destination %r has no active sink" % destination)
        sink.block()

    def release_output(self, destination: str) -> None:
        sink = self._sinks.get(destination)
        if sink is not None:
            sink.release()

    def drain(self, *, timeout: Optional[float] = 30.0) -> None:
        """Wait for all queued records of the service handlers to be written."""
        self._logger.complete()
        deadline = None if timeout is None else time.monotonic() + timeout
        self._wait_for_delivery_quiescence(deadline)

    def _wait_for_delivery_quiescence(self, deadline: Optional[float]) -> None:
        expected = sum(len(r.planned) for r in self.acceptance.accepted())
        while True:
            delivered = len(self.deliveries.all_entries())
            if delivered >= expected:
                return
            if deadline is not None and time.monotonic() >= deadline:
                return
            time.sleep(0.005)

    def query(self, **kwargs):
        return self.deliveries.query(**kwargs)

    def numbers(self, destination: str, group: Optional[str] = None):
        return self.deliveries.numbers(destination, group)

    def reconcile(self) -> ReconciliationReport:
        return self.deliveries.reconcile(self.acceptance.accepted(), pid=self.pid)

    def status(self) -> dict:
        report = self.reconcile()
        return {
            "pid": self.pid,
            "rule_version": self.rule_version,
            "temp_group": self._temp_group,
            "handlers": dict(self._handler_ids),
            "accepted_total": self.acceptance.total,
            "delivered_total": len(self.deliveries.all_entries()),
            "sink_write_counts": {
                name: sink.write_count for name, sink in self._sinks.items()
            },
            "slow": {
                name: sink.get_delay() for name, sink in self._sinks.items()
            },
            "blocked": {
                name: sink.blocked for name, sink in self._sinks.items()
            },
            "reconcile_ok": report.ok,
        }

    def close(self) -> None:
        with self._control_lock:
            if self._closed:
                return
            self._closed = True
            try:
                if DEST_TEMP in self._handler_ids:
                    try:
                        self._revoke_locked(quiesce_timeout=30.0)
                    except TimeoutError:
                        for sink in self._sinks.values():
                            sink.release()
                with self._barrier.exclusive(timeout=30.0):
                    for destination, handler_id in list(self._handler_ids.items()):
                        if destination == DEST_TEMP:
                            continue
                        try:
                            self._logger.remove(handler_id)
                        except ValueError:
                            pass
                for sink in list(self._sinks.values()):
                    sink.close()
            finally:
                self._handler_ids.clear()
                self._sinks.clear()

    def __enter__(self) -> "DeviceAuditService":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
