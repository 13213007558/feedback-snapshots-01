from __future__ import annotations

import copy
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class DrainPhase:
    """
    Stable phase codes used by drain diagnostics.

    Diagnostics emitted while draining identify subscriptions only by their
    subscription code (the stable ``S<sid>`` default or an explicit code) and
    activity only by these phase codes. Subject names, message payloads and
    header values are never recorded here.
    """

    DRAIN_START = "DRAIN_START"
    UNSUB_SENT = "UNSUB_SENT"
    DELIVERY_QUEUED = "DELIVERY_QUEUED"
    CALLBACK_STARTED = "CB_START"
    CALLBACK_COMPLETED = "CB_DONE"
    CALLBACK_FAILED = "CB_ERROR"
    CALLBACK_CANCELLED = "CB_CANCELLED"
    QUEUE_JOINED = "QUEUE_JOINED"
    SUB_PROCESSING_STOPPED = "SUB_STOPPED"
    SUBSCRIPTION_REMOVED = "SUB_REMOVED"
    DRAIN_TIMEOUT = "DRAIN_TIMEOUT"
    DRAIN_COMPLETED = "DRAIN_DONE"
    PUBLISH_ACCEPTED = "PUB_ACCEPTED"
    PUBLISH_WRITTEN = "PUB_WRITTEN"
    PUBLISH_FLUSHED = "PUB_FLUSHED"
    PUBLISH_REJECTED = "PUB_REJECTED"


CONNECTION_MODE = "connection"
SUBSCRIPTION_MODE = "subscription"

# Set while a subscription callback is running so a result publish issued from
# inside that callback can be attributed to the originating subscription code.
# asyncio copies the context per task, so the value never leaks between the
# per-subscription processor tasks.
active_callback_sub: ContextVar[Optional[str]] = ContextVar("nats_drain_active_sub", default=None)


@dataclass
class DrainEvent:
    seq: int
    phase: str
    sub: Optional[str] = None
    pub: Optional[str] = None

    def code(self) -> str:
        parts = [self.phase]
        if self.sub is not None:
            parts.append(f"SUB={self.sub}")
        if self.pub is not None:
            parts.append(f"PUB={self.pub}")
        return " ".join(parts)


@dataclass
class PublishOutcome:
    """Transport outcome of one publish attributed to a draining callback."""

    code: str
    sub: Optional[str]
    phase: str = DrainPhase.PUBLISH_ACCEPTED
    written: bool = False
    flushed: bool = False


@dataclass
class SubscriptionDrainReport:
    """Per-subscription drain state expressed only with codes and counters."""

    code: str
    sid: int = 0
    deliveries: int = 0
    callbacks_started: int = 0
    callbacks_completed: int = 0
    callbacks_failed: int = 0
    callbacks_cancelled: int = 0
    last_phase: str = DrainPhase.DRAIN_START
    drain_timed_out: bool = False
    removed: bool = False
    publishes: List[PublishOutcome] = field(default_factory=list)

    @property
    def callbacks_in_flight(self) -> int:
        return self.callbacks_started - self.callbacks_completed - self.callbacks_failed - self.callbacks_cancelled

    @property
    def has_unconfirmed_publish(self) -> bool:
        return any(not publish.flushed for publish in self.publishes)

    @property
    def needs_upstream_redelivery(self) -> bool:
        """
        True when the subscription has work whose result outcome is unknown at
        the snapshot: a callback that started but never reached a terminal
        phase, or a result publish that was accepted but not confirmed flushed
        to the transport.
        """
        return self.callbacks_in_flight > 0 or self.has_unconfirmed_publish


@dataclass
class DrainReceipt:
    """Code-only drain report for one connection- or subscription-level drain."""

    mode: str
    timed_out: bool
    timeout: Optional[float]
    events: List[DrainEvent]
    subscriptions: List[SubscriptionDrainReport]

    def redelivery_codes(self) -> List[str]:
        """Subscription codes whose in-flight results may need upstream redelivery."""
        return [report.code for report in self.subscriptions if report.needs_upstream_redelivery]

    def code_trace(self) -> List[str]:
        """Ordered ``PHASE SUB=.. PUB=..`` diagnostic lines."""
        return [event.code() for event in self.events]

    def snapshot(self) -> "DrainReceipt":
        return copy.deepcopy(self)

    def render(self) -> str:
        timeout_text = "-" if self.timeout is None else f"{self.timeout:g}"
        lines = [
            f"NATS_DRAIN_RECEIPT mode={self.mode} timed_out={int(self.timed_out)} " f"timeout={timeout_text}",
        ]
        for report in self.subscriptions:
            if report.publishes:
                pubs = ",".join(f"{publish.code}:{publish.phase}" for publish in report.publishes)
            else:
                pubs = "-"
            lines.append(
                f"  SUB={report.code} sid={report.sid} last={report.last_phase} "
                f"delivered={report.deliveries} cb_start={report.callbacks_started} "
                f"cb_done={report.callbacks_completed} cb_error={report.callbacks_failed} "
                f"cb_cancel={report.callbacks_cancelled} timed_out={int(report.drain_timed_out)} "
                f"removed={int(report.removed)} pubs=[{pubs}] "
                f"redeliver={int(report.needs_upstream_redelivery)}"
            )
        return "\n".join(lines)


class DrainTracer:
    """
    Asyncio-single-threaded ledger of code-only drain events and per-subscription
    reports. The client owns one tracer for its lifetime; each drain operation
    builds a scoped :class:`DrainReceipt` snapshot.
    """

    def __init__(self) -> None:
        self.events: List[DrainEvent] = []
        self._reports: Dict[str, SubscriptionDrainReport] = {}
        self._pub_seq = 0
        self._event_seq = 0

    def report(self, code: str, sid: int = 0) -> SubscriptionDrainReport:
        report = self._reports.get(code)
        if report is None:
            report = SubscriptionDrainReport(code=code, sid=sid)
            self._reports[code] = report
        elif sid:
            report.sid = sid
        return report

    def event(
        self,
        phase: str,
        sub: Optional[str] = None,
        pub: Optional[str] = None,
    ) -> DrainEvent:
        self._event_seq += 1
        event = DrainEvent(seq=self._event_seq, phase=phase, sub=sub, pub=pub)
        self.events.append(event)
        if sub is not None:
            report = self._reports.get(sub)
            if report is not None:
                report.last_phase = phase
        return event

    def delivery(self, code: str, sid: int) -> None:
        report = self.report(code, sid)
        report.deliveries += 1
        self.event(DrainPhase.DELIVERY_QUEUED, sub=code)

    def callback_started(self, code: str) -> None:
        report = self.report(code)
        report.callbacks_started += 1
        self.event(DrainPhase.CALLBACK_STARTED, sub=code)

    def callback_completed(self, code: str) -> None:
        report = self.report(code)
        report.callbacks_completed += 1
        self.event(DrainPhase.CALLBACK_COMPLETED, sub=code)

    def callback_failed(self, code: str) -> None:
        report = self.report(code)
        report.callbacks_failed += 1
        self.event(DrainPhase.CALLBACK_FAILED, sub=code)

    def callback_cancelled(self, code: str) -> None:
        report = self.report(code)
        report.callbacks_cancelled += 1
        self.event(DrainPhase.CALLBACK_CANCELLED, sub=code)

    def subscription_removed(self, code: str) -> None:
        report = self.report(code)
        report.removed = True
        self.event(DrainPhase.SUBSCRIPTION_REMOVED, sub=code)

    def mark_timeout(self, code: Optional[str] = None) -> None:
        if code is not None:
            self.report(code).drain_timed_out = True
        self.event(DrainPhase.DRAIN_TIMEOUT, sub=code)

    def new_publish(self, sub_code: Optional[str]) -> PublishOutcome:
        self._pub_seq += 1
        record = PublishOutcome(code=f"P{self._pub_seq}", sub=sub_code)
        if sub_code is not None:
            self.report(sub_code).publishes.append(record)
        self.event(DrainPhase.PUBLISH_ACCEPTED, sub=sub_code, pub=record.code)
        return record

    def publish_written(self, record: PublishOutcome) -> None:
        record.written = True
        record.phase = DrainPhase.PUBLISH_WRITTEN
        self.event(DrainPhase.PUBLISH_WRITTEN, sub=record.sub, pub=record.code)

    def publish_flushed(self, record: PublishOutcome) -> None:
        record.flushed = True
        record.phase = DrainPhase.PUBLISH_FLUSHED
        self.event(DrainPhase.PUBLISH_FLUSHED, sub=record.sub, pub=record.code)

    def publish_rejected(self, sub_code: Optional[str]) -> None:
        self.event(DrainPhase.PUBLISH_REJECTED, sub=sub_code)

    def build_receipt(
        self,
        mode: str,
        timed_out: bool,
        timeout: Optional[float],
        codes: Optional[List[str]] = None,
        since_seq: int = 0,
    ) -> DrainReceipt:
        if codes is None:
            codes = list(self._reports.keys())
        reports = [self._reports[code] for code in codes if code in self._reports]
        if codes is not None:
            events = [
                event for event in self.events if event.seq > since_seq and (event.sub is None or event.sub in codes)
            ]
        else:
            events = [event for event in self.events if event.seq > since_seq]
        return DrainReceipt(
            mode=mode,
            timed_out=timed_out,
            timeout=timeout,
            events=events,
            subscriptions=reports,
        )
