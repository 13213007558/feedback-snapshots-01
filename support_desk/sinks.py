"""Shared outputs for the support-desk flow.

Two audiences, two sinks, one projection:

* :class:`PublicTicketSink` writes the whitelisted public envelope as JSONL
  ticket records.  Its bytes are exactly the canonical JSON bytes returned
  to the Flask client (one record per line).
* :class:`DiagnosticSink` keeps the raw openapi-core exception objects and
  full traceback text for internal diagnosis.  It is the only place where
  request values, internal response data and exception messages are retained.

The :class:`SupportPipeline` decides the emission order
(``public_first`` or ``diagnostic_first``) and records an ordered journal so
tests and the verification run can prove which public/internal output
happened first, in both directions.
"""

from __future__ import annotations

import itertools
import threading
import traceback
import uuid
from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from pathlib import Path
from typing import Any
from typing import Optional

from support_desk.contract import ContractIndex
from support_desk.redaction import ErrorContext
from support_desk.redaction import PublicError
from support_desk.redaction import build_public_error
from support_desk.redaction import canonical_json


class EmissionOrder(str, Enum):
    PUBLIC_FIRST = "public_first"
    DIAGNOSTIC_FIRST = "diagnostic_first"


PUBLIC_EVENT = "public_ticket"
INTERNAL_EVENT = "internal_diagnostic"


@dataclass(frozen=True)
class JournalEvent:
    seq: int
    kind: str
    incident_id: str


class EventJournal:
    """Process-local ordered log of sink emissions."""

    def __init__(self) -> None:
        self._events: list[JournalEvent] = []
        self._seq = itertools.count(1)
        self._lock = threading.Lock()

    def add(self, kind: str, incident_id: str) -> JournalEvent:
        with self._lock:
            event = JournalEvent(
                seq=next(self._seq), kind=kind, incident_id=incident_id
            )
            self._events.append(event)
            return event

    @property
    def events(self) -> tuple[JournalEvent, ...]:
        return tuple(self._events)

    def kinds_for_incident(self, incident_id: str) -> list[str]:
        return [
            event.kind
            for event in self._events
            if event.incident_id == incident_id
        ]


class PublicTicketSink:
    """Writes the shared outsourcing ticket (whitelist projection only)."""

    def __init__(
        self,
        jsonl_path: Optional[Path | str] = None,
        journal: Optional[EventJournal] = None,
    ) -> None:
        self.path = Path(jsonl_path) if jsonl_path is not None else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.journal = journal or EventJournal()
        self.records: list[dict[str, Any]] = []
        self.raw_lines: list[bytes] = []

    def record(self, envelope: dict[str, Any], incident_id: str) -> bytes:
        line = canonical_json(envelope).encode("utf-8") + b"\n"
        self.records.append(envelope)
        self.raw_lines.append(line)
        if self.path is not None:
            with open(self.path, "ab") as handle:
                handle.write(line)
                handle.flush()
        self.journal.add(PUBLIC_EVENT, incident_id)
        return line


@dataclass
class DiagnosticRecord:
    incident_id: str
    stage: str
    method: str
    path: str
    request_media_type: Optional[str]
    response_media_type: Optional[str]
    response_status: Optional[int]
    errors: list[BaseException] = field(default_factory=list)
    traceback_text: str = ""


class DiagnosticSink:
    """Internal diagnostics: raw exception objects plus full tracebacks."""

    def __init__(self, journal: Optional[EventJournal] = None) -> None:
        self.journal = journal or EventJournal()
        self.records: list[DiagnosticRecord] = []

    def record(
        self,
        *,
        incident_id: str,
        errors: list[BaseException],
        context: ErrorContext,
        stage: str,
    ) -> DiagnosticRecord:
        traceback_parts: list[str] = []
        for error in errors:
            traceback_parts.append(
                "".join(
                    traceback.format_exception(
                        type(error), error, error.__traceback__
                    )
                )
            )
        diagnostic = DiagnosticRecord(
            incident_id=incident_id,
            stage=stage,
            method=context.method,
            path=context.path,
            request_media_type=context.request_media_type,
            response_media_type=context.response_media_type,
            response_status=context.response_status,
            errors=list(errors),
            traceback_text="\n".join(traceback_parts),
        )
        self.records.append(diagnostic)
        self.journal.add(INTERNAL_EVENT, incident_id)
        return diagnostic


@dataclass
class PipelineOutcome:
    incident_id: str
    envelope: dict[str, Any]
    public_error: PublicError
    ticket_line: bytes
    diagnostic: DiagnosticRecord


class SupportPipeline:
    """Coordinates the shared public projection and internal diagnostics."""

    def __init__(
        self,
        contract: ContractIndex,
        *,
        ticket_path: Optional[Path | str] = None,
        order: EmissionOrder | str = EmissionOrder.PUBLIC_FIRST,
        journal: Optional[EventJournal] = None,
    ) -> None:
        self.contract = contract
        self.order = EmissionOrder(order)
        self.journal = journal or EventJournal()
        self.tickets = PublicTicketSink(ticket_path, self.journal)
        self.diagnostics = DiagnosticSink(self.journal)
        self._incident_seq = itertools.count(1)

    def handle(
        self, errors: list[BaseException], context: ErrorContext
    ) -> PipelineOutcome:
        incident_id = (
            f"INC-{next(self._incident_seq):04d}-{uuid.uuid4().hex[:8]}"
        )
        public_error = build_public_error(errors, context, self.contract)
        envelope = public_error.to_envelope()

        if self.order is EmissionOrder.PUBLIC_FIRST:
            ticket_line = self.tickets.record(envelope, incident_id)
            diagnostic = self.diagnostics.record(
                incident_id=incident_id,
                errors=errors,
                context=context,
                stage=public_error.stage,
            )
        else:
            diagnostic = self.diagnostics.record(
                incident_id=incident_id,
                errors=errors,
                context=context,
                stage=public_error.stage,
            )
            ticket_line = self.tickets.record(envelope, incident_id)

        return PipelineOutcome(
            incident_id=incident_id,
            envelope=envelope,
            public_error=public_error,
            ticket_line=ticket_line,
            diagnostic=diagnostic,
        )
