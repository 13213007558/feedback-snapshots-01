"""
The original gateway accounting logic, kept to demonstrate the two bugs.

This intentionally mirrors the broken behaviour the incident exposed so tests
can contrast it against :mod:`AttributionEngine`:

1. Every header block carrying ``:status`` is booked as a "final response",
   so a 1XX provisional response is counted as a committed response.
2. A connection-level close is propagated onto every still-open stream, so the
   single GOAWAY overwrites each stream's own (or missing) completion record.
3. Both the ``stream_ended`` object attached to a headers/data event and the
   standalone ``StreamEnded`` are counted, doubling graceful completions.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from h2.events import (
    ConnectionTerminated,
    DataReceived,
    Event,
    InformationalResponseReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
)


@dataclass
class NaiveGatewayReport:
    """The (wrong) counters the legacy gateway would produce."""

    final_responses: int = 0
    provisional_responses: int = 0
    graceful_completions: int = 0
    peer_resets: int = 0
    streams_closed_by_connection: list[int] = field(default_factory=list)
    stream_verdicts: dict[int, str] = field(default_factory=dict)

    def verdict(self, stream_id: int) -> str:
        return self.stream_verdicts[stream_id]


class NaiveGateway:
    """A faithful re-implementation of the legacy gateway's event handling."""

    def __init__(self) -> None:
        self._report = NaiveGatewayReport()
        self._open_streams: set[int] = set()

    def ingest(self, events: list[Event]) -> NaiveGatewayReport:
        for event in events:
            self._ingest_event(event)
        return self._report

    def _ingest_event(self, event: Event) -> None:
        if isinstance(event, InformationalResponseReceived):
            # Bug 1: provisional headers are booked like a final response.
            self._report.provisional_responses += 1
            self._report.final_responses += 1
            self._open_streams.add(event.stream_id)
            self._report.stream_verdicts[event.stream_id] = "committed_response"
            return
        if isinstance(event, ResponseReceived):
            self._report.final_responses += 1
            self._open_streams.add(event.stream_id)
            self._report.stream_verdicts[event.stream_id] = "committed_response"
            self._count_attached_end(event)
            return
        if isinstance(event, DataReceived):
            self._open_streams.add(event.stream_id)
            self._count_attached_end(event)
            return
        if isinstance(event, TrailersReceived):
            self._count_attached_end(event)
            return
        if isinstance(event, StreamEnded):
            # Bug 3: standalone completion is counted even when the attached
            # stream_ended of the same frame was already counted.
            self._report.graceful_completions += 1
            self._open_streams.discard(event.stream_id)
            self._report.stream_verdicts[event.stream_id] = "completed"
            return
        if isinstance(event, StreamReset):
            self._report.peer_resets += 1
            self._open_streams.discard(event.stream_id)
            self._report.stream_verdicts[event.stream_id] = "reset"
            return
        if isinstance(event, ConnectionTerminated):
            # Bug 2: one connection close stamps a verdict on every open stream.
            for stream_id in sorted(self._open_streams):
                self._report.streams_closed_by_connection.append(stream_id)
                self._report.stream_verdicts[stream_id] = "failed_from_connection_close"
            self._open_streams.clear()
            return

    def _count_attached_end(self, event: DataReceived | ResponseReceived | TrailersReceived) -> None:
        if event.stream_ended is not None:
            self._report.graceful_completions += 1
            self._open_streams.discard(event.stream_id)
            self._report.stream_verdicts[event.stream_id] = "completed"
