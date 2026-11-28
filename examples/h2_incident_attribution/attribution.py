"""
Incident attribution rebuilt from the real events an h2 receiver emits.

The gateway this module replaces made two accounting mistakes:

1. It treated an ``InformationalResponseReceived`` (a 1XX provisional header
   block, for example ``103``) as the final response of a stream.
2. When the connection ended it overwrote the per-stream completion records
   with one connection-level verdict, so several distinct stream outcomes were
   collapsed into a single "connection closed" conclusion.

This module keeps the evidence of every stream separate and only accepts
stream-level conclusions that h2 itself reports as stream-level events:

* ``InformationalResponseReceived`` proves provisional headers only.
* ``ResponseReceived`` proves the final header block and carries the final
  status code.
* ``DataReceived`` proves response body bytes.
* ``TrailersReceived`` proves trailers.
* ``StreamEnded`` (a standalone event, or the same object attached as
  ``stream_ended`` on a headers/data event) proves a graceful peer end.
* ``StreamReset`` proves a peer ``RST_STREAM``.
* ``ConnectionTerminated`` proves a connection-level ``GOAWAY`` only; it is
  never used to infer the business conclusion of an individual stream.

Everything that was not actually observed stays ``UNKNOWN`` rather than being
guessed from the connection shutdown.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from h2.errors import ErrorCodes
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

_STATUS_NAME = b":status"


class Outcome(str, Enum):
    """The business conclusion that is actually supported by the evidence."""

    COMPLETED = "completed"
    """The peer ended the stream gracefully and a final response was seen."""

    RESET_BY_PEER = "reset_by_peer"
    """The peer sent RST_STREAM before any graceful end was observed."""

    PROVISIONAL_ONLY = "provisional_only"
    """Only 1XX provisional headers were observed while the stream was open."""

    UNKNOWN = "unknown"
    """No stream-level terminal signal was observed; do not guess.

    This deliberately includes a stream that had reached provisional headers
    when the connection ended: the provisional header block is evidence about
    what was observed, not a business conclusion, so the outcome stays unknown
    rather than being inferred from the connection-level GOAWAY.
    """


class TerminalKind(str, Enum):
    """How a stream reached a terminal state, according to h2."""

    GRACEFUL_END = "graceful_end"
    PEER_RESET = "peer_reset"
    NONE = "none"


class StreamEndedOrigin(str, Enum):
    """Where a graceful StreamEnded signal was observed."""

    ATTACHED = "attached_stream_ended"
    STANDALONE = "standalone_stream_ended"
    NONE = "none"


@dataclass
class StreamEvidence:
    """Everything h2 reported about one stream, kept separate from all others."""

    stream_id: int
    provisional_statuses: list[int] = field(default_factory=list)
    final_status: int | None = None
    data_chunks: int = 0
    data_bytes: int = 0
    trailers: int = 0
    terminal: TerminalKind = TerminalKind.NONE
    stream_ended_origin: StreamEndedOrigin = StreamEndedOrigin.NONE
    reset_error_code: ErrorCodes | int | None = None
    remote_reset: bool | None = None

    @property
    def has_final_headers(self) -> bool:
        return self.final_status is not None

    @property
    def is_terminated(self) -> bool:
        return self.terminal is not TerminalKind.NONE

    def conclusion(self, connection_open: bool = True) -> Outcome:
        """Derive the per-stream conclusion from this stream's evidence only.

        While the connection is open a stream that only reached provisional
        headers is reported as :attr:`Outcome.PROVISIONAL_ONLY`. Once the
        connection has ended without a stream-level terminal signal the same
        stream is :attr:`Outcome.UNKNOWN`: the connection close is not allowed
        to decide the stream's business result.
        """
        if self.terminal is TerminalKind.PEER_RESET:
            return Outcome.RESET_BY_PEER
        if self.terminal is TerminalKind.GRACEFUL_END and self.has_final_headers:
            return Outcome.COMPLETED
        if self.terminal is TerminalKind.NONE and connection_open:
            if self.provisional_statuses and not self.has_final_headers:
                return Outcome.PROVISIONAL_ONLY
            return Outcome.UNKNOWN
        return Outcome.UNKNOWN


@dataclass
class ConnectionEvidence:
    """The connection-level record, kept from overwriting stream records."""

    terminated: bool = False
    goaway_error_code: ErrorCodes | int | None = None
    goaway_last_stream_id: int | None = None
    goaway_additional_data: bytes | None = None


@dataclass
class AttributionSnapshot:
    """An immutable view of the attribution state at one point in time."""

    streams: dict[int, StreamEvidence]
    connection: ConnectionEvidence
    duplicate_terminations_ignored: int

    def stream(self, stream_id: int) -> StreamEvidence:
        return self.streams[stream_id]

    def outcomes(self) -> dict[int, Outcome]:
        return {
            stream_id: evidence.conclusion(self.connection.terminated is False)
            for stream_id, evidence in self.streams.items()
        }

    def unresolved_stream_ids(self) -> list[int]:
        """Streams whose business conclusion is still unknown."""
        connection_open = self.connection.terminated is False
        return [
            stream_id
            for stream_id, evidence in self.streams.items()
            if evidence.conclusion(connection_open) is Outcome.UNKNOWN
        ]


def _status_from_headers(headers: list[tuple[bytes, bytes]]) -> int | None:
    """Read the numeric ``:status`` pseudo-header from an h2 header list."""
    for name, value in headers:
        if name == _STATUS_NAME:
            return int(value)
    return None


class AttributionEngine:
    """Build per-stream attribution from the events h2 returns from receive_data.

    Feed the full event list of every :meth:`H2Connection.receive_data` call to
    :meth:`ingest`. The engine is idempotent: the same logical terminal signal
    observed twice (the attached ``stream_ended`` object plus its standalone
    counterpart, or a replayed event batch) is counted once.
    """

    def __init__(self) -> None:
        self._streams: dict[int, StreamEvidence] = {}
        self._connection = ConnectionEvidence()
        # Duplicate terminal signals observed inside a real receive_data call
        # (an attached stream_ended plus its standalone twin). Re-delivering an
        # already processed batch is idempotent and does not move this counter.
        self._duplicate_terminations_ignored = 0
        # Stream IDs whose terminal signal has already been recorded, so a
        # repeated observation never overwrites the first completion/reset.
        self._terminal_seen: set[int] = set()
        self._batch_graceful: set[int] = set()
        self._batch_reset: set[int] = set()

    @property
    def duplicate_terminations_ignored(self) -> int:
        return self._duplicate_terminations_ignored

    def ingest(self, events: list[Event]) -> AttributionSnapshot:
        """Process one receive_data event list and return the current snapshot."""
        # h2 emits the standalone StreamEnded in the same receive_data call as
        # the event whose stream_ended attribute points at it. Track the
        # attached objects and per-stream terminals of this batch so the two
        # references merge into one terminal signal.
        self._batch_graceful = set()
        self._batch_reset = set()
        attached_stream_ends = {
            id(event.stream_ended)
            for event in events
            if getattr(event, "stream_ended", None) is not None
        }
        for event in events:
            self._ingest_event(event, attached_stream_ends)
        return self.snapshot()

    def _ingest_event(
        self,
        event: Event,
        attached_stream_ends: set[int],
    ) -> None:
        if isinstance(event, InformationalResponseReceived):
            evidence = self._stream(event.stream_id)
            status = _status_from_headers(event.headers)
            if status is not None:
                evidence.provisional_statuses.append(status)
            return
        if isinstance(event, ResponseReceived):
            evidence = self._stream(event.stream_id)
            evidence.final_status = _status_from_headers(event.headers)
            self._record_graceful_end(event.stream_ended, evidence, attached_stream_ends)
            return
        if isinstance(event, DataReceived):
            evidence = self._stream(event.stream_id)
            evidence.data_chunks += 1
            evidence.data_bytes += event.flow_controlled_length
            self._record_graceful_end(event.stream_ended, evidence, attached_stream_ends)
            return
        if isinstance(event, TrailersReceived):
            evidence = self._stream(event.stream_id)
            evidence.trailers += 1
            self._record_graceful_end(event.stream_ended, evidence, attached_stream_ends)
            return
        if isinstance(event, StreamEnded):
            if id(event) in attached_stream_ends:
                # The same object was already handled via its parent event.
                if event.stream_id in self._batch_graceful:
                    self._duplicate_terminations_ignored += 1
                return
            evidence = self._stream(event.stream_id)
            self._mark_graceful_end(evidence, StreamEndedOrigin.STANDALONE)
            return
        if isinstance(event, StreamReset):
            evidence = self._stream(event.stream_id)
            if event.stream_id in self._terminal_seen or event.stream_id in self._batch_reset:
                # A second RST in one batch, or a replayed batch, is not a new reset.
                if event.stream_id in self._batch_reset:
                    self._duplicate_terminations_ignored += 1
                return
            evidence.terminal = TerminalKind.PEER_RESET
            evidence.reset_error_code = event.error_code
            evidence.remote_reset = event.remote_reset
            self._terminal_seen.add(event.stream_id)
            self._batch_reset.add(event.stream_id)
            return
        if isinstance(event, ConnectionTerminated):
            self._connection.terminated = True
            self._connection.goaway_error_code = event.error_code
            self._connection.goaway_last_stream_id = event.last_stream_id
            self._connection.goaway_additional_data = event.additional_data
            return

    def _record_graceful_end(
        self,
        attached: StreamEnded | None,
        evidence: StreamEvidence,
        attached_stream_ends: set[int],
    ) -> None:
        if attached is None:
            return
        assert id(attached) in attached_stream_ends
        self._mark_graceful_end(evidence, StreamEndedOrigin.ATTACHED)

    def _mark_graceful_end(
        self,
        evidence: StreamEvidence,
        origin: StreamEndedOrigin,
    ) -> None:
        if evidence.stream_id in self._terminal_seen:
            # A replayed batch re-sends a terminal we already recorded; keep the
            # first one and do not treat redelivery as a fresh duplicate.
            return
        if evidence.stream_id in self._batch_graceful:
            # Two graceful signals inside one real receive_data call.
            self._duplicate_terminations_ignored += 1
            return
        evidence.terminal = TerminalKind.GRACEFUL_END
        evidence.stream_ended_origin = origin
        self._terminal_seen.add(evidence.stream_id)
        self._batch_graceful.add(evidence.stream_id)

    def _stream(self, stream_id: int) -> StreamEvidence:
        evidence = self._streams.get(stream_id)
        if evidence is None:
            evidence = StreamEvidence(stream_id=stream_id)
            self._streams[stream_id] = evidence
        return evidence

    def snapshot(self) -> AttributionSnapshot:
        # Copy the connection record so callers cannot mutate internal state.
        connection = ConnectionEvidence(
            terminated=self._connection.terminated,
            goaway_error_code=self._connection.goaway_error_code,
            goaway_last_stream_id=self._connection.goaway_last_stream_id,
            goaway_additional_data=self._connection.goaway_additional_data,
        )
        return AttributionSnapshot(
            streams=dict(self._streams),
            connection=connection,
            duplicate_terminations_ignored=self._duplicate_terminations_ignored,
        )
