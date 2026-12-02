"""Application layer that turns wsproto events into report submissions."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from wsproto import WSConnection
from wsproto.events import (
    CloseConnection,
    Event,
    Ping,
    Pong,
    TextMessage,
)
from wsproto.frame_protocol import CloseReason


@dataclass(frozen=True)
class StreamEvent:
    """One text frame handed to streaming callers, exactly as framed."""

    data: str
    frame_finished: bool
    message_finished: bool


@dataclass(frozen=True)
class ControlResult:
    """Connection-level outcome recorded for a control frame."""

    kind: str
    code: int | None = None
    reason: str | None = None
    payload: bytes = b""


StreamCallback = Callable[[StreamEvent], None]


@dataclass
class ReportService:
    """Collects incremental text over a single WebSocket connection.

    :param whole_message: when ``True``, buffer text frames and only submit a
        report on a client-confirmed (finished) message. When ``False``, only
        the streaming frame events are emitted, as before.
    :param on_stream: optional callback invoked for every frame event.
    """

    whole_message: bool = False
    on_stream: StreamCallback | None = None
    reports: list[str] = field(default_factory=list)
    stream_events: list[StreamEvent] = field(default_factory=list)
    control_results: list[ControlResult] = field(default_factory=list)
    event_log: list[tuple[str, str]] = field(default_factory=list)
    closed: bool = False
    close_code: int | None = None
    _buffer: list[str] = field(default_factory=list)
    _message_in_progress: bool = False

    @property
    def message_in_progress(self) -> bool:
        """Whether an unfinished text message is currently buffered."""
        return self._message_in_progress

    @property
    def submit_count(self) -> int:
        """Number of complete, committable reports submitted."""
        return len(self.reports)

    def feed(self, ws: WSConnection, data: bytes | None) -> bytes:
        """Pass transport bytes into wsproto and handle every resulting event.

        Returns the raw frames the connection must send back to the peer
        (pong/close responses), so control-frame handling stays at the
        connection level.
        """
        ws.receive_data(data)
        outbound = bytearray()
        for event in ws.events():
            outbound += self._handle_event(ws, event)
        return bytes(outbound)

    def _handle_event(self, ws: WSConnection, event: Event) -> bytes:
        if isinstance(event, Ping):
            self.event_log.append(("ping", ""))
            self.control_results.append(
                ControlResult(kind="ping", payload=bytes(event.payload))
            )
            return ws.send(event.response())

        if isinstance(event, Pong):
            self.event_log.append(("pong", ""))
            self.control_results.append(
                ControlResult(kind="pong", payload=bytes(event.payload))
            )
            return b""

        if isinstance(event, CloseConnection):
            self.event_log.append(("close", str(int(event.code))))
            self.control_results.append(
                ControlResult(
                    kind="close",
                    code=int(event.code),
                    reason=event.reason,
                )
            )
            # A close with an unfinished message must never turn the partial
            # content into a completed report.
            self._buffer.clear()
            self._message_in_progress = False
            self.closed = True
            self.close_code = int(event.code)
            # On abnormal closure (transport loss, 1006) there is no peer to
            # answer and wsproto is already CLOSED; only real close frames get
            # a handshake response.
            if int(event.code) == CloseReason.ABNORMAL_CLOSURE:
                return b""
            return ws.send(event.response())

        if isinstance(event, TextMessage):
            return self._handle_text(event)

        return b""

    def _handle_text(self, event: TextMessage) -> bytes:
        stream_event = StreamEvent(
            data=event.data,
            frame_finished=event.frame_finished,
            message_finished=event.message_finished,
        )
        self.stream_events.append(stream_event)
        self.event_log.append(
            (
                "text",
                f"frame_finished={event.frame_finished} "
                f"message_finished={event.message_finished}",
            )
        )
        if self.on_stream is not None:
            self.on_stream(stream_event)

        if not self.whole_message:
            return b""

        self._message_in_progress = True
        if event.data:
            self._buffer.append(event.data)
        if event.message_finished:
            self.reports.append("".join(self._buffer))
            self._buffer.clear()
            self._message_in_progress = False
        return b""
