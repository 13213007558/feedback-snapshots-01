"""In-memory WebSocket report service built on top of wsproto.

The service consumes incremental TEXT frames and supports two delivery
modes:

* streaming mode (default): every frame is forwarded to streaming callers
  with its original ``frame_finished`` / ``message_finished`` flags;
* whole-message mode: the same frame events are still emitted, but a report
  is only submitted once the peer confirms the end of the message
  (``message_finished=True``), so the application always receives one
  committable text result.

Control frames (ping/pong/close) are always handled at the connection level
first. A normal close while a text message is still unfinished discards the
partial content instead of submitting it as a report.
"""

from .service import ControlResult, ReportService, StreamEvent
from .transport import (
    InMemoryTransport,
    close_frame,
    continuation_frame,
    ping_frame,
    text_frame,
)

__all__ = [
    "ControlResult",
    "InMemoryTransport",
    "ReportService",
    "StreamEvent",
    "close_frame",
    "continuation_frame",
    "ping_frame",
    "text_frame",
]
