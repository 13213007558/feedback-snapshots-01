"""
Two replayable connection timelines built entirely from legal in-memory frames.

Frames are produced by a real server-side :class:`H2Connection`, so every byte
is a valid HTTP/2 frame sequence; nothing is hand-crafted. A fresh client-side
:class:`H2Connection` consumes the recorded bytes through ``receive_data`` in
two legal ways that must yield identical evidence:

* :class:`ReceiveSplit.FRAME_BY_FRAME`: one recorded send per receive_data call.
* :class:`ReceiveSplit.COALESCED`: all frames concatenated into one receive_data
  call, so a single call returns several events at once.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

import h2.config
import h2.connection
import h2.errors
from h2.events import Event

REQUEST_HEADERS = [
    (b":method", b"GET"),
    (b":path", b"/"),
    (b":scheme", b"https"),
    (b":authority", b"example.com"),
]
PROVISIONAL_HEADERS = [(b":status", b"103")]
FINAL_HEADERS = [(b":status", b"200"), (b"content-type", b"text/plain")]
TRAILER_HEADERS = [(b"x-trace", b"incident-replay")]


class ReceiveSplit(str, Enum):
    """The two legal ways the recorded bytes are handed to receive_data."""

    FRAME_BY_FRAME = "frame_by_frame"
    COALESCED = "coalesced"


@dataclass(frozen=True)
class RecordedTimeline:
    """A recorded byte timeline plus the stream IDs that take part in it."""

    name: str
    description: str
    chunks: tuple[bytes, ...]
    stream_ids: tuple[int, ...]

    def replay(self, split: ReceiveSplit) -> list[Event]:
        """Return the h2 events a fresh receiver observes for this timeline."""
        receiver = _fresh_receiver(self.stream_ids)
        blobs = (b"".join(self.chunks),) if split is ReceiveSplit.COALESCED else self.chunks
        events: list[Event] = []
        for blob in blobs:
            events.extend(receiver.receive_data(blob))
        return events


def _fresh_receiver(stream_ids: tuple[int, ...]) -> h2.connection.H2Connection:
    """A client connection that has already opened the recorded stream IDs."""
    receiver = h2.connection.H2Connection()
    receiver.initiate_connection()
    # Consume the server SETTINGS preamble a real client would have received.
    server = _fresh_server()
    receiver.receive_data(server.data_to_send())
    for stream_id in stream_ids:
        receiver.send_headers(stream_id=stream_id, headers=REQUEST_HEADERS)
    # Discard the request bytes; only server-to-client frames are replayed.
    receiver.data_to_send()
    return receiver


def _fresh_server() -> h2.connection.H2Connection:
    config = h2.config.H2Configuration(client_side=False)
    server = h2.connection.H2Connection(config=config)
    server.initiate_connection()
    return server


def _record(
    name: str,
    description: str,
    stream_ids: tuple[int, ...],
    script: Callable[[h2.connection.H2Connection, Callable[[], None]], None],
) -> RecordedTimeline:
    server = _fresh_server()
    # Drive the server through the two request openings so the streams exist.
    opener = h2.connection.H2Connection()
    opener.initiate_connection()
    server.receive_data(opener.data_to_send())
    for stream_id in stream_ids:
        opener.send_headers(stream_id=stream_id, headers=REQUEST_HEADERS)
    server.receive_data(opener.data_to_send())

    chunks: list[bytes] = []

    def emit() -> None:
        data = server.data_to_send()
        if data:
            chunks.append(data)

    script(server, emit)
    return RecordedTimeline(
        name=name,
        description=description,
        chunks=tuple(chunks),
        stream_ids=stream_ids,
    )


def build_reset_timeline() -> RecordedTimeline:
    """Timeline A: one trailer-completed stream and one peer-reset stream.

    Both streams receive a 103 provisional header block. Stream 1 continues to
    a 200 final header block, body data and trailers that end the stream;
    stream 3 is reset by the peer after its provisional header block. A GOAWAY
    then closes the connection without rewriting either stream's conclusion.
    """

    def script(server: h2.connection.H2Connection, emit: Callable[[], None]) -> None:
        server.send_headers(stream_id=1, headers=PROVISIONAL_HEADERS)
        emit()
        server.send_headers(stream_id=3, headers=PROVISIONAL_HEADERS)
        emit()
        server.send_headers(stream_id=1, headers=FINAL_HEADERS)
        emit()
        server.send_data(stream_id=1, data=b"hello-from-stream-1")
        emit()
        server.send_headers(
            stream_id=1,
            headers=TRAILER_HEADERS,
            end_stream=True,
        )
        emit()
        server.reset_stream(
            stream_id=3,
            error_code=h2.errors.ErrorCodes.INTERNAL_ERROR,
        )
        emit()
        server.close_connection()
        emit()

    return _record(
        name="trailer-complete-and-peer-reset",
        description=(
            "stream 1 completes through trailers; stream 3 is RST after a 103; "
            "GOAWAY only records the connection end"
        ),
        stream_ids=(1, 3),
        script=script,
    )


def build_goaway_timeline() -> RecordedTimeline:
    """Timeline B: one completed stream and one stream left provisional-only.

    Stream 3 receives only a 103 provisional header block; stream 1 receives a
    103, a 200 and body data that ends the stream. The server then sends
    GOAWAY with no per-stream terminal frame for stream 3, so the business
    conclusion of stream 3 stays unknown rather than being inferred.
    """

    def script(server: h2.connection.H2Connection, emit: Callable[[], None]) -> None:
        server.send_headers(stream_id=3, headers=PROVISIONAL_HEADERS)
        emit()
        server.send_headers(stream_id=1, headers=PROVISIONAL_HEADERS)
        emit()
        server.send_headers(stream_id=1, headers=FINAL_HEADERS)
        emit()
        server.send_data(
            stream_id=1,
            data=b"short-body",
            end_stream=True,
        )
        emit()
        server.close_connection(
            error_code=h2.errors.ErrorCodes.NO_ERROR,
            last_stream_id=3,
        )
        emit()

    return _record(
        name="trailer-complete-and-goaway-unknown",
        description=(
            "stream 1 completes via END_STREAM data; stream 3 stays at 103 and "
            "the GOAWAY must not invent a per-stream conclusion"
        ),
        stream_ids=(1, 3),
        script=script,
    )
