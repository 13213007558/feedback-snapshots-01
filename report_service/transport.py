"""In-memory WebSocket transport with raw frame construction."""

from __future__ import annotations

import os
from collections.abc import Sequence

from wsproto import WSConnection
from wsproto.connection import ConnectionType
from wsproto.events import AcceptConnection, Event, Request

from .service import ReportService

OPCODE_CONTINUATION = 0x0
OPCODE_TEXT = 0x1
OPCODE_CLOSE = 0x8
OPCODE_PING = 0x9


def _masked_frame(opcode: int, payload: bytes, fin: bool) -> bytes:
    """Build a client-to-server (masked) RFC 6455 frame."""
    first_byte = (0x80 if fin else 0x00) | opcode
    length = len(payload)
    if length < 126:
        header = bytes([first_byte, 0x80 | length])
    elif length <= 0xFFFF:
        header = bytes([first_byte, 0x80 | 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([first_byte, 0x80 | 127]) + length.to_bytes(8, "big")

    masking_key = os.urandom(4)
    masked_payload = bytes(
        byte ^ masking_key[index % 4] for index, byte in enumerate(payload)
    )
    return header + masking_key + masked_payload


def text_frame(payload: bytes, fin: bool = True) -> bytes:
    """Build a TEXT frame; pass ``fin=False`` to start a fragmented message."""
    return _masked_frame(OPCODE_TEXT, payload, fin)


def continuation_frame(payload: bytes, fin: bool = True) -> bytes:
    """Build a CONTINUATION frame for an ongoing fragmented message."""
    return _masked_frame(OPCODE_CONTINUATION, payload, fin)


def ping_frame(payload: bytes = b"") -> bytes:
    """Build a PING control frame."""
    return _masked_frame(OPCODE_PING, payload, fin=True)


def close_frame(code: int = 1000, reason: str = "") -> bytes:
    """Build a CLOSE control frame with a normal-closure status code."""
    body = code.to_bytes(2, "big") + reason.encode("utf-8")
    return _masked_frame(OPCODE_CLOSE, body, fin=True)


class InMemoryTransport:
    """Pair of wsproto endpoints talking over an in-memory byte stream."""

    def __init__(self, service: ReportService) -> None:
        self.service = service
        self.server = WSConnection(ConnectionType.SERVER)
        self.client = WSConnection(ConnectionType.CLIENT)
        # Events the client endpoint observed from the server-side replies.
        self.client_events: list[Event] = []
        self._handshake()

    def _handshake(self) -> None:
        """Run the HTTP/1.1 upgrade handshake entirely in memory."""
        raw_request = self.client.send(
            Request(host="localhost", target="/reports")
        )
        self.server.receive_data(raw_request)
        request_event = next(self.server.events())
        assert isinstance(request_event, Request)

        raw_accept = self.server.send(AcceptConnection())
        self.client.receive_data(raw_accept)
        accept_event = next(self.client.events())
        assert isinstance(accept_event, AcceptConnection)

    def deliver(
        self,
        frame_sequence: Sequence[bytes],
        chunk_sizes: Sequence[int | None] | None = None,
    ) -> list[bytes]:
        """Deliver one frame sequence, re-segmented into transport chunks.

        The same byte stream is cut differently depending on ``chunk_sizes``:
        each entry is a chunk length, and ``None`` means "all remaining
        bytes". This keeps the WebSocket frame sequence identical while
        exercising arbitrary transport-level chunking.

        Returns the raw frames emitted by the server (pong/close replies),
        which are also fed into the client endpoint to keep it coherent.
        """
        wire = b"".join(frame_sequence)
        chunks = self._segment(wire, chunk_sizes)

        replies: list[bytes] = []
        for chunk in chunks:
            reply = self.service.feed(self.server, chunk)
            if reply:
                replies.append(reply)
                self.client.receive_data(reply)
                self.client_events.extend(self.client.events())
        return replies

    def eof(self) -> bytes:
        """Signal transport loss without a close frame (RFC code 1006)."""
        return self.service.feed(self.server, None)

    @staticmethod
    def _segment(
        wire: bytes, chunk_sizes: Sequence[int | None] | None
    ) -> list[bytes]:
        if chunk_sizes is None:
            return [wire]

        chunks: list[bytes] = []
        offset = 0
        for size in chunk_sizes:
            if size is None:
                break
            chunks.append(wire[offset : offset + size])
            offset += size
        if offset < len(wire):
            chunks.append(wire[offset:])
        return chunks
