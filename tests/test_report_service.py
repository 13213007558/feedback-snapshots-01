"""End-to-end checks for the in-memory report service.

Two connections are exercised:

1. a complete fragmented text message whose bytes are split in the middle of
   a multibyte glyph, with a ping interleaved between the two frames;
2. a connection that sends only the first fragment and then performs a
   normal WebSocket close.

For each scenario the *same* WebSocket frame sequence is delivered through
several different transport chunking patterns, which must not change the
event order, the final text or the number of submitted reports.
"""

from __future__ import annotations

import pytest

from report_service import (
    InMemoryTransport,
    ReportService,
    StreamEvent,
    close_frame,
    continuation_frame,
    ping_frame,
    text_frame,
)

TEXT = "报表-A-é-😀-end"
TEXT_BYTES = TEXT.encode("utf-8")


def _glyph_split() -> int:
    """Byte offset inside the first multibyte glyph of ``TEXT``.

    ``报`` is the first code point, encoded as three UTF-8 bytes; split after
    the first byte so the two WebSocket frames cut the glyph in half.
    """
    first_codepoint = TEXT[0]
    assert len(first_codepoint.encode("utf-8")) == 3
    return 1


SPLIT = _glyph_split()
FIRST_PART = TEXT_BYTES[:SPLIT]
SECOND_PART = TEXT_BYTES[SPLIT:]

# One logical text message, fragmented across two frames, with a ping in
# between. The glyph boundary split happens *between* these frames.
FULL_MESSAGE_SEQUENCE = [
    text_frame(FIRST_PART, fin=False),
    ping_frame(b"heartbeat"),
    continuation_frame(SECOND_PART, fin=True),
]

# Same frame bytes, delivered to wsproto in different transport chunk sizes.
CHUNK_PATTERNS: list[list[int | None]] = [
    None,  # everything in a single receive_data() call
    [1],  # byte by byte, splitting headers and payloads arbitrarily
    [3, 5],  # uneven fixed-size chunks
    [len(FULL_MESSAGE_SEQUENCE[0])],  # chunk boundary at a frame boundary
]


def _run(frame_sequence, chunk_sizes, whole_message):
    service = ReportService(whole_message=whole_message)
    transport = InMemoryTransport(service)
    replies = transport.deliver(frame_sequence, chunk_sizes)
    return service, transport, replies


@pytest.mark.parametrize("chunk_sizes", CHUNK_PATTERNS)
def test_complete_message_is_submitted_once_regardless_of_chunking(
    chunk_sizes,
):
    service, transport, replies = _run(
        FULL_MESSAGE_SEQUENCE, chunk_sizes, whole_message=True
    )

    # The interleaved ping must be answered by a pong with the same payload.
    assert len(replies) == 1
    pong = replies[0]
    assert pong[0] & 0x0F == 0xA  # FIN + opcode 0xA (pong)
    assert b"heartbeat" in pong

    # Exactly one committable report, containing the full reassembled text.
    assert service.submit_count == 1
    assert service.reports == [TEXT]
    assert service.closed is False
    assert service.message_in_progress is False

    # Real event order: first text fragment, ping, final text fragment.
    assert [kind for kind, _ in service.event_log] == [
        "text",
        "ping",
        "text",
    ]
    assert service.event_log[0][1] == (
        "frame_finished=True message_finished=False"
    )
    assert service.event_log[2][1] == (
        "frame_finished=True message_finished=True"
    )

    # The glyph was genuinely split: the first frame only carries an
    # incomplete UTF-8 prefix, so the incremental decoder emits nothing until
    # the continuation frame completes the first code point.
    assert service.stream_events[0].data == ""
    assert service.stream_events[1].data == TEXT
    assert "".join(event.data for event in service.stream_events) == TEXT

    # Client side received the pong as well, keeping both endpoints coherent.
    from wsproto.events import Pong

    client_events = transport.client_events
    assert len(client_events) == 1
    assert isinstance(client_events[0], Pong)
    assert client_events[0].payload == b"heartbeat"


@pytest.mark.parametrize("chunk_sizes", CHUNK_PATTERNS)
def test_streaming_mode_reports_each_frame_but_never_submits(chunk_sizes):
    service, _transport, replies = _run(
        FULL_MESSAGE_SEQUENCE, chunk_sizes, whole_message=False
    )

    # Streaming callers still see every frame with its original flags.
    assert service.stream_events == [
        StreamEvent(
            data="",
            frame_finished=True,
            message_finished=False,
        ),
        StreamEvent(
            data=TEXT,
            frame_finished=True,
            message_finished=True,
        ),
    ]
    flags = [
        (event.frame_finished, event.message_finished)
        for event in service.stream_events
    ]
    assert flags == [(True, False), (True, True)]

    # No whole-message reports exist in the legacy streaming mode.
    assert service.submit_count == 0
    assert service.reports == []
    # The control frame is still handled at the connection level.
    assert [result.kind for result in service.control_results] == ["ping"]
    assert len(replies) == 1


@pytest.mark.parametrize("chunk_sizes", CHUNK_PATTERNS)
def test_normal_close_with_unfinished_message_does_not_submit(chunk_sizes):
    sequence = [
        text_frame(FIRST_PART, fin=False),
        close_frame(code=1000, reason="bye"),
    ]

    service, transport, replies = _run(
        sequence, chunk_sizes, whole_message=True
    )

    # Only the already-consumed control outcome exists; no report is allowed.
    assert service.submit_count == 0
    assert service.reports == []
    assert service.closed is True
    assert service.close_code == 1000
    assert service.message_in_progress is False

    # Event order: partial text first, then the normal close frame.
    assert [kind for kind, _ in service.event_log] == ["text", "close"]
    control = service.control_results
    assert [result.kind for result in control] == ["close"]
    assert control[0].code == 1000
    assert control[0].reason == "bye"

    # The service answers the close handshake with its own close frame.
    assert len(replies) == 1
    assert replies[0][0] & 0x0F == 0x8  # FIN + opcode 0x8 (close)

    from wsproto.connection import ConnectionState

    assert transport.server.state is ConnectionState.CLOSED


@pytest.mark.parametrize("chunk_sizes", CHUNK_PATTERNS)
def test_unfinished_streaming_connection_only_has_control_result(chunk_sizes):
    sequence = [
        text_frame(FIRST_PART, fin=False),
        close_frame(code=1000),
    ]

    service, _transport, _replies = _run(
        sequence, chunk_sizes, whole_message=False
    )

    assert service.submit_count == 0
    assert service.reports == []
    assert [kind for kind, _ in service.event_log] == ["text", "close"]
    assert [result.kind for result in service.control_results] == ["close"]
    assert service.stream_events[0].message_finished is False


def test_transport_loss_without_close_frame_is_abnormal_and_not_submitted():
    service = ReportService(whole_message=True)
    transport = InMemoryTransport(service)
    transport.deliver([text_frame(FIRST_PART, fin=False)])

    assert service.message_in_progress is True
    transport.eof()

    # Abnormal closure (1006) likewise must not submit the partial report.
    assert service.submit_count == 0
    assert service.reports == []
    assert service.closed is True
    assert service.close_code == 1006
    assert service.message_in_progress is False


def test_chunk_patterns_resegment_the_same_wire_bytes():
    expected = b"".join(FULL_MESSAGE_SEQUENCE)
    for chunk_sizes in CHUNK_PATTERNS:
        service = ReportService(whole_message=True)
        transport = InMemoryTransport(service)
        chunks = transport._segment(expected, chunk_sizes)
        assert b"".join(chunks) == expected
        # Every pattern must be a strict, non-empty re-partition of the wire.
        assert all(chunk for chunk in chunks)
        assert len(chunks) >= 1
