"""
Demonstrate the permessage-deflate decompression limit without a network.

A local encoder compresses a normal short text message. The bytes are then fed
to a decoder configured with an explicit ``max_inbound_size`` ceiling under both
window negotiations:

* cross-message window  (context takeover retained between messages)
* per-message window    (``no_context_takeover``; context reset each message)

For every negotiation the same text is delivered once in a single frame and once
split across two frames. The output shows the frames actually handed to the
application, the reason decoding stops, the running accounting, and finally that
a freshly negotiated connection still processes the next legal message.
"""
from __future__ import annotations

from wsproto import frame_protocol as fp
from wsproto.extensions import PerMessageDeflate
from wsproto.frame_protocol import CloseReason, Opcode, RsvBits

SHORT_TEXT = "hello, permessage-deflate!"
SHORT_BYTES = SHORT_TEXT.encode("utf-8")


def encode_frames(payload: bytes, split: int | None, no_context: bool) -> list[bytes]:
    """Compress locally, returning one frame or two fragmented frames."""
    ext = PerMessageDeflate(client_no_context_takeover=no_context)
    ext._enabled = True
    proto = fp.FrameProtocol(client=True, extensions=[ext])
    if split is None:
        return [ext.frame_outbound(proto, Opcode.TEXT, RsvBits(0, 0, 0), payload, True)[1]]
    _, first = ext.frame_outbound(
        proto, Opcode.TEXT, RsvBits(0, 0, 0), payload[:split], False,
    )
    _, second = ext.frame_outbound(
        proto, Opcode.CONTINUATION, RsvBits(0, 0, 0), payload[split:], True,
    )
    return [first, second]


def decode_frames(
    ext: PerMessageDeflate, frames: list[bytes],
) -> tuple[list[tuple[str, bytes]], CloseReason | None]:
    """Drive the extension directly and record each delivered chunk."""
    proto = fp.FrameProtocol(client=False, extensions=[ext])
    delivered: list[tuple[str, bytes]] = []
    stop_reason: CloseReason | None = None

    ext.frame_inbound_header(proto, Opcode.TEXT, RsvBits(True, False, False), len(frames[0]))
    result = ext.frame_inbound_payload_data(proto, frames[0])
    if isinstance(result, CloseReason):
        return delivered, result
    delivered.append(("frame#1 payload", result))

    if len(frames) == 1:
        final = ext.frame_inbound_complete(proto, True)
        if isinstance(final, CloseReason):
            return delivered, final
        delivered.append(("frame#1 complete", final))
        return delivered, None

    ext.frame_inbound_complete(proto, False)
    ext.frame_inbound_header(
        proto, Opcode.CONTINUATION, RsvBits(False, False, False), len(frames[1]),
    )
    result = ext.frame_inbound_payload_data(proto, frames[1])
    if isinstance(result, CloseReason):
        return delivered, result
    delivered.append(("frame#2 payload", result))
    final = ext.frame_inbound_complete(proto, True)
    if isinstance(final, CloseReason):
        return delivered, final
    delivered.append(("frame#2 complete", final))
    return delivered, None


def make_decoder(limit: int, no_context: bool) -> PerMessageDeflate:
    # A server reading client frames keys its inbound reset off the client_*
    # no-context-takeover negotiation.
    ext = PerMessageDeflate(client_no_context_takeover=no_context, max_inbound_size=limit)
    ext._enabled = True
    return ext


def heading(text: str) -> None:
    print("\n" + "=" * 72)
    print(text)
    print("=" * 72)


def main() -> None:
    print(f"sample text: {SHORT_TEXT!r} ({len(SHORT_BYTES)} inflated bytes)")

    for no_context in (False, True):
        mode = "per-message window (no_context_takeover)" if no_context \
            else "cross-message window (context takeover)"
        heading(f"Negotiation: {mode}")
        for split in (None, 5):
            style = "single frame" if split is None else f"two frames (split@{split})"
            limit = len(SHORT_BYTES) * 4
            ext = make_decoder(limit, no_context)
            print(f"\n-- {style}; max_inbound_size={limit} --")
            frames = encode_frames(SHORT_BYTES, split, no_context)
            for index, frame in enumerate(frames, start=1):
                print(f"   wire frame#{index}: {len(frame)} bytes {frame.hex()}")
            delivered, stop_reason = decode_frames(ext, frames)
            for stage, chunk in delivered:
                print(f"   delivered [{stage}]: {chunk!r}")
            print(f"   stop reason : {stop_reason}")
            print(
                "   accounting  : message="
                f"{ext.inbound_message_size} window={ext.inbound_window_size} "
                f"limit_hit={ext.inbound_limit_hit}",
            )
            reassembled = b"".join(chunk for _, chunk in delivered)
            assert stop_reason is None and reassembled == SHORT_BYTES

    heading("Cross-message accumulation: a ceiling each message fits under")
    limit = len(SHORT_BYTES) + 14  # one message fits, two do not
    ext = make_decoder(limit, no_context=False)
    for index in range(1, 3):
        frames = encode_frames(SHORT_BYTES, None, False)
        delivered, stop_reason = decode_frames(ext, frames)
        print(
            f"message #{index}: stop={stop_reason} "
            f"window={ext.inbound_window_size}/{limit} "
            f"delivered={b''.join(c for _, c in delivered)!r}",
        )
    assert ext.inbound_limit_hit is CloseReason.MESSAGE_TOO_BIG

    heading("Zip bomb: ~1 MiB inflated from a tiny wire frame")
    bomb = b"0" * (1024 * 1024)
    bomb_frames = encode_frames(bomb, None, False)
    bomb_ext = make_decoder(8192, no_context=False)
    print(f"wire size={len(bomb_frames[0])} bytes vs inflated={len(bomb)} bytes")
    _, stop_reason = decode_frames(bomb_ext, bomb_frames)
    print(
        f"stop reason: {stop_reason}; inflated bytes held at "
        f"{bomb_ext.inbound_window_size} (limit_hit={bomb_ext.inbound_limit_hit})",
    )
    assert stop_reason is CloseReason.MESSAGE_TOO_BIG
    assert bomb_ext.inbound_window_size == 8192

    heading("Next legal session on a fresh connection still works")
    fresh = make_decoder(4096, no_context=False)
    delivered, stop_reason = decode_frames(
        fresh, encode_frames(SHORT_BYTES, None, False),
    )
    print(f"stop reason: {stop_reason}")
    print(f"delivered  : {b''.join(c for _, c in delivered)!r}")
    print(f"accounting : window={fresh.inbound_window_size} limit_hit={fresh.inbound_limit_hit}")
    assert stop_reason is None
    assert b"".join(c for _, c in delivered) == SHORT_BYTES
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
