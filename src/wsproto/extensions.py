"""
wsproto/extensions
~~~~~~~~~~~~~~~~~~

WebSocket extensions.
"""
from __future__ import annotations

import zlib
from abc import ABC, abstractmethod
from typing import Optional

from .frame_protocol import CloseReason, FrameDecoder, FrameProtocol, Opcode, RsvBits


class Extension(ABC):
    name: str

    def enabled(self) -> bool:
        return False

    @abstractmethod
    def offer(self) -> bool | str:
        pass

    def accept(self, offer: str) -> bool | str | None:
        pass

    def finalize(self, offer: str) -> None:
        pass

    def frame_inbound_header(
        self,
        proto: FrameDecoder | FrameProtocol,
        opcode: Opcode,
        rsv: RsvBits,
        payload_length: int,
    ) -> CloseReason | RsvBits:
        return RsvBits(False, False, False)

    def frame_inbound_payload_data(
        self, proto: FrameDecoder | FrameProtocol, data: bytes,
    ) -> bytes | CloseReason:
        return data

    def frame_inbound_complete(
        self, proto: FrameDecoder | FrameProtocol, fin: bool,
    ) -> bytes | CloseReason | None:
        pass

    def frame_outbound(
        self,
        proto: FrameDecoder | FrameProtocol,
        opcode: Opcode,
        rsv: RsvBits,
        data: bytes,
        fin: bool,
    ) -> tuple[RsvBits, bytes]:
        return (rsv, data)


class PerMessageDeflate(Extension):
    """Implementation of the ``permessage-deflate`` extension (RFC 7692).

    Inbound decompression can be bounded to defang "zip bomb" peers by passing
    ``max_inbound_size``. Inflation is driven through fixed-size slices so no
    more than that many decompressed bytes are ever held at once. Crossing the
    ceiling fails the message with
    :data:`~wsproto.frame_protocol.CloseReason.MESSAGE_TOO_BIG`.

    The running usage is exposed for diagnostics regardless of whether a limit
    is configured:

    * :attr:`inbound_message_size` -- bytes inflated for the message currently
      being assembled, reset to zero when each message completes.
    * :attr:`inbound_window_size` -- bytes inflated within the current
      decompression context. With context takeover this accumulates across
      messages; with ``no_context_takeover`` the context (and this counter)
      restarts at zero for every message.
    * :attr:`inbound_limit_hit` -- the sticky :class:`CloseReason` once the
      configured ceiling has been exceeded, otherwise ``None``.
    """

    name = "permessage-deflate"

    DEFAULT_CLIENT_MAX_WINDOW_BITS = 15
    DEFAULT_SERVER_MAX_WINDOW_BITS = 15
    #: When no explicit decompression limit is configured, do not place any
    #: bound on the amount of data a peer can inflate.
    DEFAULT_MAX_INBOUND_SIZE = None

    def __init__(
        self,
        client_no_context_takeover: bool = False,
        client_max_window_bits: int | None = None,
        server_no_context_takeover: bool = False,
        server_max_window_bits: int | None = None,
        max_inbound_size: Optional[int] = DEFAULT_MAX_INBOUND_SIZE,
    ) -> None:
        self.client_no_context_takeover = client_no_context_takeover
        self.server_no_context_takeover = server_no_context_takeover
        self._client_max_window_bits = self.DEFAULT_CLIENT_MAX_WINDOW_BITS
        self._server_max_window_bits = self.DEFAULT_SERVER_MAX_WINDOW_BITS
        if client_max_window_bits is not None:
            self.client_max_window_bits = client_max_window_bits
        if server_max_window_bits is not None:
            self.server_max_window_bits = server_max_window_bits
        self.max_inbound_size = max_inbound_size

        self._compressor: Optional[zlib._Compress] = None  # noqa
        self._decompressor: Optional[zlib._Decompress] = None  # noqa
        # This refers to the current frame
        self._inbound_is_compressible: bool | None = None
        # This refers to the ongoing message (which might span multiple
        # frames). Only the first frame in a fragmented message is flagged for
        # compression, so this carries that bit forward.
        self._inbound_compressed: bool | None = None

        # Decompression accounting. ``_inbound_message_size`` counts the bytes
        # inflated for the message currently being assembled while
        # ``_inbound_window_size`` counts every inflated byte since the last
        # time the decompression context was reset. With context takeover the
        # window therefore spans many messages; with no-context-takeover it is
        # torn down after every message and the counter restarts at zero.
        self._inbound_message_size = 0
        self._inbound_window_size = 0
        self._inbound_limit_hit: Optional[CloseReason] = None

        self._enabled = False

    @property
    def max_inbound_size(self) -> Optional[int]:
        """Upper bound on inflated bytes, or ``None`` for no limit."""
        return self._max_inbound_size

    @max_inbound_size.setter
    def max_inbound_size(self, value: Optional[int]) -> None:
        if value is not None and value < 0:
            msg = "max_inbound_size must be a non-negative integer or None"
            raise ValueError(msg)
        self._max_inbound_size = value

    @property
    def inbound_message_size(self) -> int:
        """Bytes inflated for the message currently being received."""
        return self._inbound_message_size

    @property
    def inbound_window_size(self) -> int:
        """Bytes inflated within the current decompression context."""
        return self._inbound_window_size

    @property
    def inbound_limit_hit(self) -> Optional[CloseReason]:
        """``CloseReason.MESSAGE_TOO_BIG`` once the limit has been exceeded."""
        return self._inbound_limit_hit

    @property
    def client_max_window_bits(self) -> int:
        return self._client_max_window_bits

    @client_max_window_bits.setter
    def client_max_window_bits(self, value: int) -> None:
        if value < 9 or value > 15:
            msg = "Window size must be between 9 and 15 inclusive"
            raise ValueError(msg)
        self._client_max_window_bits = value

    @property
    def server_max_window_bits(self) -> int:
        return self._server_max_window_bits

    @server_max_window_bits.setter
    def server_max_window_bits(self, value: int) -> None:
        if value < 9 or value > 15:
            msg = "Window size must be between 9 and 15 inclusive"
            raise ValueError(msg)
        self._server_max_window_bits = value

    def _compressible_opcode(self, opcode: Opcode) -> bool:
        return opcode in (Opcode.TEXT, Opcode.BINARY, Opcode.CONTINUATION)

    def enabled(self) -> bool:
        return self._enabled

    def offer(self) -> bool | str:
        parameters = [
            f"client_max_window_bits={self.client_max_window_bits}",
            f"server_max_window_bits={self.server_max_window_bits}",
        ]

        if self.client_no_context_takeover:
            parameters.append("client_no_context_takeover")
        if self.server_no_context_takeover:
            parameters.append("server_no_context_takeover")

        return "; ".join(parameters)

    def finalize(self, offer: str) -> None:
        bits = [b.strip() for b in offer.split(";")]
        for bit in bits[1:]:
            if bit.startswith("client_no_context_takeover"):
                self.client_no_context_takeover = True
            elif bit.startswith("server_no_context_takeover"):
                self.server_no_context_takeover = True
            elif bit.startswith("client_max_window_bits"):
                self.client_max_window_bits = int(bit.split("=", 1)[1].strip())
            elif bit.startswith("server_max_window_bits"):
                self.server_max_window_bits = int(bit.split("=", 1)[1].strip())

        self._enabled = True

    def _parse_params(self, params: str) -> tuple[int | None, int | None]:
        client_max_window_bits = None
        server_max_window_bits = None

        bits = [b.strip() for b in params.split(";")]
        for bit in bits[1:]:
            if bit.startswith("client_no_context_takeover"):
                self.client_no_context_takeover = True
            elif bit.startswith("server_no_context_takeover"):
                self.server_no_context_takeover = True
            elif bit.startswith("client_max_window_bits"):
                if "=" in bit:
                    client_max_window_bits = int(bit.split("=", 1)[1].strip())
                else:
                    client_max_window_bits = self.client_max_window_bits
            elif bit.startswith("server_max_window_bits"):
                if "=" in bit:
                    server_max_window_bits = int(bit.split("=", 1)[1].strip())
                else:
                    server_max_window_bits = self.server_max_window_bits

        return client_max_window_bits, server_max_window_bits

    def accept(self, offer: str) -> bool | None | str:
        client_max_window_bits, server_max_window_bits = self._parse_params(offer)

        parameters = []

        if self.client_no_context_takeover:
            parameters.append("client_no_context_takeover")
        if self.server_no_context_takeover:
            parameters.append("server_no_context_takeover")
        try:
            if client_max_window_bits is not None:
                parameters.append(f"client_max_window_bits={client_max_window_bits}")
                self.client_max_window_bits = client_max_window_bits
            if server_max_window_bits is not None:
                parameters.append(f"server_max_window_bits={server_max_window_bits}")
                self.server_max_window_bits = server_max_window_bits
        except ValueError:
            return None
        else:
            self._enabled = True
            return "; ".join(parameters)

    def frame_inbound_header(
        self,
        proto: FrameDecoder | FrameProtocol,
        opcode: Opcode,
        rsv: RsvBits,
        payload_length: int,
    ) -> CloseReason | RsvBits:
        if rsv.rsv1 and opcode.iscontrol():
            return CloseReason.PROTOCOL_ERROR
        if rsv.rsv1 and opcode is Opcode.CONTINUATION:
            return CloseReason.PROTOCOL_ERROR

        self._inbound_is_compressible = self._compressible_opcode(opcode)

        if self._inbound_compressed is None:
            self._inbound_compressed = rsv.rsv1
            self._inbound_message_size = 0
            if self._inbound_compressed:
                assert self._inbound_is_compressible
                if proto.client:
                    bits = self.server_max_window_bits
                else:
                    bits = self.client_max_window_bits
                if self._decompressor is None:
                    self._decompressor = zlib.decompressobj(-int(bits))

        return RsvBits(True, False, False)

    def _decompress(self, data: bytes) -> bytes | CloseReason:
        """Inflate ``data`` while enforcing the decompression limit.

        Every inflated byte is added to both the per-message and the
        per-window counters. When ``max_inbound_size`` is set, the inflate is
        driven one chunk at a time so a malicious "zip bomb" cannot allocate
        unbounded memory; the first chunk that would cross the limit trips
        :data:`CloseReason.MESSAGE_TOO_BIG`.
        """
        assert self._decompressor is not None
        if self._inbound_limit_hit is not None:
            return self._inbound_limit_hit

        output = bytearray()
        try:
            while True:
                if self._max_inbound_size is None:
                    chunk = self._decompressor.decompress(data)
                    data = b""
                else:
                    remaining = self._max_inbound_size - self._inbound_window_size
                    if remaining <= 0:
                        # The whole budget is already in use. Any input that
                        # still emits bytes would overshoot, so ask zlib for a
                        # zero-length slice to decide whether data remains that
                        # actually produces output (versus the empty sync-flush
                        # trailer, which legitimately inflates to nothing).
                        probe = self._decompressor.decompress(data, 0)
                        if probe or self._decompressor.unconsumed_tail:
                            self._inbound_limit_hit = CloseReason.MESSAGE_TOO_BIG
                            return self._inbound_limit_hit
                        break
                    chunk = self._decompressor.decompress(data, remaining)
                    # Anything that did not fit stays in unconsumed_tail.
                    data = self._decompressor.unconsumed_tail

                produced = len(chunk)
                output += chunk
                self._inbound_message_size += produced
                self._inbound_window_size += produced

                if not data:
                    break
                if produced == 0:
                    # No progress means the remaining input does not emit any
                    # bytes yet; wait for more data rather than spin.
                    break
                if (
                    self._max_inbound_size is not None
                    and self._inbound_window_size >= self._max_inbound_size
                ):
                    # The whole budget was consumed while input remains, so the
                    # inflated message would overshoot the limit.
                    self._inbound_limit_hit = CloseReason.MESSAGE_TOO_BIG
                    return self._inbound_limit_hit
        except zlib.error:
            return CloseReason.INVALID_FRAME_PAYLOAD_DATA

        return bytes(output)

    def frame_inbound_payload_data(
        self, proto: FrameDecoder | FrameProtocol, data: bytes,
    ) -> bytes | CloseReason:
        if not self._inbound_compressed or not self._inbound_is_compressible:
            return data
        assert self._decompressor is not None

        return self._decompress(bytes(data))

    def frame_inbound_complete(
        self, proto: FrameDecoder | FrameProtocol, fin: bool,
    ) -> bytes | CloseReason | None:
        if not fin:
            return None
        if not self._inbound_is_compressible:
            self._inbound_compressed = None
            return None
        if not self._inbound_compressed:
            self._inbound_compressed = None
            return None
        assert self._decompressor is not None

        if self._inbound_limit_hit is not None:
            reason = self._inbound_limit_hit
            self._reset_inbound_context()
            return reason

        result = self._decompress(b"\x00\x00\xff\xff")
        if isinstance(result, CloseReason):
            if self._inbound_limit_hit is None:
                self._inbound_limit_hit = result
            self._reset_inbound_context()
            return result
        data = result
        try:
            tail = self._decompressor.flush()
        except zlib.error:
            self._inbound_limit_hit = CloseReason.INVALID_FRAME_PAYLOAD_DATA
            self._reset_inbound_context()
            return CloseReason.INVALID_FRAME_PAYLOAD_DATA
        data += tail
        self._inbound_message_size += len(tail)
        self._inbound_window_size += len(tail)

        if proto.client:
            no_context_takeover = self.server_no_context_takeover
        else:
            no_context_takeover = self.client_no_context_takeover

        if no_context_takeover:
            # Per-message independent windows: the context is dropped, so the
            # window accounting restarts at zero for the next message.
            self._decompressor = None
            self._inbound_window_size = 0
        # With context takeover the same decompressor and window counter carry
        # across messages, so cumulative usage is retained.

        self._inbound_compressed = None
        self._inbound_message_size = 0

        return data

    def _reset_inbound_context(self) -> None:
        # A failed message cannot leave a usable compression context behind.
        # The sticky ``_inbound_limit_hit`` marker is deliberately preserved so
        # the failure stays explainable for the lifetime of the connection.
        self._decompressor = None
        self._inbound_compressed = None
        self._inbound_message_size = 0
        self._inbound_window_size = 0

    def frame_outbound(
        self,
        proto: FrameDecoder | FrameProtocol,
        opcode: Opcode,
        rsv: RsvBits,
        data: bytes,
        fin: bool,
    ) -> tuple[RsvBits, bytes]:
        if not self._compressible_opcode(opcode):
            return (rsv, data)

        if opcode is not Opcode.CONTINUATION:
            rsv = RsvBits(True, rsv[1], rsv[2])

        if self._compressor is None:
            assert opcode is not Opcode.CONTINUATION
            if proto.client:
                bits = self.client_max_window_bits
            else:
                bits = self.server_max_window_bits
            self._compressor = zlib.compressobj(
                zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -int(bits),
            )

        data = self._compressor.compress(bytes(data))

        if fin:
            data += self._compressor.flush(zlib.Z_SYNC_FLUSH)
            data = data[:-4]

            if proto.client:
                no_context_takeover = self.client_no_context_takeover
            else:
                no_context_takeover = self.server_no_context_takeover

            if no_context_takeover:
                self._compressor = None

        return (rsv, data)

    def __repr__(self) -> str:
        descr = [f"client_max_window_bits={self.client_max_window_bits}"]
        if self.client_no_context_takeover:
            descr.append("client_no_context_takeover")
        descr.append(f"server_max_window_bits={self.server_max_window_bits}")
        if self.server_no_context_takeover:
            descr.append("server_no_context_takeover")
        if self.max_inbound_size is not None:
            descr.append(f"max_inbound_size={self.max_inbound_size}")

        return "<{} {}>".format(self.__class__.__name__, "; ".join(descr))


#: SUPPORTED_EXTENSIONS maps all supported extension names to their class.
#: This can be used to iterate all supported extensions of wsproto, instantiate
#: new extensions based on their name, or check if a given extension is
#: supported or not.
SUPPORTED_EXTENSIONS = {PerMessageDeflate.name: PerMessageDeflate}
