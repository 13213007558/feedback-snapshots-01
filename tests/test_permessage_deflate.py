from __future__ import annotations

import zlib
from collections.abc import Sequence
from typing import TYPE_CHECKING, Optional, cast

import pytest

from wsproto import extensions as wpext
from wsproto import frame_protocol as fp

if TYPE_CHECKING:
    from typing import TypedDict

    class Params(TypedDict, total=False):
        client_no_context_takeover: bool
        client_max_window_bits: Optional[int]
        server_no_context_takeover: bool
        server_max_window_bits: Optional[int]

else:
    Params = dict


class TestPerMessageDeflate:
    parameter_sets: Sequence[Params] = [
        {
            "client_no_context_takeover": False,
            "client_max_window_bits": 15,
            "server_no_context_takeover": False,
            "server_max_window_bits": 15,
        },
        {
            "client_no_context_takeover": True,
            "client_max_window_bits": 9,
            "server_no_context_takeover": False,
            "server_max_window_bits": 15,
        },
        {
            "client_no_context_takeover": False,
            "client_max_window_bits": 15,
            "server_no_context_takeover": True,
            "server_max_window_bits": 9,
        },
        {
            "client_no_context_takeover": True,
            "client_max_window_bits": 9,
            "server_no_context_takeover": True,
            "server_max_window_bits": 9,
        },
        {"client_no_context_takeover": True, "server_max_window_bits": 9},
        {"server_no_context_takeover": True, "client_max_window_bits": 9},
        {"client_max_window_bits": None, "server_max_window_bits": None},
        {},
    ]

    def make_offer_string(self, params: Params) -> str:
        offer = ["permessage-deflate"]

        if "client_max_window_bits" in params:
            if params["client_max_window_bits"] is None:
                offer.append("client_max_window_bits")
            else:
                offer.append(
                    "client_max_window_bits=%d" % params["client_max_window_bits"],
                )
        if "server_max_window_bits" in params:
            if params["server_max_window_bits"] is None:
                offer.append("server_max_window_bits")
            else:
                offer.append(
                    "server_max_window_bits=%d" % params["server_max_window_bits"],
                )
        if params.get("client_no_context_takeover", False):
            offer.append("client_no_context_takeover")
        if params.get("server_no_context_takeover", False):
            offer.append("server_no_context_takeover")

        return "; ".join(offer)

    def compare_params_to_string(
        self, params: Params, ext: wpext.PerMessageDeflate, param_string: str,
    ) -> None:
        if "client_max_window_bits" in params:
            if params["client_max_window_bits"] is None:
                bits = ext.client_max_window_bits
            else:
                bits = params["client_max_window_bits"]
            assert "client_max_window_bits=%d" % bits in param_string
        if "server_max_window_bits" in params:
            if params["server_max_window_bits"] is None:
                bits = ext.server_max_window_bits
            else:
                bits = params["server_max_window_bits"]
            assert "server_max_window_bits=%d" % bits in param_string
        if params.get("client_no_context_takeover", False):
            assert "client_no_context_takeover" in param_string
        if params.get("server_no_context_takeover", False):
            assert "server_no_context_takeover" in param_string

    @pytest.mark.parametrize("params", parameter_sets)
    def test_offer(self, params: Params) -> None:
        ext = wpext.PerMessageDeflate(**params)
        offer = ext.offer()
        offer = cast("str", offer)

        self.compare_params_to_string(params, ext, offer)

    @pytest.mark.parametrize("params", parameter_sets)
    def test_finalize(self, params: Params) -> None:
        ext = wpext.PerMessageDeflate()
        assert not ext.enabled()

        if "client_max_window_bits" in params:
            if params["client_max_window_bits"] is None:
                del params["client_max_window_bits"]
        if "server_max_window_bits" in params:
            if params["server_max_window_bits"] is None:
                del params["server_max_window_bits"]
        offer = self.make_offer_string(params)
        ext.finalize(offer)

        if params.get("client_max_window_bits", None):
            assert ext.client_max_window_bits == params["client_max_window_bits"]
        if params.get("server_max_window_bits", None):
            assert ext.server_max_window_bits == params["server_max_window_bits"]
        assert ext.client_no_context_takeover is params.get(
            "client_no_context_takeover", False,
        )
        assert ext.server_no_context_takeover is params.get(
            "server_no_context_takeover", False,
        )

        assert ext.enabled()

    def test_finalize_ignores_rubbish(self) -> None:
        ext = wpext.PerMessageDeflate()
        assert not ext.enabled()

        ext.finalize("i am the lizard queen; worship me")

        assert ext.enabled()

    @pytest.mark.parametrize("params", parameter_sets)
    def test_accept(self, params: Params) -> None:
        ext = wpext.PerMessageDeflate()
        assert not ext.enabled()

        offer = self.make_offer_string(params)
        response = ext.accept(offer)
        response = cast("str", response)

        if ext.client_no_context_takeover:
            assert "client_no_context_takeover" in response
        if ext.server_no_context_takeover:
            assert "server_no_context_takeover" in response
        if "client_max_window_bits" in params:
            if params["client_max_window_bits"] is None:
                bits = ext.client_max_window_bits
            else:
                bits = params["client_max_window_bits"]
            assert ext.client_max_window_bits == bits
            assert "client_max_window_bits=%d" % bits in response
        if "server_max_window_bits" in params:
            if params["server_max_window_bits"] is None:
                bits = ext.server_max_window_bits
            else:
                bits = params["server_max_window_bits"]
            assert ext.server_max_window_bits == bits
            assert "server_max_window_bits=%d" % bits in response

    def test_accept_ignores_rubbish(self) -> None:
        ext = wpext.PerMessageDeflate()
        assert not ext.enabled()

        ext.accept("i am the lizard queen; worship me")

        assert ext.enabled()

    def test_inbound_uncompressed_control_frame(self) -> None:
        payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.PING, fp.RsvBits(False, False, False), len(payload),
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1

        data = ext.frame_inbound_payload_data(proto, payload)
        assert data == payload

        assert ext.frame_inbound_complete(proto, True) is None

    def test_inbound_compressed_control_frame(self) -> None:
        payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.PING, fp.RsvBits(True, False, False), len(payload),
        )
        assert result == fp.CloseReason.PROTOCOL_ERROR

    def test_inbound_compressed_continuation_frame(self) -> None:
        payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.CONTINUATION, fp.RsvBits(True, False, False), len(payload),
        )
        assert result == fp.CloseReason.PROTOCOL_ERROR

    def test_inbound_uncompressed_data_frame(self) -> None:
        payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.BINARY, fp.RsvBits(False, False, False), len(payload),
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1

        data = ext.frame_inbound_payload_data(proto, payload)
        assert data == payload

        assert ext.frame_inbound_complete(proto, True) is None

    @pytest.mark.parametrize("client", [True, False])
    def test_client_inbound_compressed_single_data_frame(self, client: bool) -> None:
        payload = b"x" * 23
        compressed_payload = b"\xaa\xa8\xc0\n\x00\x00"

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        result = ext.frame_inbound_header(
            proto,
            fp.Opcode.BINARY,
            fp.RsvBits(True, False, False),
            len(compressed_payload),
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1

        data = ext.frame_inbound_payload_data(proto, compressed_payload)
        assert isinstance(data, bytes)
        data2 = ext.frame_inbound_complete(proto, True)
        assert isinstance(data2, bytes)
        assert data + data2 == payload

    @pytest.mark.parametrize("client", [True, False])
    def test_client_inbound_compressed_multiple_data_frames(self, client: bool) -> None:
        payload = b"x" * 23
        compressed_payload = b"\xaa\xa8\xc0\n\x00\x00"
        split = 3
        data = b""

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.BINARY, fp.RsvBits(True, False, False), split,
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1
        result2 = ext.frame_inbound_payload_data(proto, compressed_payload[:split])
        assert not isinstance(result2, fp.CloseReason)
        data += result2
        assert ext.frame_inbound_complete(proto, False) is None

        result3 = ext.frame_inbound_header(
            proto,
            fp.Opcode.CONTINUATION,
            fp.RsvBits(False, False, False),
            len(compressed_payload) - split,
        )
        assert isinstance(result3, fp.RsvBits)
        assert result3.rsv1
        result4 = ext.frame_inbound_payload_data(proto, compressed_payload[split:])
        assert not isinstance(result4, fp.CloseReason)
        data += result4

        result5 = ext.frame_inbound_complete(proto, True)
        assert isinstance(result5, bytes)
        data += result5

        assert data == payload

    @pytest.mark.parametrize("client", [True, False])
    def test_client_decompress_after_uncompressible_frame(self, client: bool) -> None:
        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        # A PING frame
        ext.frame_inbound_header(
            proto, fp.Opcode.PING, fp.RsvBits(False, False, False), 0,
        )
        result2 = ext.frame_inbound_payload_data(proto, b"")
        assert not isinstance(result2, fp.CloseReason)
        assert ext.frame_inbound_complete(proto, True) is None

        # A compressed TEXT frame
        payload = b"x" * 23
        compressed_payload = b"\xaa\xa8\xc0\n\x00\x00"

        result3 = ext.frame_inbound_header(
            proto,
            fp.Opcode.TEXT,
            fp.RsvBits(True, False, False),
            len(compressed_payload),
        )
        assert isinstance(result3, fp.RsvBits)
        assert result3.rsv1
        result4 = ext.frame_inbound_payload_data(proto, compressed_payload)
        assert result4 == payload

        result5 = ext.frame_inbound_complete(proto, True)
        assert not isinstance(result5, fp.CloseReason)

    def test_inbound_bad_zlib_payload(self) -> None:
        compressed_payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto,
            fp.Opcode.BINARY,
            fp.RsvBits(True, False, False),
            len(compressed_payload),
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1
        result2 = ext.frame_inbound_payload_data(proto, compressed_payload)
        assert result2 is fp.CloseReason.INVALID_FRAME_PAYLOAD_DATA

    def test_inbound_bad_zlib_decoder_end_state(self) -> None:
        compressed_payload = b"x" * 23

        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        result = ext.frame_inbound_header(
            proto,
            fp.Opcode.BINARY,
            fp.RsvBits(True, False, False),
            len(compressed_payload),
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1

        class FailDecompressor:
            def decompress(self, data: bytes) -> bytes:
                return b""

            def flush(self) -> None:
                raise zlib.error()

        ext._decompressor = cast("zlib._Decompress", FailDecompressor())
        result2 = ext.frame_inbound_complete(proto, True)

        assert result2 is fp.CloseReason.INVALID_FRAME_PAYLOAD_DATA

    @pytest.mark.parametrize(
        "client,no_context_takeover",
        [(True, True), (True, False), (False, True), (False, False)],
    )
    def test_decompressor_reset(self, client: bool, no_context_takeover: bool) -> None:
        if client:
            args = {"server_no_context_takeover": no_context_takeover}
        else:
            args = {"client_no_context_takeover": no_context_takeover}
        ext = wpext.PerMessageDeflate(**args)
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        result = ext.frame_inbound_header(
            proto, fp.Opcode.BINARY, fp.RsvBits(True, False, False), 0,
        )
        assert isinstance(result, fp.RsvBits)
        assert result.rsv1

        assert ext._decompressor is not None

        result2 = ext.frame_inbound_complete(proto, True)
        assert not isinstance(result2, fp.CloseReason)

        if no_context_takeover:
            assert ext._decompressor is None
        else:
            assert ext._decompressor is not None

        result3 = ext.frame_inbound_header(
            proto, fp.Opcode.BINARY, fp.RsvBits(True, False, False), 0,
        )
        assert isinstance(result3, fp.RsvBits)
        assert result3.rsv1

        assert ext._decompressor is not None

    def test_outbound_uncompressible_opcode(self) -> None:
        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])

        rsv = fp.RsvBits(False, False, False)
        payload = b"x" * 23

        rsv, data = ext.frame_outbound(proto, fp.Opcode.PING, rsv, payload, True)

        assert rsv.rsv1 is False
        assert data == payload

    @pytest.mark.parametrize("client", [True, False])
    def test_outbound_compress_single_frame(self, client: bool) -> None:
        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        rsv = fp.RsvBits(False, False, False)
        payload = b"x" * 23
        compressed_payload = b"\xaa\xa8\xc0\n\x00\x00"

        rsv, data = ext.frame_outbound(proto, fp.Opcode.BINARY, rsv, payload, True)

        assert rsv.rsv1 is True
        assert data == compressed_payload

    @pytest.mark.parametrize("client", [True, False])
    def test_outbound_compress_multiple_frames(self, client: bool) -> None:
        ext = wpext.PerMessageDeflate()
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])

        rsv = fp.RsvBits(False, False, False)
        payload = b"x" * 23
        split = 12
        compressed_payload = b"\xaa\xa8\xc0\n\x00\x00"

        rsv, data = ext.frame_outbound(
            proto, fp.Opcode.BINARY, rsv, payload[:split], False,
        )
        assert rsv.rsv1 is True

        rsv = fp.RsvBits(False, False, False)
        rsv, more_data = ext.frame_outbound(
            proto, fp.Opcode.CONTINUATION, rsv, payload[split:], True,
        )
        assert rsv.rsv1 is False
        assert data + more_data == compressed_payload

    @pytest.mark.parametrize(
        "client,no_context_takeover",
        [(True, True), (True, False), (False, True), (False, False)],
    )
    def test_compressor_reset(self, client: bool, no_context_takeover: bool) -> None:
        if client:
            args = {"client_no_context_takeover": no_context_takeover}
        else:
            args = {"server_no_context_takeover": no_context_takeover}
        ext = wpext.PerMessageDeflate(**args)
        ext._enabled = True
        proto = fp.FrameProtocol(client=client, extensions=[ext])
        rsv = fp.RsvBits(False, False, False)

        rsv, data = ext.frame_outbound(proto, fp.Opcode.BINARY, rsv, b"", False)
        assert rsv.rsv1 is True
        assert ext._compressor is not None

        rsv = fp.RsvBits(False, False, False)
        rsv, data = ext.frame_outbound(proto, fp.Opcode.CONTINUATION, rsv, b"", True)
        assert rsv.rsv1 is False
        if no_context_takeover:
            assert ext._compressor is None
        else:
            assert ext._compressor is not None

        rsv = fp.RsvBits(False, False, False)
        rsv, data = ext.frame_outbound(proto, fp.Opcode.BINARY, rsv, b"", False)
        assert rsv.rsv1 is True
        assert ext._compressor is not None

    @pytest.mark.parametrize("params", parameter_sets)
    def test_repr(self, params: Params) -> None:
        ext = wpext.PerMessageDeflate(**params)
        self.compare_params_to_string(params, ext, repr(ext))


# A short, normal piece of text produced by the local encoder. Its inflated
# size (26 bytes) is what the decompression accounting must measure.
SHORT_TEXT = "hello, permessage-deflate!"
SHORT_BYTES = SHORT_TEXT.encode("utf-8")


class TestPerMessageDeflateDecompressionLimit:
    def _encode_frames(
        self, payload: bytes, split: int | None, no_context_takeover: bool,
    ) -> list[bytes]:
        """Use the local outbound encoder to make real compressed frames."""
        ext = wpext.PerMessageDeflate(
            client_no_context_takeover=no_context_takeover,
        )
        ext._enabled = True
        proto = fp.FrameProtocol(client=True, extensions=[ext])
        if split is None:
            return [
                ext.frame_outbound(
                    proto, fp.Opcode.TEXT, fp.RsvBits(False, False, False),
                    payload, True,
                )[1],
            ]
        _, first = ext.frame_outbound(
            proto, fp.Opcode.TEXT, fp.RsvBits(False, False, False),
            payload[:split], False,
        )
        _, second = ext.frame_outbound(
            proto, fp.Opcode.CONTINUATION, fp.RsvBits(False, False, False),
            payload[split:], True,
        )
        return [first, second]

    def _decode(
        self, ext: wpext.PerMessageDeflate, frames: list[bytes],
    ) -> tuple[bytes, fp.CloseReason | None, str | None]:
        """Drive inbound frames, returning delivered bytes and stop reason."""
        proto = fp.FrameProtocol(client=False, extensions=[ext])
        delivered = b""
        stop_stage: str | None = None
        reason: fp.CloseReason | None = None

        header_result = ext.frame_inbound_header(
            proto, fp.Opcode.TEXT, fp.RsvBits(True, False, False), len(frames[0]),
        )
        assert not isinstance(header_result, fp.CloseReason)

        result = ext.frame_inbound_payload_data(proto, frames[0])
        if isinstance(result, fp.CloseReason):
            return delivered, result, "first_payload"
        delivered += result

        if len(frames) == 1:
            complete = ext.frame_inbound_complete(proto, True)
            if isinstance(complete, fp.CloseReason):
                return delivered, complete, "complete"
            return delivered + complete, None, stop_stage

        middle = ext.frame_inbound_complete(proto, False)
        assert middle is None
        header_result = ext.frame_inbound_header(
            proto,
            fp.Opcode.CONTINUATION,
            fp.RsvBits(False, False, False),
            len(frames[1]),
        )
        assert not isinstance(header_result, fp.CloseReason)

        result = ext.frame_inbound_payload_data(proto, frames[1])
        if isinstance(result, fp.CloseReason):
            return delivered, result, "second_payload"
        delivered += result

        complete = ext.frame_inbound_complete(proto, True)
        if isinstance(complete, fp.CloseReason):
            return delivered, complete, "complete"
        return delivered + complete, None, stop_stage

    def _make_decoder(
        self, max_inbound_size: int | None, no_context_takeover: bool,
    ) -> wpext.PerMessageDeflate:
        # A server reading client frames keys its inbound reset off the
        # client_* no-context-takeover negotiation.
        ext = wpext.PerMessageDeflate(
            client_no_context_takeover=no_context_takeover,
            max_inbound_size=max_inbound_size,
        )
        ext._enabled = True
        return ext

    def test_default_is_unlimited(self) -> None:
        ext = wpext.PerMessageDeflate()
        assert ext.max_inbound_size is None
        assert ext.inbound_message_size == 0
        assert ext.inbound_window_size == 0
        assert ext.inbound_limit_hit is None

    def test_invalid_limit_rejected(self) -> None:
        with pytest.raises(ValueError, match="max_inbound_size"):
            wpext.PerMessageDeflate(max_inbound_size=-1)
        ext = wpext.PerMessageDeflate()
        with pytest.raises(ValueError, match="max_inbound_size"):
            ext.max_inbound_size = -7

    def test_limit_survives_repr(self) -> None:
        ext = wpext.PerMessageDeflate(max_inbound_size=4096)
        assert "max_inbound_size=4096" in repr(ext)
        assert "max_inbound_size" not in repr(wpext.PerMessageDeflate())

    @pytest.mark.parametrize("no_context_takeover", [False, True])
    @pytest.mark.parametrize("split", [None, 5])
    def test_short_text_accepted_under_limit(
        self, no_context_takeover: bool, split: int | None,
    ) -> None:
        frames = self._encode_frames(SHORT_BYTES, split, no_context_takeover)
        ext = self._make_decoder(4096, no_context_takeover)

        delivered, reason, _ = self._decode(ext, frames)

        assert reason is None
        assert delivered == SHORT_BYTES
        assert ext.inbound_limit_hit is None
        assert ext.inbound_message_size == 0
        if no_context_takeover:
            # Independent per-message window is reset after each message.
            assert ext.inbound_window_size == 0
        else:
            assert ext.inbound_window_size == len(SHORT_BYTES)

    @pytest.mark.parametrize("split", [None, 5])
    def test_exact_fit_is_allowed(self, split: int | None) -> None:
        frames = self._encode_frames(SHORT_BYTES, split, False)
        ext = self._make_decoder(len(SHORT_BYTES), False)

        delivered, reason, _ = self._decode(ext, frames)

        assert reason is None
        assert delivered == SHORT_BYTES
        assert ext.inbound_window_size == len(SHORT_BYTES)

    @pytest.mark.parametrize("split", [None, 5])
    def test_oversize_message_stops_with_message_too_big(
        self, split: int | None,
    ) -> None:
        frames = self._encode_frames(SHORT_BYTES, split, False)
        ext = self._make_decoder(len(SHORT_BYTES) - 1, False)

        delivered, reason, stage = self._decode(ext, frames)

        assert reason is fp.CloseReason.MESSAGE_TOO_BIG
        # The limit trips at the first delivery point that runs the inflation
        # past the ceiling: inside a payload, or at frame completion.
        assert stage in {"first_payload", "second_payload", "complete"}
        assert ext.inbound_limit_hit is fp.CloseReason.MESSAGE_TOO_BIG
        # No partial bytes are handed up for an oversize message.
        assert delivered == b""

    def test_zip_bomb_is_caught_inside_payload(self) -> None:
        # 1 MiB of a single repeated byte compresses to roughly a KiB, giving
        # an extreme compression ratio that must not be allowed to inflate.
        bomb = b"0" * (1024 * 1024)
        frames = self._encode_frames(bomb, None, False)
        assert len(frames[0]) < 2048

        ext = self._make_decoder(8192, False)
        proto = fp.FrameProtocol(client=False, extensions=[ext])
        ext.frame_inbound_header(
            proto, fp.Opcode.TEXT, fp.RsvBits(True, False, False), len(frames[0]),
        )
        result = ext.frame_inbound_payload_data(proto, frames[0])

        assert result is fp.CloseReason.MESSAGE_TOO_BIG
        # Memory stays bounded at exactly the configured ceiling.
        assert ext.inbound_window_size == 8192
        assert ext.inbound_limit_hit is fp.CloseReason.MESSAGE_TOO_BIG

    def test_fragmented_zip_bomb_is_caught(self) -> None:
        bomb = b"0" * (1024 * 1024)
        frames = self._encode_frames(bomb, 512 * 1024, False)
        ext = self._make_decoder(8192, False)

        delivered, reason, stage = self._decode(ext, frames)

        assert reason is fp.CloseReason.MESSAGE_TOO_BIG
        assert stage == "second_payload"
        assert ext.inbound_window_size == 8192

    def test_takeover_accumulates_across_messages(self) -> None:
        # Cross-message window: the counter carries over, so the second message
        # trips a ceiling that each individual message would fit under.
        ext = self._make_decoder(40, False)
        first = self._encode_frames(SHORT_BYTES, None, False)
        delivered, reason, _ = self._decode(ext, first)
        assert reason is None
        assert delivered == SHORT_BYTES
        assert ext.inbound_window_size == len(SHORT_BYTES)

        second = self._encode_frames(SHORT_BYTES, None, False)
        delivered, reason, _ = self._decode(ext, second)
        assert reason is fp.CloseReason.MESSAGE_TOO_BIG
        assert ext.inbound_window_size == 40

    def test_no_context_takeover_resets_window_each_message(self) -> None:
        # Independent per-message windows: every message starts from zero, so a
        # ceiling above one message keeps accepting further messages.
        ext = self._make_decoder(60, True)
        for _ in range(3):
            frames = self._encode_frames(SHORT_BYTES, None, True)
            delivered, reason, _ = self._decode(ext, frames)
            assert reason is None
            assert delivered == SHORT_BYTES
            assert ext.inbound_window_size == 0
            assert ext.inbound_limit_hit is None

    def test_failure_is_sticky_but_a_new_connection_is_clean(self) -> None:
        ext = self._make_decoder(10, False)
        frames = self._encode_frames(SHORT_BYTES, None, False)
        _, reason, _ = self._decode(ext, frames)
        assert reason is fp.CloseReason.MESSAGE_TOO_BIG

        # The failed extension keeps explaining the failure and refuses more.
        assert ext.inbound_limit_hit is fp.CloseReason.MESSAGE_TOO_BIG
        again, reason2, _ = self._decode(
            ext, self._encode_frames(SHORT_BYTES, None, False),
        )
        assert reason2 is fp.CloseReason.MESSAGE_TOO_BIG

        # A freshly negotiated connection (new extension instance) works fine.
        fresh = self._make_decoder(4096, False)
        delivered, reason3, _ = self._decode(
            fresh, self._encode_frames(SHORT_BYTES, None, False),
        )
        assert reason3 is None
        assert delivered == SHORT_BYTES
        assert fresh.inbound_limit_hit is None

