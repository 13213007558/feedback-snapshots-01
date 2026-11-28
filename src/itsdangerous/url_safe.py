from __future__ import annotations

import typing as t
import zlib

from ._json import _CompactJSON
from .encoding import base64_decode
from .encoding import base64_encode
from .exc import BadPayload
from .exc import PayloadTooLarge
from .serializer import _PDataSerializer
from .serializer import Serializer
from .timed import TimedSerializer


def _bounded_decompress(data: bytes, max_size: int | None) -> bytes:
    """Decompress zlib ``data`` without ever buffering more than
    ``max_size`` bytes of output. When a limit is configured and the
    decompressed body would exceed it, :class:`.PayloadTooLarge` is
    raised as soon as the limit is crossed, so a compression bomb can
    never force the full expanded body into memory.
    """
    if max_size is None:
        return zlib.decompress(data)

    decompressor = zlib.decompressobj()
    # Ask for one byte beyond the budget; any returned data past the
    # budget proves the body is too large without materializing it all.
    output = decompressor.decompress(data, max_size + 1)

    if len(output) > max_size:
        raise PayloadTooLarge(
            f"Decompressed payload length exceeds the maximum"
            f" {max_size} bytes.",
            actual_size=len(output),
            max_size=max_size,
        )

    # There may still be buffered output even when the first call fit.
    if not decompressor.eof:
        output += decompressor.flush()

        if len(output) > max_size:
            raise PayloadTooLarge(
                f"Decompressed payload length exceeds the maximum"
                f" {max_size} bytes.",
                actual_size=len(output),
                max_size=max_size,
            )

    return output


class URLSafeSerializerMixin(Serializer[str]):
    """Mixed in with a regular serializer it will attempt to zlib
    compress the string to make it shorter if necessary. It will also
    base64 encode the string so that it can safely be placed in a URL.
    """

    default_serializer: _PDataSerializer[str] = _CompactJSON

    def load_payload(
        self,
        payload: bytes,
        *args: t.Any,
        serializer: t.Any | None = None,
        **kwargs: t.Any,
    ) -> t.Any:
        decompress = False

        if payload.startswith(b"."):
            payload = payload[1:]
            decompress = True

        try:
            json = base64_decode(payload)
        except Exception as e:
            raise BadPayload(
                "Could not base64 decode the payload because of an exception",
                original_error=e,
            ) from e

        if decompress:
            try:
                json = _bounded_decompress(json, self.max_payload_size)
            except PayloadTooLarge:
                raise
            except Exception as e:
                raise BadPayload(
                    "Could not zlib decompress the payload before decoding the payload",
                    original_error=e,
                ) from e

        return super().load_payload(json, *args, **kwargs)

    def dump_payload(self, obj: t.Any) -> bytes:
        json = super().dump_payload(obj)
        is_compressed = False
        compressed = zlib.compress(json)

        if len(compressed) < (len(json) - 1):
            json = compressed
            is_compressed = True

        base64d = base64_encode(json)

        if is_compressed:
            base64d = b"." + base64d

        return base64d


class URLSafeSerializer(URLSafeSerializerMixin, Serializer[str]):
    """Works like :class:`.Serializer` but dumps and loads into a URL
    safe string consisting of the upper and lowercase character of the
    alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """


class URLSafeTimedSerializer(URLSafeSerializerMixin, TimedSerializer[str]):
    """Works like :class:`.TimedSerializer` but dumps and loads into a
    URL safe string consisting of the upper and lowercase character of
    the alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """
