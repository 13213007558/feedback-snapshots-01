from __future__ import annotations

import typing as t
import zlib

from ._json import _CompactJSON
from .encoding import base64_decode
from .encoding import base64_encode
from .encoding import want_bytes
from .exc import BadPayload
from .exc import PayloadBudgetExceeded
from .exc import SignatureBudgetExceeded
from .serializer import _PDataSerializer
from .serializer import Serializer
from .timed import TimedSerializer


def _check_budget(name: str, budget: int | None) -> None:
    if budget is not None and budget < 0:
        raise ValueError(f"{name} must be greater than or equal to 0")


class URLSafeSerializerMixin(Serializer[str]):
    """Mixed in with a regular serializer it will attempt to zlib
    compress the string to make it shorter if necessary. It will also
    base64 encode the string so that it can safely be placed in a URL.

    :param auth_budget: Maximum size in bytes of a signed value passed
        to :meth:`loads` before signature verification.
    :param body_budget: Maximum size in bytes of the recovered JSON
        payload before it is deserialized. Compressed payloads are
        decompressed up to this limit.
    """

    default_serializer: _PDataSerializer[str] = _CompactJSON

    def __init__(
        self,
        *args: t.Any,
        auth_budget: int | None = None,
        body_budget: int | None = None,
        **kwargs: t.Any,
    ):
        _check_budget("auth_budget", auth_budget)
        _check_budget("body_budget", body_budget)
        super().__init__(*args, **kwargs)
        self.auth_budget = auth_budget
        self.body_budget = body_budget

    def _check_auth_budget(self, payload: bytes) -> None:
        if self.auth_budget is not None and len(payload) > self.auth_budget:
            raise SignatureBudgetExceeded(
                f"Signed value size {len(payload)} exceeds auth budget"
                f" {self.auth_budget}",
                len(payload),
                self.auth_budget,
            )

    def _decompress(self, payload: bytes) -> bytes:
        if self.body_budget is None:
            return zlib.decompress(payload)

        decompressor = zlib.decompressobj()
        chunks: list[bytes] = []
        total = 0

        while payload:
            try:
                chunk = decompressor.decompress(
                    payload, self.body_budget + 1 - total
                )
            except ValueError:
                if total != self.body_budget:
                    raise

                chunk = b""

            chunks.append(chunk)
            total += len(chunk)

            if total > self.body_budget:
                raise PayloadBudgetExceeded(
                    f"Decompressed payload size exceeds body budget {self.body_budget}",
                    total,
                    self.body_budget,
                )

            if chunk:
                payload = decompressor.unconsumed_tail
                continue

            if not decompressor.eof:
                break

            payload = decompressor.unused_data

            if not payload:
                break

            decompressor = zlib.decompressobj()

        remaining = decompressor.flush(self.body_budget + 1 - total or 1)
        total += len(remaining)

        if total > self.body_budget:
            raise PayloadBudgetExceeded(
                f"Decompressed payload size exceeds body budget {self.body_budget}",
                total,
                self.body_budget,
            )

        chunks.append(remaining)
        return b"".join(chunks)

    def loads(self, s: str | bytes, *args: t.Any, **kwargs: t.Any) -> t.Any:
        self._check_auth_budget(want_bytes(s))
        return super().loads(s, *args, **kwargs)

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

        if self.body_budget is not None and len(json) > self.body_budget:
            raise PayloadBudgetExceeded(
                f"Payload size {len(json)} exceeds body budget {self.body_budget}",
                len(json),
                self.body_budget,
            )

        if decompress:
            try:
                json = self._decompress(json)
            except PayloadBudgetExceeded:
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
