"""Request body stream and per-request shared read quota primitives.

OpenAPI Core validation normally consumes a fully buffered ``bytes`` body.
Proxy and gateway style entry points sometimes hand a sequential body reader
to the validator instead: a headers-only check must not touch that stream at
all, while a body-decoding check may read it in several segments under one
shared byte budget for the whole request.

This module provides the small, framework-independent pieces used across the
request validator and the media type deserialization layer:

* :class:`BodyReadQuota` -- one accounting object shared by every body read
  of a single request (chunk reads and media adapter reads included);
* :class:`BodyReadQuotaExceeded` -- raised at the segment that crosses the
  quota;
* :func:`read_body_with_quota` -- the single drain choke point that pulls
  chunks from a reader and charges them to the shared quota.
"""

from typing import Any
from typing import Optional
from typing import Protocol
from typing import Union
from typing import runtime_checkable

from openapi_core.exceptions import OpenAPIError


class BodyReadQuotaExceeded(OpenAPIError):
    """Raised when a request body read would cross the shared read quota."""

    def __init__(self, limit: int, used: int, requested: int):
        self.limit = limit
        self.used = used
        self.requested = requested
        super().__init__(
            "Request body read quota exceeded: "
            f"limit={limit} bytes, accepted={used}, next segment={requested}"
        )


@runtime_checkable
class BodyReader(Protocol):
    """Sequential reader compatible with file-like ``read`` objects."""

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes; return ``b""`` at end of stream."""


BodySource = Union[bytes, bytearray, memoryview, BodyReader, None]


class BodyReadQuota:
    """A single shared byte budget for all body reads of one request.

    The quota counts bytes actually accepted from the underlying body source.
    It is shared between every chunk pull and every media adapter stage of
    the same request -- it is never recreated per segment, so a body that
    needs decoding cannot bypass the total by being counted piece by piece.
    """

    def __init__(self, limit: Optional[int] = None, used: int = 0):
        if limit is not None and limit < 0:
            raise ValueError("limit must be a non-negative integer or None")
        if used < 0:
            raise ValueError("used must be a non-negative integer")
        self.limit = limit
        self.used = used

    @property
    def remaining(self) -> Optional[int]:
        """Bytes still accepted before the quota is reached (``None`` if unlimited)."""
        if self.limit is None:
            return None
        return max(0, self.limit - self.used)

    def charge(self, size: int) -> None:
        """Account ``size`` accepted bytes, raising when the limit is crossed.

        A crossing charge is not recorded: ``used`` stays at the amount that
        was actually accepted, which is exactly the usable body prefix.
        """
        if size < 0:
            raise ValueError("read size must be non-negative")
        if self.limit is not None and self.used + size > self.limit:
            raise BodyReadQuotaExceeded(self.limit, self.used, size)
        self.used += size

    def reset(self) -> None:
        """Reset the accounting (the quota object stays reusable)."""
        self.used = 0


def coerce_read_quota(
    read_quota: Union[BodyReadQuota, int, None],
) -> Optional[BodyReadQuota]:
    """Normalize a quota argument to a :class:`BodyReadQuota`.

    An integer is interpreted as the byte limit of a fresh per-request quota.
    """
    if read_quota is None or isinstance(read_quota, BodyReadQuota):
        return read_quota
    if isinstance(read_quota, int):
        return BodyReadQuota(limit=read_quota)
    raise TypeError(
        "read_quota must be a BodyReadQuota, an integer byte limit, or None"
    )


def is_body_reader(source: Any) -> bool:
    return hasattr(source, "read") and callable(source.read)


def read_body_with_quota(
    source: BodySource,
    quota: Optional[BodyReadQuota] = None,
    chunk_size: int = 4096,
) -> bytes:
    """Drain a body source into bytes while enforcing a shared quota.

    Bytes sources are accounted in one step. Reader sources are pulled in
    chunks; each returned chunk is charged to the same ``quota`` before it is
    appended. A quota breach therefore stops the drain at the segment that
    crosses the budget -- before the assembled body reaches media decoding or
    schema validation.
    """
    if source is None:
        return b""

    if isinstance(source, (bytes, bytearray, memoryview)):
        data = bytes(source)
        if quota is not None:
            quota.charge(len(data))
        return data

    if not is_body_reader(source):
        raise TypeError("body source must be bytes or a readable stream")

    chunks: list[bytes] = []
    while True:
        chunk = source.read(chunk_size)
        if not chunk:
            break
        if quota is not None:
            quota.charge(len(chunk))
        chunks.append(bytes(chunk))

    return b"".join(chunks)
