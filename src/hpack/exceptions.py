"""
Exceptions used in hpack.
"""
from __future__ import annotations

from typing import Any

#: Quota kind for the computational-work budget (see
#: :attr:`Decoder.max_decode_work`).
QUOTA_DECODE_WORK = "decode_work"

#: Quota kind for the decompressed header-list size budget (see
#: :attr:`Decoder.max_header_list_size`).
QUOTA_HEADER_LIST_SIZE = "header_list_size"


class HPACKError(Exception):
    """
    The base class for all ``hpack`` exceptions.
    """



class HPACKDecodingError(HPACKError):
    """
    An error has been encountered while performing HPACK decoding.
    """



class InvalidTableIndexError(HPACKDecodingError):
    """
    An invalid table index was received.

    .. versionadded:: 4.1.0
    """

class InvalidTableIndex(InvalidTableIndexError):  # noqa: N818
    """
    An invalid table index was received.

    .. deprecated:: 4.1.0
       Renamed to :class:`InvalidTableIndexError`, use it instead.
    """


class HeaderDecodeLimitError(HPACKDecodingError):
    """
    Base class for a header block rejected because a configured decode quota
    was exceeded.

    The :attr:`quota` attribute identifies which budget was exhausted, so a
    proxy can tell computational-work limits apart from delivered header-field
    size limits even when both are configured.

    A quota rejection may happen after the decoder has already applied part of
    the block (for example an incremental table update), so the :class:`Decoder`
    context is invalidated: ``Decoder.context_usable`` becomes ``False`` and
    further calls to :meth:`Decoder.decode` raise
    :class:`DecoderContextClosedError`. The decoder instance must not be reused;
    create a new one for the next header block / connection.

    .. versionadded:: 4.3.0
    """

    #: Stable identifier of the quota that was exceeded.
    quota: str = "header_decode_limit"

    #: The configured quota value that was exceeded, if known.
    limit: int | None

    #: The amount of the quota consumed when the rejection was raised.
    used: int | None

    #: Number of input octets the decoder had settled before the rejection
    #: point (the offset of the representation that was being decoded).
    bytes_consumed: int

    #: Header fields already decoded for the rejected block, as raw
    #: ``(name, value)`` tuples. The block itself was not delivered.
    partial_headers: list[Any]

    def __init__(
        self,
        message: str,
        *,
        limit: int | None = None,
        used: int | None = None,
    ) -> None:
        super().__init__(message)

        self.limit = limit
        self.used = used
        # Filled in by Decoder.decode's quota handler with the block position
        # and the fields already decoded when the rejection was raised.
        self.bytes_consumed: int = 0
        self.partial_headers: list[Any] = []


class OversizedHeaderListError(HeaderDecodeLimitError):
    """
    A header list that was larger than we allow has been received. This may be
    a DoS attack.

    This is the :data:`~hpack.exceptions.QUOTA_HEADER_LIST_SIZE` quota rejection:
    :attr:`quota` is ``"header_list_size"`` and :attr:`used` is the accumulated
    RFC 7541 section 4.1 entry size (``32 + len(name) + len(value)`` per
    field) that crossed :attr:`limit`.

    .. versionadded:: 2.3.0

    .. versionchanged:: 4.3.0
       Now carries the quota identity and consumption snapshot and invalidates
       the decoder context like :class:`DecodeWorkLimitExceededError`.
    """

    quota = QUOTA_HEADER_LIST_SIZE


class DecodeWorkLimitExceededError(HeaderDecodeLimitError):
    """
    A header block required more computational work than
    ``Decoder.max_decode_work`` allows.

    This is the :data:`~hpack.exceptions.QUOTA_DECODE_WORK` quota rejection:
    :attr:`quota` is ``"decode_work"``. Work units account for wire-octet
    parsing (one unit per consumed block octet) plus Huffman state-machine
    steps (two units per Huffman-coded octet). The counter is checked while
    Huffman decoding runs, so a small but expensive payload cannot run away.

    .. versionadded:: 4.3.0
    """

    quota = QUOTA_DECODE_WORK


class DecoderContextClosedError(HPACKDecodingError):
    """
    :meth:`Decoder.decode` was called on a decoder whose HPACK context was
    already invalidated by a quota rejection.

    After a :class:`HeaderDecodeLimitError` the dynamic table may reflect part
    of the rejected block, so continuing to decode consecutive blocks on the
    same :class:`Decoder` would mix state from a block that was never accepted.
    This error makes that state boundary explicit: the caller must create a
    fresh :class:`Decoder` (a new HPACK context) before decoding further
    blocks.

    .. versionadded:: 4.3.0
    """


class InvalidTableSizeError(HPACKDecodingError):
    """
    An attempt was made to change the decoder table size to a value larger than
    allowed, or the list was shrunk and the remote peer didn't shrink their
    table size.

    .. versionadded:: 3.0.0
    """
