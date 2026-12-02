"""
HTTP/2 header encoding for Python.
"""
from __future__ import annotations

from .exceptions import (
    DecoderContextClosedError,
    DecodeWorkLimitExceededError,
    HeaderDecodeLimitError,
    HPACKDecodingError,
    HPACKError,
    InvalidTableIndex,
    InvalidTableIndexError,
    InvalidTableSizeError,
    OversizedHeaderListError,
)
from .hpack import Decoder, Encoder
from .struct import HeaderTuple, NeverIndexedHeaderTuple

__all__ = [
    "DecodeWorkLimitExceededError",
    "Decoder",
    "DecoderContextClosedError",
    "Encoder",
    "HPACKDecodingError",
    "HPACKError",
    "HeaderDecodeLimitError",
    "HeaderTuple",
    "InvalidTableIndex",
    "InvalidTableIndexError",
    "InvalidTableSizeError",
    "NeverIndexedHeaderTuple",
    "OversizedHeaderListError",
]

__version__ = "4.3.0+dev"
