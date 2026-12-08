"""Cutover-safe server-side export with snapshot-bound continuation tokens.

This package implements the handoff pattern for a SQLAlchemy streaming
export that survives a PostgreSQL write-database cutover:

* every export view is identified by a signed, generation-scoped identity
  (``old``/``new`` + the physical PostgreSQL cluster ``system_identifier``
  + an exported repeatable-read snapshot);
* continuation positions are HMAC-signed tokens that bind the exact view
  and the last ordered key ``(sort_key, id)``;
* live exports use SQLAlchemy server-side cursors (``stream_results`` +
  ``yield_per``) in bounded batches;
* a reload/resume process re-attaches the pinned snapshot and continues
  with a keyset seek, so no row is re-read or skipped;
* tokens that cross database generations / clusters are rejected with a
  precise reason code before any query is issued.

The executable acceptance scenario is :mod:`cutover_lab.verify`.
"""

from .tokens import (
    Continuation,
    TokenError,
    ViewBinding,
    decode_token,
    encode_token,
)

__version__ = "1.0.0"

__all__ = [
    "Continuation",
    "TokenError",
    "ViewBinding",
    "decode_token",
    "encode_token",
]
