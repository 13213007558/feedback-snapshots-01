"""Cross-Redis BITFIELD cutover drill for FB-20261209-SS-T03.

The package implements the corrected metering protocol: canonical
multi-operation BITFIELD batches, atomic request-id idempotency with stored
per-operation receipts, fence-based old/new cutover and cutback with ordered
log replay, and an independent bit-field oracle for three-way receipt /
overflow / write correspondence.

Public entry points:

* :class:`bitfield_cutover.protocol.BatchRequest` - canonical idempotent batch.
* :class:`bitfield_cutover.store.Endpoint` - atomic Lua applier and ledger.
* :mod:`bitfield_cutover.scenario` - the multi-peer laboratory acceptance drill.
"""

from .protocol import BatchRequest, Op
from .schema import DEVICE_FIELDS, BitPacker, FieldSpec, evaluate_ops
from .store import Endpoint, Router

__all__ = [
    "BatchRequest",
    "Op",
    "DEVICE_FIELDS",
    "BitPacker",
    "FieldSpec",
    "evaluate_ops",
    "Endpoint",
    "Router",
]
