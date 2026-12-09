"""Read-your-writes visibility for cutovers between independent PostgreSQL.

Public entry points:

* :class:`~readafterwrite.gateway.ReadAfterWriteGateway` - two-pool gateway
  with the per-number version gate and cutover coordination.
* :class:`~readafterwrite.core.Receipt` / :class:`~readafterwrite.core.GateDecision`
  - receipt and explicit READY/WAITING read states.
* :func:`~readafterwrite.store.resolve_dsn` - ``T13_<SIDE>_DSN`` or ``LAB_*``.

Run the end-to-end drill with::

    python -m readafterwrite.experiment --quick

The probe supports the official Linux lab variables (``LAB_OLD_HOST``,
``LAB_NEW_HOST``, ...) and explicit ``T13_OLD_DSN`` / ``T13_NEW_DSN``.
"""

from .core import (
    CutoverState,
    GateDecision,
    GateStatus,
    Receipt,
    ReceiptLedger,
    Side,
    SideView,
    WaitReason,
    decide_gate,
)
from .gateway import CustomerRead, ReadAfterWriteGateway
from .store import MemorySideStore, SideStore, resolve_dsn

__version__ = "1.0.0"

__all__ = [
    "CutoverState",
    "CustomerRead",
    "GateDecision",
    "GateStatus",
    "MemorySideStore",
    "ReadAfterWriteGateway",
    "Receipt",
    "ReceiptLedger",
    "Side",
    "SideStore",
    "SideView",
    "WaitReason",
    "decide_gate",
    "resolve_dsn",
]
