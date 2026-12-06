"""Watch-driven local permission cache for Authzed/SpiceDB.

Public entry points:

* :class:`WatchCacheConsumer` -- consumes ``WatchService.Watch`` streams and
  maintains a durable, replayable relationship cache.
* :class:`PermissionCache` -- the in-memory relationship set and update
  application logic.
* :class:`StateStore`, :class:`ReceivedBatch`, :class:`CommitRecord` -- the
  three independently checkable ledgers (received batches, commits, cursor).
* :func:`relationship_key` -- canonical cache key for a relationship.
"""

from .consumer import BatchUpdateHook, WatchCacheConsumer, WatchStream
from .model import (
    OPERATION_CREATE,
    OPERATION_DELETE,
    OPERATION_TOUCH,
    OPERATION_UNSPECIFIED,
    PermissionCache,
    WatchCacheProtocolError,
    relationship_key,
)
from .state import CommitRecord, ReceivedBatch, StateStore, UpdateEntry

__all__ = [
    "BatchUpdateHook",
    "CommitRecord",
    "OPERATION_CREATE",
    "OPERATION_DELETE",
    "OPERATION_TOUCH",
    "OPERATION_UNSPECIFIED",
    "PermissionCache",
    "ReceivedBatch",
    "StateStore",
    "UpdateEntry",
    "WatchCacheConsumer",
    "WatchCacheProtocolError",
    "WatchStream",
    "relationship_key",
]
