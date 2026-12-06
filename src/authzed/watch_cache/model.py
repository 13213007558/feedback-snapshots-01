"""In-memory permission cache maintained from Authzed Watch updates.

The cache is a plain set of canonical relationship keys plus the latest
``Relationship`` protobuf for each key. It is deliberately small and
deterministic: applying an ordered sequence of ``RelationshipUpdate`` messages
reproduces the same cache state, which is what allows a rebuilt consumer to
replay its commit journal.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Final

from authzed.api.v1.core_pb2 import Relationship, RelationshipUpdate

# Re-export the wire operation constants so consumers do not need to import
# generated modules for the common cases.
OPERATION_UNSPECIFIED: Final = RelationshipUpdate.OPERATION_UNSPECIFIED
OPERATION_CREATE: Final = RelationshipUpdate.OPERATION_CREATE
OPERATION_TOUCH: Final = RelationshipUpdate.OPERATION_TOUCH
OPERATION_DELETE: Final = RelationshipUpdate.OPERATION_DELETE

#: Called after a single update has been applied to the cache.
#: Arguments are the zero-based index within the batch, the update itself and
#: the canonical relationship key it touched.
UpdateAppliedHook = Callable[[int, RelationshipUpdate, str], None]


class WatchCacheProtocolError(RuntimeError):
    """Raised when a Watch update cannot be applied to the cache."""


def relationship_key(relationship: Relationship) -> str:
    """Return the canonical identity key of a relationship.

    The key encodes resource type/id, relation and the full subject reference
    (including an optional subject relation such as ``group:admins#members``).
    It is used only for cache indexing; the resume cursor is never derived from
    it or from event counts.
    """
    resource = relationship.resource
    subject = relationship.subject
    subject_object = subject.object
    if subject.optional_relation:
        subject_ref = (
            f"{subject_object.object_type}:{subject_object.object_id}"
            f"#{subject.optional_relation}"
        )
    else:
        subject_ref = f"{subject_object.object_type}:{subject_object.object_id}"
    return f"{resource.object_type}:{resource.object_id}" f"#{relationship.relation}@{subject_ref}"


class PermissionCache:
    """A relationship set mutated by ordered ``RelationshipUpdate`` events."""

    def __init__(self) -> None:
        self._relationships: dict[str, Relationship] = {}

    def __contains__(self, key: object) -> bool:
        return key in self._relationships

    def __len__(self) -> int:
        return len(self._relationships)

    def __iter__(self):
        return iter(self._relationships)

    def keys(self) -> Iterable[str]:
        return self._relationships.keys()

    def items(self) -> Iterable[tuple[str, Relationship]]:
        return self._relationships.items()

    def get(self, key: str) -> Relationship | None:
        return self._relationships.get(key)

    def has_relationship(self, relationship: Relationship) -> bool:
        return relationship_key(relationship) in self._relationships

    def apply_update(self, update: RelationshipUpdate) -> str:
        """Apply one update and return its canonical key.

        ``CREATE`` and ``TOUCH`` upsert the relationship (TOUCH is the
        idempotent upsert used by Watch replays); ``DELETE`` removes it and is
        a no-op when absent, matching SpiceDB semantics.
        """
        if not update.HasField("relationship"):
            raise WatchCacheProtocolError("RelationshipUpdate is missing its relationship payload")
        key = relationship_key(update.relationship)
        operation = update.operation
        if operation in (OPERATION_CREATE, OPERATION_TOUCH):
            self._relationships[key] = update.relationship
        elif operation == OPERATION_DELETE:
            self._relationships.pop(key, None)
        else:
            raise WatchCacheProtocolError(
                f"Unsupported RelationshipUpdate operation: {operation!r}"
            )
        return key

    def apply_updates(
        self,
        updates: Iterable[RelationshipUpdate],
        *,
        on_applied: UpdateAppliedHook | None = None,
    ) -> list[str]:
        """Apply a whole ordered batch, invoking ``on_applied`` after each row.

        The hook exists for progress observation and deterministic fault
        injection in regression tests. If it raises, application stops at that
        row and the caller is responsible for not committing the batch.
        """
        touched: list[str] = []
        for index, update in enumerate(updates):
            key = self.apply_update(update)
            touched.append(key)
            if on_applied is not None:
                on_applied(index, update, key)
        return touched

    def snapshot_keys(self) -> frozenset[str]:
        """Return an immutable copy of the current relationship keys."""
        return frozenset(self._relationships)

    @classmethod
    def replay(cls, updates_by_batch: Iterable[Iterable[RelationshipUpdate]]) -> PermissionCache:
        """Rebuild a cache by replaying committed batches in journal order."""
        cache = cls()
        for batch in updates_by_batch:
            cache.apply_updates(batch)
        return cache
