"""Batch value objects and outcome classification."""

from __future__ import annotations

from dataclasses import dataclass, field


class BatchRejected(Exception):
    """Raised when an authority refuses a batch at commit time.

    A deferred constraint violation, a check failure, or any other rollback
    means the batch must not be visible on that authority.  The exception
    carries the original SQLSTATE so callers can distinguish constraint
    rejection from infrastructure failure.
    """

    def __init__(self, batch_id: int, sqlstate: str | None, message: str):
        super().__init__(
            f"batch {batch_id} rejected (sqlstate={sqlstate}): {message}"
        )
        self.batch_id = batch_id
        self.sqlstate = sqlstate
        self.message = message


@dataclass(frozen=True)
class Batch:
    """One customer submission: a parent registration and its related items."""

    batch_id: int
    customer_id: int
    items: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.batch_id, int) or self.batch_id <= 0:
            raise ValueError("batch_id must be a positive integer")
        if not isinstance(self.customer_id, int) or self.customer_id <= 0:
            raise ValueError("customer_id must be a positive integer")
        if not self.items:
            raise ValueError("a batch must contain at least one item")
        if any(not isinstance(payload, str) for payload in self.items):
            raise ValueError("item payloads must be strings")

    @property
    def item_count(self) -> int:
        return len(self.items)


@dataclass(frozen=True)
class BatchOutcome:
    """Result of writing a batch to one authority."""

    batch_id: int
    authority: str
    committed: bool
    item_count: int
    # True when this call found the batch already committed and only verified
    # it instead of inserting it again (idempotent retry path).
    reused: bool = False
    elapsed_ms: float = 0.0
    sqlstate: str | None = field(default=None)
