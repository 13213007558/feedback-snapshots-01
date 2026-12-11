"""Byte-accurate outbound backlog accounting and hard caps.

The acceptance limit is measured on real buffered frame bytes, including
frames sitting in a per-session outbound queue and the single frame currently
handed to the ASGI send call. Bytes are reserved when a frame is enqueued and
released only after the send completes (or when the session is torn down).

The default deployment budget is 12 MiB for 32 sessions. Each session also
has a fair per-session quota (``LIMIT // 32``); when a session exceeds its
quota the * offending session* is closed, never a healthy neighbour.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

MIB = 1024 * 1024

DEFAULT_BACKLOG_LIMIT = 12 * MIB
DEFAULT_SESSION_QUOTA = DEFAULT_BACKLOG_LIMIT // 32


class BacklogLimit(RuntimeError):
    """Raised when a frame cannot be reserved inside the backlog budget."""

    def __init__(self, scope: str, session_id: str, size: int) -> None:
        self.scope = scope
        self.session_id = session_id
        self.size = size
        super().__init__(
            f'backlog budget exhausted at {scope} for session {session_id} '
            f'(requested {size} bytes)'
        )


@dataclass
class BudgetSnapshot:
    """Point-in-time budget counters."""

    total: int
    peak: int
    limit: int
    session_quota: int
    rejections: int
    per_session: dict[str, int]


class BufferBudget:
    """Tracks reserved outbound bytes across all sessions."""

    def __init__(
        self,
        limit_bytes: int = DEFAULT_BACKLOG_LIMIT,
        session_quota_bytes: int = DEFAULT_SESSION_QUOTA,
    ) -> None:
        if limit_bytes <= 0 or session_quota_bytes <= 0:
            raise ValueError('budget limits must be positive')
        self.limit_bytes = limit_bytes
        self.session_quota_bytes = session_quota_bytes
        self.total = 0
        self.peak = 0
        self.rejections = 0
        self._per_session: dict[str, int] = defaultdict(int)

    def reserve(self, session_id: str, size: int) -> tuple[bool, str | None]:
        """Try to reserve ``size`` bytes for one session's outbound frame."""
        if size < 0:
            raise ValueError('frame size must be non-negative')
        if self._per_session[session_id] + size > self.session_quota_bytes:
            self.rejections += 1
            return False, 'session_quota'
        if self.total + size > self.limit_bytes:
            self.rejections += 1
            return False, 'global_limit'
        self._per_session[session_id] += size
        self.total += size
        if self.total > self.peak:
            self.peak = self.total
        return True, None

    def release(self, session_id: str, size: int) -> None:
        """Release bytes previously reserved for a frame."""
        current = self._per_session[session_id]
        if size > current:
            # Defensive: every release is paired with a reservation, but keep
            # the counters sane if a teardown path double-releases.
            size = current
        self._per_session[session_id] -= size
        self.total -= size
        if self._per_session[session_id] == 0:
            del self._per_session[session_id]
        if self.total < 0:
            self.total = 0

    def session_bytes(self, session_id: str) -> int:
        """Return currently reserved bytes for one session."""
        return self._per_session.get(session_id, 0)

    def snapshot(self) -> BudgetSnapshot:
        """Return a JSON-friendly counter snapshot."""
        return BudgetSnapshot(
            total=self.total,
            peak=self.peak,
            limit=self.limit_bytes,
            session_quota=self.session_quota_bytes,
            rejections=self.rejections,
            per_session=dict(self._per_session),
        )
