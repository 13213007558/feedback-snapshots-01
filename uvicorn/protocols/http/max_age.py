from __future__ import annotations

import math
import random
import time
from typing import Final

# Connections are closed up to 10% early so connections opened together do
# not all reconnect at the same instant.
JITTER_MIN: Final[float] = 0.9
JITTER_MAX: Final[float] = 1.0

# Control-file tokens that withdraw the limit instead of setting a duration.
DISABLED_TOKENS: Final[frozenset[str]] = frozenset({"", "off", "none", "disabled", "unlimited", "-"})


def parse_connection_max_age(raw: str | bytes) -> float | None:
    """Parse a runtime connection max-age value read from a control file.

    A non-negative number of seconds sets the per-connection lifetime
    boundary. The tokens ``off``/``none``/``disabled``/``unlimited``/``-``
    (and an empty value) withdraw the limit. Raises ``ValueError`` for any
    other input so callers can keep the previous value and log the bad read.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    text = raw.strip().lower()
    if text in DISABLED_TOKENS:
        return None
    try:
        value = float(text)
    except ValueError as exc:
        raise ValueError(f"invalid connection max age: {raw!r}") from exc
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"connection max age must be a non-negative number of seconds, got {raw!r}")
    return value


class ConnectionMaxAgePolicy:
    """Per-connection max-age boundary evaluated against the live configuration.

    The deadline is anchored when the connection is created and uses a stable
    per-connection jitter factor. The configured limit is read on every
    request admission, so shortening or withdrawing
    ``Config.limit_connection_max_age`` in the serving process takes effect for
    connections that are already open, without recreating them or restarting
    the server.

    The policy only answers whether a newly admitted request cycle may keep
    the connection alive. It never arms a timer and never closes a transport
    while a response is in flight: an already started slow response is always
    delivered in full, and the boundary is applied when that response finishes
    and the next request is admitted.
    """

    __slots__ = ("born_at", "jitter")

    def __init__(self, *, born_at: float | None = None, jitter: float | None = None) -> None:
        self.born_at = time.monotonic() if born_at is None else born_at
        self.jitter = random.uniform(JITTER_MIN, JITTER_MAX) if jitter is None else jitter

    def allows_keep_alive(self, max_age: int | float | None, *, now: float | None = None) -> bool:
        """Return ``True`` when a new request may reuse this connection.

        ``max_age=None`` means the limit is withdrawn and every connection is
        allowed to keep alive. Otherwise the connection is within its
        jitter-shortened lifetime when the current monotonic time is before the
        birth-anchored deadline.
        """
        if max_age is None:
            return True
        current = time.monotonic() if now is None else now
        deadline = self.born_at + float(max_age) * self.jitter
        return current < deadline
