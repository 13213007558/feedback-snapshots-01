# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import time
from typing import Any, Callable, Optional, Set

from ..rate_limits.paced import PacedRateLimiter
from .middleware import Middleware, SkipMessage

try:  # pragma: no cover - typing only
    from ..broker import Broker, MessageProxy
except Exception:  # pragma: no cover
    Broker = Any  # type: ignore[assignment]
    MessageProxy = Any  # type: ignore[assignment]


class RateLimitMiddleware(Middleware):
    """Gate message starts behind a shared group rate limiter.

    The gate is acquired inside ``before_process_message``, which runs on
    the WorkerThread immediately before the actor is invoked.  Because the
    limiter is shared by every WorkerThread of the group, the configured
    limit is a group-wide start budget rather than a per-thread quota.

    The hook blocks until a slot is available instead of raising
    ``RateLimitExceeded``: a denied message therefore stays in the normal
    processing path and is never rejected, requeued or retried, so tuning
    the limit at runtime cannot stack old permits with redeliveries.

    Pass ``queues`` and/or ``actor_names`` to gate only one execution
    group; messages from neighbor queues pass through untouched.  A
    dedicated Worker per gated queue is the recommended topology when
    neighbor queues share the process so that slot waits never occupy the
    neighbor group's threads.

    Parameters:
      gate: The shared limiter to use.  A :class:`PacedRateLimiter` is
        created when omitted.
      limit: Convenience limit used when ``gate`` is omitted.
      queues: Optional set of queue names to gate.
      actor_names: Optional set of actor names to gate.
      business_id_fn: Maps a message to its business identifier for the
        ``on_admit`` callback.  Defaults to the first positional argument
        and falls back to the message id.
      on_admit: Optional callback invoked as
        ``(business_id, monotonic_timestamp, message)`` after a slot is
        granted.
      timeout: Optional acquire timeout in seconds.  On timeout or when
        the gate is closed the message is skipped (acknowledged) via
        :class:`SkipMessage`; leave this as ``None`` in long-running
        services so starts wait for the next slot.
    """

    def __init__(
        self,
        gate: Optional[PacedRateLimiter] = None,
        *,
        limit: int = 10,
        queues: Optional[Set[str]] = None,
        actor_names: Optional[Set[str]] = None,
        business_id_fn: Optional[Callable[[MessageProxy], Any]] = None,
        on_admit: Optional[Callable[[Any, float, MessageProxy], None]] = None,
        timeout: Optional[float] = None,
    ) -> None:
        self.gate = gate or PacedRateLimiter(limit=limit)
        self.queues = set(queues) if queues is not None else None
        self.actor_names = set(actor_names) if actor_names is not None else None
        self.business_id_fn = business_id_fn or self._default_business_id
        self.on_admit = on_admit
        self.timeout = timeout

    @staticmethod
    def _default_business_id(message: MessageProxy) -> Any:
        args = getattr(message, "args", None)
        if args:
            return args[0]
        return message.message_id

    def applies_to(self, message: MessageProxy) -> bool:
        """Return whether the gate should be applied to this message."""
        if self.queues is not None and message.queue_name not in self.queues:
            return False
        if self.actor_names is not None and message.actor_name not in self.actor_names:
            return False
        return True

    def before_process_message(self, broker: Broker, message: MessageProxy) -> None:
        if not self.applies_to(message):
            return

        admitted = self.gate.wait_for_slot(timeout=self.timeout)
        if not admitted:
            # The gate was closed or the acquire timed out.  Skip the
            # message cleanly instead of letting emit_before swallow a
            # generic exception and run the actor without a permit.
            raise SkipMessage("rate limit gate did not admit the message: %r" % message.message_id)

        if self.on_admit is not None:
            business_id = self.business_id_fn(message)
            self.on_admit(business_id, time.monotonic(), message)
