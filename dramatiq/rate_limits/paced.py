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

import math
import threading
import time
from collections import deque
from typing import Any, Callable, Optional

from .backend import RateLimiterBackend
from .rate_limiter import RateLimiter


class PacedRateLimiter(RateLimiter):
    """A group-wide, smoothly paced rate limiter with runtime pause/resume.

    Every WorkerThread of one execution group should share a single
    instance.  The limiter keeps one scheduling deadline for the whole
    group rather than giving every thread its own token bucket.  When a
    group is throttled and later released, the schedule is re-anchored to
    the release instant: time spent paused never accrues credit and the
    per-thread release path cannot each emit a cached batch of permits.

    Admission is controlled by two independent bounds:

    * a pacing interval of ``window / limit`` seconds between consecutive
      admissions, which keeps starts evenly spread instead of bunching
      them at a window boundary; and
    * a sliding-window cap of ``limit`` admissions per ``window`` seconds,
      which guarantees that the number of starts inside any window of
      length ``window`` cannot exceed the current effective limit (thread
      scheduling can only delay admissions, never move them earlier).

    Pause and resume only gate *new* admissions.  Jobs that were already
    admitted -- for example long I/O jobs holding permits granted before
    a throttle -- keep running and are unaffected by state transitions.

    Parameters:
      backend: Optional backend, accepted for API parity with the other
        rate limiters.  This limiter coordinates threads within one
        process (one execution group) and does not use the backend.
      key: Logical key identifying the group.
      limit: Maximum number of admissions per window.
      window: Sliding window length in seconds.
      clock: Monotonic clock callable.  Tests may inject a fake clock.
    """

    def __init__(
        self,
        backend: Optional[RateLimiterBackend] = None,
        key: str = "paced",
        *,
        limit: int = 10,
        window: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        if window <= 0:
            raise ValueError("window must be positive")

        super().__init__(backend, key)
        self._clock = clock
        self._condition = threading.Condition()
        self._limit = limit
        self._window = float(window)
        self._cap = max(1, math.ceil(limit * self._window))
        self._interval = self._window / self._limit

        self._paused = False
        self._closed = False
        self._generation = 0
        self._next_slot: Optional[float] = None
        self._starts: deque[float] = deque()
        self._admitted = 0
        self._waiters = 0
        self._admission_listeners: list[Callable[[int, float], None]] = []

    def add_admission_listener(self, listener: Callable[[int, float], None]) -> None:
        """Register ``listener(sequence, monotonic_timestamp)`` for every admission.

        Listeners are invoked from the admitting WorkerThread while the
        gate's internal lock is held, so they must be cheap and must not
        call back into the gate.  Use this to keep a full start history;
        :meth:`admission_times` only retains the current sliding window.
        """
        with self._condition:
            self._admission_listeners.append(listener)

    @property
    def limit(self) -> int:
        """The current effective number of admissions per window."""
        with self._condition:
            return self._limit

    @property
    def window(self) -> float:
        """The sliding window length in seconds."""
        return self._window

    @property
    def paused(self) -> bool:
        """Whether new admissions are currently blocked."""
        with self._condition:
            return self._paused

    @property
    def closed(self) -> bool:
        """Whether the limiter has been shut down."""
        with self._condition:
            return self._closed

    @property
    def generation(self) -> int:
        """Monotonic counter of pause/resume/limit transitions."""
        with self._condition:
            return self._generation

    def set_limit(self, limit: int) -> None:
        """Change the effective limit at runtime (operator tuning).

        No stored credits exist, so changing the limit cannot stack old
        permits with new ones.  Waiters are woken so the new interval
        takes effect immediately.
        """
        if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0:
            raise ValueError("limit must be a positive integer")

        with self._condition:
            self._limit = limit
            self._cap = max(1, math.ceil(limit * self._window))
            self._interval = self._window / limit
            self._generation += 1
            self._condition.notify_all()

    def pause(self) -> None:
        """Close the gate to new admissions.

        Already admitted jobs and their held permits are left untouched.
        """
        with self._condition:
            self._paused = True
            self._generation += 1
            self._condition.notify_all()

    def resume(self, limit: Optional[int] = None) -> None:
        """Re-open the gate and re-anchor the pacing schedule to now.

        The previous scheduling deadline is discarded so credits that
        accumulated before or during the pause are never released as a
        burst.  The first slot after resume is granted immediately and
        subsequent slots are spaced by the current interval.

        Parameters:
          limit: Optional new effective limit.  When omitted the previous
            limit remains in effect.
        """
        if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0):
            raise ValueError("limit must be a positive integer")

        with self._condition:
            if limit is not None:
                self._limit = limit
                self._cap = max(1, math.ceil(limit * self._window))
                self._interval = self._window / limit

            self._paused = False
            self._next_slot = None
            self._generation += 1
            self._condition.notify_all()

    def close(self) -> None:
        """Wake every waiter and reject future admissions."""
        with self._condition:
            self._closed = True
            self._paused = False
            self._condition.notify_all()

    def wait_for_slot(self, timeout: Optional[float] = None) -> bool:
        """Block until the caller is admitted to start.

        Parameters:
          timeout: Optional maximum number of seconds to wait.

        Returns:
          True when a slot was granted (and a start was recorded), False
          when the timeout expired or the limiter was closed.
        """
        deadline = None if timeout is None else self._clock() + timeout

        with self._condition:
            self._waiters += 1
            try:
                while True:
                    if self._closed:
                        return False

                    now = self._clock()
                    if self._paused:
                        if not self._wait_locked(None, deadline):
                            return False
                        continue

                    delay = self._admission_delay_locked(now)
                    if delay > 0.0:
                        if not self._wait_locked(delay, deadline):
                            return False
                        continue

                    self._commit_admission_locked(now)
                    return True
            finally:
                self._waiters -= 1

    def _acquire(self) -> bool:
        # Backwards-compatible RateLimiter entry point: block until a slot.
        return self.wait_for_slot()

    def _release(self) -> None:
        # Rate slots are consumed by the time window; there is nothing to
        # return to the limiter when the job finishes.
        return None

    def admission_times(self) -> list[float]:
        """Return a copy of recent admission timestamps (monotonic clock)."""
        with self._condition:
            return list(self._starts)

    def starts_in_window(self, window: Optional[float] = None, *, now: Optional[float] = None) -> int:
        """Count admissions inside the trailing ``window`` seconds."""
        with self._condition:
            current = self._clock() if now is None else now
            length = self._window if window is None else window
            cutoff = current - length
            return sum(1 for timestamp in self._starts if timestamp > cutoff)

    def snapshot(self) -> dict[str, Any]:
        """Return a consistent observability snapshot."""
        with self._condition:
            now = self._clock()
            self._purge_locked(now)
            return {
                "key": self.key,
                "limit": self._limit,
                "window": self._window,
                "interval": self._interval,
                "paused": self._paused,
                "closed": self._closed,
                "generation": self._generation,
                "admitted": self._admitted,
                "waiters": self._waiters,
                "next_slot": self._next_slot,
                "starts": tuple(self._starts),
            }

    def _purge_locked(self, now: float) -> None:
        cutoff = now - self._window
        while self._starts and self._starts[0] <= cutoff:
            self._starts.popleft()

    def _admission_delay_locked(self, now: float) -> float:
        self._purge_locked(now)
        delay = 0.0

        # Hard sliding-window cap against the current effective limit.
        if len(self._starts) >= self._cap and self._starts:
            delay = max(delay, self._starts[0] + self._window - now)

        # Smooth pacing deadline shared by every thread in the group.
        if self._next_slot is not None:
            delay = max(delay, self._next_slot - now)

        return delay if delay > 0.0 else 0.0

    def _commit_admission_locked(self, now: float) -> None:
        self._starts.append(now)
        self._admitted += 1
        self._next_slot = now + self._interval
        listeners = list(self._admission_listeners)
        self._condition.notify_all()
        for listener in listeners:
            listener(self._admitted, now)

    def _wait_locked(self, seconds: Optional[float], deadline: Optional[float]) -> bool:
        """Wait on the condition, capped by an optional absolute deadline.

        Returns True when the caller should re-evaluate the gate and False
        when the deadline has expired.  The caller must hold the condition
        lock.
        """
        if deadline is None:
            self._condition.wait(seconds)
            return True

        remaining = deadline - self._clock()
        if seconds is not None:
            remaining = min(remaining, seconds)
        if remaining <= 0.0:
            return False

        self._condition.wait(remaining)
        return self._clock() < deadline
