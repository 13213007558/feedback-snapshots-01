"""Fault injection for exercising retry and in-doubt paths.

The wrapper delegates every call to an underlying gateway but can be told to
fail a named method a fixed number of times. Two failure shapes matter:

* :class:`TransientConnectionError` models a connection lost *before* the
  commit takes effect, which the service must classify as safely retriable;
* :class:`CommitInDoubtError` models a connection lost *at commit time*, where
  the server outcome is unknown and the reservation must stay in-doubt.
"""

from __future__ import annotations

from typing import Any, Optional


class TransientConnectionError(ConnectionError):
    """Raised before a durable commit; safe to retry the reservation."""


class CommitInDoubtError(ConnectionError):
    """Raised when a connection is lost around COMMIT; outcome unknown."""


class FaultInjectingGateway:
    def __init__(self, inner):
        self._inner = inner
        # method name -> {"remaining": int, "error": Exception}
        self._planned: dict[str, dict[str, Any]] = {}

    def fail_once(self, method: str, error: Optional[BaseException] = None) -> None:
        self.fail_times(method, times=1, error=error)

    def fail_times(
        self, method: str, *, times: int, error: Optional[BaseException] = None
    ) -> None:
        self._planned[method] = {
            "remaining": times,
            "error": error or TransientConnectionError("connection reset by peer"),
        }

    def fail_commit_in_doubt(self, times: int = 1) -> None:
        self.fail_times(
            "confirm",
            times=times,
            error=CommitInDoubtError("connection lost during COMMIT (in-doubt)"),
        )

    @property
    def pending_faults(self) -> int:
        return sum(plan["remaining"] for plan in self._planned.values())

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._inner, name)
        if not callable(attr) or name not in self._planned:
            return attr

        async def guarded(*args, **kwargs):
            plan = self._planned[name]
            if plan["remaining"] > 0:
                plan["remaining"] -= 1
                if plan["remaining"] == 0:
                    del self._planned[name]
                raise plan["error"]
            return await attr(*args, **kwargs)

        return guarded
