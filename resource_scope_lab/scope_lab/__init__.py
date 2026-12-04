"""Resource-scope lab: grant-bundled ``importlib_resources.as_file`` holders.

Public pieces:

* :class:`~scope_lab.grant.ApprovalBoard` / :class:`~scope_lab.grant.Grant`
  model the approved usage right.
* :func:`~scope_lab.grant.approved_hold` is the only place that calls
  ``importlib_resources.as_file``; the grant is checked before any temporary
  copy is created and the yielded :class:`~scope_lab.grant.HeldResource`
  bundles the grant with the concrete path.
* :func:`~scope_lab.scenarios.run_backend` runs the recorded scenario matrix
  for one backend (``directory`` or ``zip``).
"""

from .grant import (
    AccessDenied,
    ApprovalBoard,
    Grant,
    HeldResource,
    ProcessingFailure,
    ScopeClosedError,
    approved_hold,
)

__all__ = [
    "AccessDenied",
    "ApprovalBoard",
    "Grant",
    "HeldResource",
    "ProcessingFailure",
    "ScopeClosedError",
    "approved_hold",
]
