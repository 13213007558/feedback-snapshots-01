"""Approval and declaration ledger used by the route forensics tool.

This module is the *human-controlled* source of truth that lets an auditor
tell apart two situations that look identical in the generated OpenAPI
document:

- an operation that is intentionally hidden after review
  (:data:`APPROVED_SUPPRESSIONS`), and
- an operation that was never declared to the documentation chain at all
  (a plain Flask route).

It also lists views that carry documentation metadata but are deliberately
left unregistered, so the audit can report them as *unmounted* instead of
silently ignoring them.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Suppression:
    """A documented operation approved for removal from the public spec.

    The key is the OpenAPI path (``{param}`` style) plus the lower-case HTTP
    method. The same view mounted on a second prefix is *not* listed here, so
    only the reviewed occurrence is suppressed.
    """

    path: str
    method: str
    reason: str
    ticket: str

    @property
    def key(self) -> tuple[str, str]:
        return self.path, self.method.lower()


@dataclass(frozen=True)
class UnmountedCandidate:
    """A view that exists and is documented but is never registered.

    ``qualified_name`` is importable as ``module:attribute`` so the auditor can
    load the callable without any help from the Flask url map.
    """

    qualified_name: str
    expected_path: str
    method: str
    reason: str

    @property
    def key(self) -> tuple[str, str]:
        return self.expected_path, self.method.lower()


# One view mounted on two prefixes. Only the internal occurrence is approved
# for hiding; the public occurrence must stay documented.
APPROVED_SUPPRESSIONS: tuple[Suppression, ...] = (
    Suppression(
        path="/internal/items/{item_id}",
        method="delete",
        reason="Destructive admin action kept callable but hidden from public API",
        ticket="SEC-187",
    ),
)

# A view that carries smorest doc metadata yet is never registered on the app.
UNMOUNTED_CANDIDATES: tuple[UnmountedCandidate, ...] = (
    UnmountedCandidate(
        qualified_name="route_forensics.demo_views:draft_view",
        expected_path="/draft/items/",
        method="post",
        reason="Work-in-progress endpoint, registration commented out for the release",
    ),
)


@dataclass
class ApprovalLedger:
    """In-memory view over the static suppression/candidate declarations."""

    suppressions: tuple[Suppression, ...] = APPROVED_SUPPRESSIONS
    candidates: tuple[UnmountedCandidate, ...] = UNMOUNTED_CANDIDATES
    _suppression_index: dict = field(init=False, repr=False)
    _candidate_index: dict = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._suppression_index = {item.key: item for item in self.suppressions}
        self._candidate_index = {item.key: item for item in self.candidates}

    def suppression_for(self, path: str, method: str) -> Suppression | None:
        return self._suppression_index.get((path, method.lower()))

    def candidate_for(self, path: str, method: str) -> UnmountedCandidate | None:
        return self._candidate_index.get((path, method.lower()))

    def is_suppressed(self, path: str, method: str) -> bool:
        return self.suppression_for(path, method) is not None
