"""Optional read-your-writes helpers for the v1 PermissionsService.

A write response contains a revision token (``written_at`` for relationship and
schema writes, ``deleted_at`` for relationship deletes). Passing that token back
with a read as ``Consistency(at_least_as_fresh=...)`` guarantees the read sees
the write it belongs to.

The important part is *which* token is used. When writes run in parallel, the
order in which their responses arrive is unrelated to the order in which the
requests were made. A process-wide "last write token" can therefore attach the
wrong write's token to a read. ``WriteReceipt`` keeps the token paired with the
write response it came from, so callers can carry the token for their own write
through to the read without any shared mutable state.

Normal reads do not need to use this helper; leave their existing consistency
policy (or lack of one) untouched.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any, Literal

from authzed.api.v1.core_pb2 import ZedToken
from authzed.api.v1.permission_service_pb2 import Consistency

__all__ = [
    "MissingWriteTokenError",
    "Strictness",
    "WriteReceipt",
    "strict_consistency",
    "strict_request",
    "write_receipt",
]

Strictness = Literal["at_least_as_fresh", "at_exact_snapshot"]


class MissingWriteTokenError(RuntimeError):
    """Raised when a strict read is requested for a write without a revision.

    This is deliberately an error rather than an implicit fallback to a
    different consistency policy: silently reading with weaker consistency can
    return stale authorization data. Callers that want normal consistency can
    simply issue the original request without calling ``strict_request``.
    """


@dataclass(frozen=True)
class WriteReceipt:
    """The revision returned by a write, paired with that write's response.

    ``WriteReceipt`` instances are independent of each other. Two parallel writes
    may finish in either order and their receipts will still carry the revision
    of the write that produced them.
    """

    token: ZedToken | None
    response: Any = field(default=None, repr=False, compare=False)
    source_field: str = field(default="written_at", repr=False, compare=False)

    @classmethod
    def from_response(
        cls,
        response: Any,
        *,
        field_name: str = "written_at",
    ) -> WriteReceipt:
        """Build a receipt from a PermissionsService write response.

        ``field_name`` is ``written_at`` for relationship/schema writes and
        ``deleted_at`` for deletes. A missing or empty token is preserved as
        ``None`` so that normal reads still work and strict reads fail loudly.
        """
        token = getattr(response, field_name, None)
        if token is not None and not token.token:
            token = None
        return cls(token=token, response=response, source_field=field_name)

    @property
    def has_token(self) -> bool:
        """Whether the write response actually supplied a non-empty revision."""
        return self.token is not None and bool(self.token.token)

    @property
    def revision(self) -> str | None:
        """The revision string, or ``None`` when the server did not return one."""
        return self.token.token if self.token is not None else None

    def require_token(self) -> ZedToken:
        """Return the write revision or raise ``MissingWriteTokenError``."""
        if not self.has_token:
            raise MissingWriteTokenError(
                f"write response did not include a non-empty {self.source_field!r} "
                "token; a strict read cannot be built. Use the request's existing "
                "consistency policy for a normal read."
            )
        # ``self.token`` cannot be None here, but keep the type checker happy.
        return self.token if self.token is not None else ZedToken()

    def strict_consistency(
        self,
        *,
        strictness: Strictness = "at_least_as_fresh",
    ) -> Consistency:
        """Build a consistency requirement pinned to this write's revision.

        ``at_least_as_fresh`` is the usual read-your-writes guarantee and is the
        default. ``at_exact_snapshot`` asks for that exact snapshot and may fail
        if the snapshot has expired.
        """
        token = self.require_token()
        if strictness == "at_least_as_fresh":
            return Consistency(at_least_as_fresh=token)
        if strictness == "at_exact_snapshot":
            return Consistency(at_exact_snapshot=token)
        raise ValueError(
            f"unknown strictness {strictness!r}; expected 'at_least_as_fresh' or "
            "'at_exact_snapshot'"
        )

    def strict_request(self, request: Any, *, strictness: Strictness = "at_least_as_fresh") -> Any:
        """Return a copy of ``request`` carrying this write's revision.

        The supplied request is left untouched so the same request object can
        still be used for a normal read.
        """
        strict_request = copy.deepcopy(request)
        strict_request.consistency.CopyFrom(self.strict_consistency(strictness=strictness))
        return strict_request


def write_receipt(response: Any, *, field_name: str = "written_at") -> WriteReceipt:
    """Convenience shorthand for ``WriteReceipt.from_response``."""
    return WriteReceipt.from_response(response, field_name=field_name)


def strict_consistency(
    response: Any,
    *,
    field_name: str = "written_at",
    strictness: Strictness = "at_least_as_fresh",
) -> Consistency:
    """Build strict consistency directly from a write response."""
    return WriteReceipt.from_response(response, field_name=field_name).strict_consistency(
        strictness=strictness
    )


def strict_request(
    request: Any,
    response: Any,
    *,
    field_name: str = "written_at",
    strictness: Strictness = "at_least_as_fresh",
) -> Any:
    """Attach a write response's revision to a copy of ``request``."""
    return WriteReceipt.from_response(response, field_name=field_name).strict_request(
        request, strictness=strictness
    )
