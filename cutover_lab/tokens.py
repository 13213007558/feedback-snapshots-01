"""Snapshot-bound continuation tokens.

A continuation position is not merely a row offset: it is a signed claim
that the following rows belong to one deterministic view.  The token binds

* ``view_id``            - the pinned export view (anchor row in PostgreSQL);
* ``generation``         - ``"old"`` or ``"new"`` write-generation;
* ``system_identifier``  - the physical PostgreSQL cluster identity
                           (``pg_control_system().system_identifier``), which
                           differs between the two independent databases even
                           when schema, table names and key tuples collide;
* ``snapshot_id``        - the exported repeatable-read snapshot id that
                           keeper connections keep alive;
* the ordered boundary   - ``(sort_key, id)`` of the last delivered row.

Tokens are versioned and HMAC-SHA256 signed.  Every rejection carries a
stable machine-readable reason so callers (and the acceptance harness) can
identify a stale/foreign/tampered continuation position explicitly.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

TOKEN_PREFIX = "CLT1"

REASON_MALFORMED = "MALFORMED_TOKEN"
REASON_BAD_SIGNATURE = "BAD_SIGNATURE"
REASON_UNKNOWN_VIEW = "UNKNOWN_VIEW"
REASON_BINDING_MISMATCH = "VIEW_BINDING_MISMATCH"
REASON_BOUNDARY_INVALID = "BOUNDARY_INVALID"

SNAPSHOT_RE = re.compile(r"^[0-9A-Fa-f]{1,8}-[0-9A-Fa-f]{1,8}-[0-9A-Fa-f]{1,8}$")


class TokenError(Exception):
    """A continuation token cannot be accepted for the target view."""

    def __init__(self, reason: str, message: str, *, detail: dict[str, Any] | None = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.detail = detail or {}

    def to_dict(self) -> dict[str, Any]:
        return {"reason": self.reason, "message": self.message, "detail": self.detail}


@dataclass(frozen=True)
class ViewBinding:
    """Identity of one deterministic export view."""

    view_id: str
    generation: str  # "old" | "new"
    system_identifier: str
    db_oid: str
    snapshot_id: str | None
    order_spec: tuple[tuple[str, str], ...] = (("sort_key", "ASC"), ("id", "ASC"))
    fingerprint: dict[str, Any] = field(default_factory=dict)

    def to_payload(self) -> dict[str, Any]:
        data = asdict(self)
        data["order_spec"] = [list(pair) for pair in self.order_spec]
        return data

    @classmethod
    def from_payload(cls, data: dict[str, Any]) -> "ViewBinding":
        order = tuple(tuple(pair) for pair in data.get("order_spec", [["sort_key", "ASC"], ["id", "ASC"]]))
        return cls(
            view_id=str(data["view_id"]),
            generation=str(data["generation"]),
            system_identifier=str(data["system_identifier"]),
            db_oid=str(data["db_oid"]),
            snapshot_id=data.get("snapshot_id"),
            order_spec=order,
            fingerprint=dict(data.get("fingerprint") or {}),
        )

    def validate_snapshot_ref(self) -> None:
        if self.snapshot_id is not None and not SNAPSHOT_RE.match(self.snapshot_id):
            raise TokenError(
                REASON_MALFORMED,
                f"snapshot id {self.snapshot_id!r} is not a PostgreSQL exported snapshot",
            )


@dataclass(frozen=True)
class Continuation:
    """A resumable position inside a :class:`ViewBinding`."""

    binding: ViewBinding
    last_sort_key: int | None
    last_id: int | None
    rows_delivered: int
    batch_no: int
    stream_id: str
    issued_at: float
    complete: bool = False
    token_id: str = field(default_factory=lambda: uuid.uuid4().hex)

    def boundary(self) -> tuple[int, int] | None:
        if self.last_sort_key is None or self.last_id is None:
            return None
        return (int(self.last_sort_key), int(self.last_id))

    def to_payload(self) -> dict[str, Any]:
        return {
            "v": 1,
            "tid": self.token_id,
            "iat": self.issued_at,
            "sid": self.stream_id,
            "n": self.rows_delivered,
            "b": self.batch_no,
            "done": self.complete,
            "sk": self.last_sort_key,
            "id": self.last_id,
            "view": self.binding.to_payload(),
        }


def _b64encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _sign(payload_b64: str, secret: bytes) -> str:
    digest = hmac.new(secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
    return _b64encode(digest)


def encode_token(continuation: Continuation, secret: bytes) -> str:
    payload = json.dumps(continuation.to_payload(), separators=(",", ":"), sort_keys=True)
    payload_b64 = _b64encode(payload.encode("utf-8"))
    signature = _sign(payload_b64, secret)
    return f"{TOKEN_PREFIX}.{payload_b64}.{signature}"


def decode_token(
    token: str,
    secret: bytes,
    *,
    expected_generation: str | None = None,
    expected_system_identifier: str | None = None,
) -> Continuation:
    """Decode and verify a token.

    If ``expected_generation``/``expected_system_identifier`` describe the
    database the resume will run against, the token's view binding is
    checked against them *before* any database query.  A mismatch raises
    :class:`TokenError` with :data:`REASON_BINDING_MISMATCH`.
    """
    if not isinstance(token, str) or not token.startswith(TOKEN_PREFIX + "."):
        raise TokenError(REASON_MALFORMED, "token is not a CLT1 continuation token")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError(REASON_MALFORMED, "token must have the form CLT1.<payload>.<signature>")
    _, payload_b64, signature = parts
    expected_sig = _sign(payload_b64, secret)
    if not hmac.compare_digest(signature, expected_sig):
        raise TokenError(
            REASON_BAD_SIGNATURE,
            "continuation token signature verification failed (tampered or wrong secret)",
        )
    try:
        payload = json.loads(_b64decode(payload_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - any decode failure is malformed
        raise TokenError(REASON_MALFORMED, f"token payload is not valid JSON: {exc}") from exc
    try:
        binding = ViewBinding.from_payload(payload["view"])
        cont = Continuation(
            binding=binding,
            last_sort_key=payload.get("sk"),
            last_id=payload.get("id"),
            rows_delivered=int(payload.get("n", 0)),
            batch_no=int(payload.get("b", 0)),
            stream_id=str(payload.get("sid", "")),
            issued_at=float(payload.get("iat", 0.0)),
            complete=bool(payload.get("done", False)),
            token_id=str(payload.get("tid", "")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise TokenError(REASON_MALFORMED, f"token payload missing fields: {exc}") from exc

    binding.validate_snapshot_ref()

    if expected_generation is not None and binding.generation != expected_generation:
        raise TokenError(
            REASON_BINDING_MISMATCH,
            f"token belongs to generation {binding.generation!r} "
            f"(view {binding.view_id}, cluster {binding.system_identifier}); "
            f"target reader is generation {expected_generation!r}",
            detail={
                "token_generation": binding.generation,
                "target_generation": expected_generation,
                "token_system_identifier": binding.system_identifier,
            },
        )
    if (
        expected_system_identifier is not None
        and binding.system_identifier != str(expected_system_identifier)
    ):
        raise TokenError(
            REASON_BINDING_MISMATCH,
            f"token is bound to PostgreSQL cluster {binding.system_identifier} "
            f"(generation {binding.generation}); target cluster is "
            f"{expected_system_identifier}. The pagination tuple may collide "
            "across the two databases but the view identity does not.",
            detail={
                "token_system_identifier": binding.system_identifier,
                "target_system_identifier": str(expected_system_identifier),
                "token_generation": binding.generation,
                "target_generation": expected_generation,
            },
        )
    return cont


def new_stream_id() -> str:
    return "st_" + uuid.uuid4().hex[:16]


def now_ts() -> float:
    return time.time()
