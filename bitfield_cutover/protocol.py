"""Canonical metering request envelopes and BITFIELD wire construction.

A business batch is one idempotent request identified by ``req_id``.  It
targets one device number (one Redis key packing the device's short counters)
and carries an ordered list of BITFIELD operations.  The same canonical
envelope is:

* applied once on the authoritative end by the atomic Lua applier;
* stored in the per-end acceptance log and idempotency receipt;
* replayed verbatim (same operation order and overflow policy) during
  cutover/cutback, so per-operation receipts stay comparable.

Copying only the final bytes would lose the per-operation old/new replies and
the order-dependent overflow behaviour; replaying envelopes preserves both.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any, Sequence

WRITE_KINDS = ("SET", "INCRBY")
READ_KINDS = ("GET",)
VALID_KINDS = WRITE_KINDS + READ_KINDS
VALID_OVERFLOWS = ("WRAP", "SAT", "FAIL")


@dataclass(frozen=True)
class Op:
    """One BITFIELD sub-operation.

    ``value`` is the increment for ``INCRBY`` (may be negative for signed
    counters) or the assigned value for ``SET``.  ``overflow`` overrides the
    batch default for this operation.
    """

    kind: str
    fmt: str
    offset: int
    value: int = 0
    overflow: str | None = None

    def __post_init__(self) -> None:
        kind = self.kind.upper()
        if kind not in VALID_KINDS:
            raise ValueError(f"unsupported BITFIELD op kind: {self.kind!r}")
        object.__setattr__(self, "kind", kind)
        if self.overflow is not None:
            policy = self.overflow.upper()
            if policy not in VALID_OVERFLOWS:
                raise ValueError(f"unsupported overflow policy: {self.overflow!r}")
            object.__setattr__(self, "overflow", policy)
        if not isinstance(self.offset, int) or self.offset < 0:
            raise ValueError("offset must be a non-negative integer bit offset")
        if not isinstance(self.value, int):
            raise ValueError("op value must be an integer")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Op":
        return cls(
            kind=data["kind"],
            fmt=data["fmt"],
            offset=int(data["offset"]),
            value=int(data.get("value", 0)),
            overflow=data.get("overflow"),
        )


@dataclass(frozen=True)
class BatchRequest:
    """One idempotent metering batch for a single device number."""

    req_id: str
    device: str
    ops: tuple[Op, ...]
    overflow: str = "WRAP"
    phase: str = ""
    generation: int = 0
    client: str = ""

    def __post_init__(self) -> None:
        if not self.req_id:
            raise ValueError("req_id is required")
        if not self.device:
            raise ValueError("device is required")
        if not self.ops:
            raise ValueError("at least one BITFIELD op is required")
        policy = self.overflow.upper()
        if policy not in VALID_OVERFLOWS:
            raise ValueError(f"unsupported default overflow: {self.overflow!r}")
        object.__setattr__(self, "overflow", policy)
        if not isinstance(self.ops, tuple):
            object.__setattr__(self, "ops", tuple(self.ops))

    def device_key(self, namespace: str, experiment: str) -> str:
        return f"{namespace}:{experiment}:meter:{self.device}"

    def effective_overflow(self, op: Op) -> str:
        return (op.overflow or self.overflow or "WRAP").upper()

    def tokens(self) -> list[Any]:
        """Build the BITFIELD argument suffix with minimal OVERFLOW tokens.

        The emitted sequence is exactly what a ``BITFIELD`` command accepts;
        an ``OVERFLOW`` token is inserted only when the policy changes,
        matching the redis-py ``BitFieldOperation`` builder behaviour.
        """
        tokens: list[Any] = []
        emitted: str | None = None
        for op in self.ops:
            if op.kind == "GET":
                tokens.extend(("GET", op.fmt, op.offset))
                continue
            policy = self.effective_overflow(op)
            if policy != emitted:
                tokens.extend(("OVERFLOW", policy))
                emitted = policy
            tokens.extend((op.kind, op.fmt, op.offset, op.value))
        return tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "req_id": self.req_id,
            "device": self.device,
            "overflow": self.overflow,
            "phase": self.phase,
            "generation": self.generation,
            "client": self.client,
            "ops": [op.to_dict() for op in self.ops],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BatchRequest":
        return cls(
            req_id=data["req_id"],
            device=data["device"],
            ops=tuple(Op.from_dict(op) for op in data["ops"]),
            overflow=data.get("overflow", "WRAP"),
            phase=data.get("phase", ""),
            generation=int(data.get("generation", 0)),
            client=data.get("client", ""),
        )

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)

    @classmethod
    def from_json(cls, text: str | bytes) -> "BatchRequest":
        return cls.from_dict(json.loads(text))


def envelopes_from_dicts(entries: Sequence[dict[str, Any]]) -> list[BatchRequest]:
    return [BatchRequest.from_dict(entry) for entry in entries]
