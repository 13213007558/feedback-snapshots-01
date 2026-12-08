"""Value envelope carrying the cross-domain logical version.

A raw NATS KV entry only exposes the backing stream's sequence as ``revision``.
Two independent domains restart their sequences independently, so revision 5 in
the old domain and revision 5 in the new domain may hold unrelated values. The
envelope is the application-level record that makes identity and ordering
unambiguous across the boundary:

* ``version``  - a globally monotonic, per-key logical version. Every accepted
  PUT increments it; deletes keep the version so a later recreate cannot reuse a
  version a watcher may already have observed.
* ``epoch``    - an identifier of the domain/epoch that produced the record.
  Equal (version) values in different epochs are still distinguishable.
* ``op``       - ``put`` for a value, ``delete`` for a tombstone.
* ``payload``  - the user bytes (empty for a tombstone).

The encoding is a small self-describing JSON document (one-byte format tag plus
UTF-8 JSON). JSON keeps the records human-inspectable in a real bucket and has
no external dependency; swap ``encode_envelope``/``decode_envelope`` for a
binary codec if payload size ever matters.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from kv_migration.errors import EnvelopeDecodeError

FORMAT_TAG = 1
OP_PUT = "put"
OP_DELETE = "delete"


@dataclass(frozen=True, slots=True)
class Envelope:
    """One logical record stored as a KV value."""

    version: int
    epoch: int
    op: str
    payload: bytes

    def __post_init__(self) -> None:
        if self.version < 0:
            raise ValueError("version must be non-negative")
        if self.epoch < 0:
            raise ValueError("epoch must be non-negative")
        if self.op not in (OP_PUT, OP_DELETE):
            raise ValueError(f"unknown op {self.op!r}")
        if self.op == OP_DELETE and self.payload:
            raise ValueError("tombstones carry no payload")

    @property
    def is_tombstone(self) -> bool:
        return self.op == OP_DELETE

    def to_dict(self) -> dict:
        return {
            "v": self.version,
            "e": self.epoch,
            "op": self.op,
            # base64 would be more space efficient; latin-1 keeps JSON readable
            # for small quota payloads while remaining lossless for arbitrary
            # bytes because each byte maps to one U+0000..U+00FF code point.
            "payload": self.payload.decode("latin-1"),
        }

    @classmethod
    def from_dict(cls, data: object) -> Envelope:
        if not isinstance(data, dict):
            raise EnvelopeDecodeError("envelope must be a JSON object")
        try:
            version = int(data["v"])
            epoch = int(data["e"])
            op = str(data["op"])
            payload = str(data.get("payload", "")).encode("latin-1")
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeDecodeError(f"malformed envelope: {exc}") from exc
        try:
            return cls(version=version, epoch=epoch, op=op, payload=payload)
        except ValueError as exc:
            raise EnvelopeDecodeError(str(exc)) from exc


def encode_envelope(envelope: Envelope) -> bytes:
    """Serialise an envelope to the on-wire/on-disk byte form."""
    body = json.dumps(envelope.to_dict(), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return bytes([FORMAT_TAG]) + body


def decode_envelope(raw: bytes | None) -> Envelope:
    """Parse stored bytes into an envelope."""
    if not raw:
        raise EnvelopeDecodeError("empty value")
    if raw[0] != FORMAT_TAG:
        raise EnvelopeDecodeError(f"unsupported format tag {raw[0]!r}")
    try:
        data = json.loads(raw[1:].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeDecodeError(f"invalid envelope body: {exc}") from exc
    return Envelope.from_dict(data)
