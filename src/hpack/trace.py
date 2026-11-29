"""Privacy-preserving, reconciliation-oriented tracing for HPACK.

Trace records deliberately contain no header names or header values. Dynamic
table entries are identified by the per-table insertion sequence number and by
their RFC 7541 size only. The event stream is JSON serialisable so it can be
shipped to incident tooling without a redaction pass.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Iterator, MutableSequence
from typing import Any, Protocol, TypeAlias, cast, runtime_checkable

TRACE_SCHEMA = "hpack.trace.v1"

TraceEvent: TypeAlias = dict[str, Any]


@runtime_checkable
class _EmitSink(Protocol):
    def emit(self, event: TraceEvent) -> None:
        """Accept one trace event."""


TraceTarget: TypeAlias = Callable[[TraceEvent], None] | _EmitSink | MutableSequence[TraceEvent] | None


def wire_fingerprint(data: bytes) -> str:
    """Return a short, value-free fingerprint of an encoded header block."""
    return hashlib.sha256(data).hexdigest()[:32]


def entries_fingerprint(entries: Iterable[tuple[int, int]]) -> str:
    """Return a fingerprint over ordered ``(entry_id, size)`` pairs."""
    digest = hashlib.sha256()
    for entry_id, size in entries:
        digest.update(f"{entry_id}:{size};".encode("ascii"))
    return digest.hexdigest()[:32]


def emit_trace(trace: TraceTarget, event: str, **fields: Any) -> None:
    """Emit one event to a callable, an object with ``emit``, or a list."""
    if trace is None:
        return
    payload: TraceEvent = {"schema": TRACE_SCHEMA, "event": event}
    payload.update(fields)
    if isinstance(trace, list):
        trace.append(payload)
    elif isinstance(trace, _EmitSink):
        trace.emit(payload)
    else:
        cast(Callable[[TraceEvent], None], trace)(payload)


class TraceCollector:
    """A small in-memory trace sink useful for tests and incident bundles."""

    def __init__(self) -> None:
        self.events: list[TraceEvent] = []

    def emit(self, event: TraceEvent) -> None:
        """Append one event."""
        self.events.append(event)

    def __call__(self, event: TraceEvent) -> None:
        """Allow the collector itself to be passed as a trace target."""
        self.emit(event)

    def __iter__(self) -> Iterator[TraceEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def clear(self) -> None:
        """Drop all collected events."""
        self.events.clear()
