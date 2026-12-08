"""The two physical write targets, each backed by a Psycopg COPY stream.

* :class:`LegacyEndpoint` keeps the historical column types
  (``timestamp(3)``, loose ``bytea``) and loads through a text COPY.
* :class:`StagingEndpoint` uses ``timestamp(6)`` microsecond precision and a
  strict binary COPY, rejecting malformed binary payloads at the boundary.

Both endpoints expose the same :meth:`copy_segment` interface so the router is
ignorant of the wire format. A pluggable :class:`EndpointBackend` keeps the
COPY call behind one seam: :class:`PsycopgBackend` talks to a real database,
:class:`MemoryBackend` reproduces the same acceptance rules in-process so the
routing and retry logic can be exercised without a server.
"""

from __future__ import annotations

import abc
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Protocol

from .model import Segment, SegmentRecord, Target, WriteOutcome


class EndpointError(RuntimeError):
    """A COPY was rejected by the target."""


class EndpointBackend(Protocol):
    """Storage seam implemented by both real Psycopg and the in-memory fake."""

    target: Target

    def copy_in(
        self,
        table: str,
        columns: tuple[str, ...],
        binary: bool,
        rows: list[tuple[Any, ...]],
        type_names: tuple[str, ...] | None,
    ) -> int:
        """Load ``rows`` and return the number of records stored."""


# --------------------------------------------------------------------------- #
# Validation shared by the real and fake backends
# --------------------------------------------------------------------------- #
def _check_payload_strict(payload: bytes) -> None:
    """The staging end enforces a binary envelope on every payload."""
    if len(payload) < 2:
        raise EndpointError("strict bytea envelope too short")
    if payload[0] != 0x5A or payload[-1] != 0xA5:
        raise EndpointError("strict bytea envelope missing framing bytes")


def _truncate(ts: datetime, micros: int) -> datetime:
    """Truncate a tz-aware timestamp to a fixed sub-second precision."""
    if micros not in (3, 6):
        raise ValueError("only millisecond (3) and microsecond (6) supported")
    factor = 10 ** (6 - micros)
    trimmed_us = (ts.microsecond // factor) * factor
    return ts.replace(microsecond=trimmed_us)


# --------------------------------------------------------------------------- #
# In-memory backend (no server required)
# --------------------------------------------------------------------------- #
class MemoryBackend:
    """Deterministic stand-in that mirrors the two databases' constraints."""

    def __init__(self, target: Target, strict: bool, micros: int) -> None:
        self.target = target
        self.strict = strict
        self.micros = micros
        self.rows: list[tuple[Any, ...]] = []
        self._lock = threading.Lock()
        # Fault injection keyed by business_seq so concurrent traffic cannot
        # shift which segment is rejected (unlike a fragile call counter).
        self.fail_seqs: set[int] = set()
        self.fail_all: bool = False
        self.fault_message = "injected COPY failure"
        self._calls = 0
        self.stored_seqs: set[int] = set()

    def configure_fault(
        self,
        fail_seqs: set[int] | None = None,
        message: str | None = None,
        *,
        fail_all: bool = False,
    ) -> None:
        self.fail_seqs = set(fail_seqs or ())
        self.fail_all = fail_all
        if message is not None:
            self.fault_message = message

    def copy_in(
        self,
        table: str,
        columns: tuple[str, ...],
        binary: bool,
        rows: list[tuple[Any, ...]],
        type_names: tuple[str, ...] | None,
    ) -> int:
        with self._lock:
            self._calls += 1
        seqs = {row[0] for row in rows}
        if self.fail_all or (self.fail_seqs and seqs & self.fail_seqs):
            raise EndpointError(self.fault_message)
        for row in rows:
            # Rows may carry trailing (segment_id, attempt) metadata for the
            # real tables; the in-memory store keeps only the four data cols.
            seq, captured_at, payload, sensor = row[:4]
            if self.strict:
                _check_payload_strict(bytes(payload))
            stored_ts = _truncate(captured_at, self.micros)
            stored = (seq, stored_ts, bytes(payload), sensor)
            with self._lock:
                self.rows.append(stored)
                self.stored_seqs.add(seq)
        return len(rows)

    def stored(self) -> list[tuple[Any, ...]]:
        with self._lock:
            return list(self.rows)


# --------------------------------------------------------------------------- #
# Real Psycopg backend
# --------------------------------------------------------------------------- #
class PsycopgBackend:
    """Loads rows through ``cursor.copy(...)`` against a real PostgreSQL."""

    def __init__(
        self,
        target: Target,
        dsn: str,
        table: str,
        columns: tuple[str, ...],
        binary: bool,
        type_names: tuple[str, ...] | None,
        connect: Callable[..., Any],
    ) -> None:
        self.target = target
        self._dsn = dsn
        self._table = table
        self._columns = columns
        self._binary = binary
        self._type_names = type_names
        self._connect = connect
        self._conn: Any | None = None

    def _connection(self) -> Any:
        if self._conn is None or self._conn.closed:
            self._conn = self._connect(self._dsn, autocommit=False)
        return self._conn

    def copy_in(
        self,
        table: str,
        columns: tuple[str, ...],
        binary: bool,
        rows: list[tuple[Any, ...]],
        type_names: tuple[str, ...] | None,
    ) -> int:
        import psycopg
        from psycopg import sql as _sql

        conn = self._connection()
        col_list = _sql.SQL(", ").join(_sql.Identifier(c) for c in columns)
        fmt = "binary" if binary else "text"
        statement = _sql.SQL(
            "COPY {table} ({cols}) FROM STDIN (FORMAT {fmt})"
        ).format(
            table=_sql.Identifier(table),
            cols=col_list,
            fmt=_sql.SQL(fmt),
        )
        try:
            with conn.cursor() as cur:
                with cur.copy(statement) as copy:
                    if binary and type_names:
                        copy.set_types(list(type_names))
                    for row in rows:
                        copy.write_row(row)
            conn.commit()
        except psycopg.Error:
            conn.rollback()
            raise
        return len(rows)

    def close(self) -> None:
        if self._conn is not None and not self._conn.closed:
            self._conn.close()


@dataclass(slots=True)
class EndpointConfig:
    name: str
    table: str
    dsn: str | None = None
    inject_fault_on_call: int | None = None
    inject_fault_message: str = "injected COPY failure"


@dataclass(slots=True)
class _EndpointBase:
    config: EndpointConfig
    backend: EndpointBackend
    target: Target
    binary: bool
    micros: int
    strict: bool
    columns: tuple[str, ...] = (
        "business_seq",
        "captured_at",
        "payload",
        "sensor",
    )
    # Extra metadata columns used by the real tables (the in-memory backends
    # ignore them). Keeping them separate lets the fake stay a 4-tuple store.
    metadata_columns: tuple[str, ...] = ("segment_id", "attempt")
    type_names: tuple[str, ...] | None = None
    calls: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def full_columns(self) -> tuple[str, ...]:
        return self.columns + self.metadata_columns

    def full_type_names(self) -> tuple[str, ...] | None:
        if self.type_names is None:
            return None
        # Metadata columns are text (segment_id) and int4 (attempt).
        return self.type_names + ("text", "int4")

    def _prepare_rows(
        self, segment: Segment
    ) -> list[tuple[Any, ...]]:
        rows: list[tuple[Any, ...]] = []
        for record in segment.records:
            encoded = self._encode(record)
            # The real COPY carries segment identity for idempotent retries.
            rows.append(encoded + (segment.segment_id, segment.attempt))
        return rows

    @abc.abstractmethod
    def _encode(self, record: SegmentRecord) -> tuple[Any, ...]:
        """Translate a record's data columns to the wire representation."""

    def copy_segment(self, segment: Segment) -> WriteOutcome:
        """Send one segment and translate failures into a typed outcome."""
        with self._lock:
            self.calls += 1
        try:
            rows = self._prepare_rows(segment)
            count = self.backend.copy_in(
                self.config.table,
                self.full_columns(),
                self.binary,
                rows,
                self.full_type_names(),
            )
        except EndpointError as exc:
            return WriteOutcome(
                target=self.target,
                segment_id=segment.segment_id,
                attempt=segment.attempt,
                ok=False,
                rowcount=0,
                error=str(exc),
            )
        except Exception as exc:  # pragma: no cover - exercised against a DB
            return WriteOutcome(
                target=self.target,
                segment_id=segment.segment_id,
                attempt=segment.attempt,
                ok=False,
                rowcount=0,
                error=f"{type(exc).__name__}: {exc}",
            )
        return WriteOutcome(
            target=self.target,
            segment_id=segment.segment_id,
            attempt=segment.attempt,
            ok=True,
            rowcount=count,
        )


class LegacyEndpoint(_EndpointBase):
    """Text COPY, millisecond timestamp, permissive bytea."""

    def __init__(self, config: EndpointConfig, backend: EndpointBackend) -> None:
        super().__init__(
            config=config,
            backend=backend,
            target=Target.LEGACY,
            binary=False,
            micros=3,
            strict=False,
            type_names=None,
        )

    def _encode(self, record: SegmentRecord) -> tuple[Any, ...]:
        # Text COPY: bytea is escaped hex by the default dumper; the loose
        # column accepts the envelope without validating its framing.
        return (
            record.business_seq,
            _truncate(record.captured_at, self.micros),
            bytes(record.payload),
            record.sensor,
        )


class StagingEndpoint(_EndpointBase):
    """Binary COPY, microsecond timestamp, strict bytea envelope."""

    def __init__(self, config: EndpointConfig, backend: EndpointBackend) -> None:
        super().__init__(
            config=config,
            backend=backend,
            target=Target.STAGING,
            binary=True,
            micros=6,
            strict=True,
            type_names=("int8", "timestamptz", "bytea", "text"),
        )

    def _encode(self, record: SegmentRecord) -> tuple[Any, ...]:
        payload = bytes(record.payload)
        # Validate at the producer boundary so a bad segment is refused before
        # it ever opens a COPY, matching the staging table's strict contract.
        _check_payload_strict(payload)
        return (
            record.business_seq,
            _truncate(record.captured_at, self.micros),
            payload,
            record.sensor,
        )


def build_memory_endpoints(
    legacy_cfg: EndpointConfig,
    staging_cfg: EndpointConfig,
    staging_fail_seqs: set[int] | None = None,
    fault_message: str | None = None,
    *,
    staging_fail_all: bool = False,
) -> tuple[LegacyEndpoint, StagingEndpoint]:
    """Construct the in-memory endpoint pair used by the scenario harness."""
    legacy_backend = MemoryBackend(Target.LEGACY, strict=False, micros=3)
    staging_backend = MemoryBackend(Target.STAGING, strict=True, micros=6)
    staging_backend.configure_fault(
        staging_fail_seqs, fault_message, fail_all=staging_fail_all
    )
    return (
        LegacyEndpoint(legacy_cfg, legacy_backend),
        StagingEndpoint(staging_cfg, staging_backend),
    )
