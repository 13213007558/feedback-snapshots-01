"""Observer wrapped around the live SQLite client execution boundary.

The recorder replaces ``SqliteClient.execute_query`` (and
``execute_query_dict``) on the initialized client *after* schema creation and
seeding.  Every statement Tortoise submits through the real aiosqlite
connection is captured with the job label carried by the
:mod:`contextvars` context, the SQL text, parameters, the columns returned by
SQLite and the row count.

A :class:`Barrier` can pause a matched call **after** the genuine database
call has completed and rows have been fetched.  This gives the scenario a
race-free rendezvous: the "already started" read has already been received by
SQLite when the permission is revoked, and its remaining prefetch work runs
afterwards under the frozen permit.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from .guard import active_label

StatementMatcher = Callable[["StatementRecord"], bool]


@dataclass
class StatementRecord:
    seq: int
    label: str
    kind: str
    sql: str
    params: list[Any]
    columns: list[str]
    row_count: int
    barrier_hit: bool = False
    monotonic_ts: float = field(default_factory=time.perf_counter)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "label": self.label,
            "kind": self.kind,
            "sql": self.sql,
            "params": self.params,
            "columns": self.columns,
            "row_count": self.row_count,
            "barrier_hit": self.barrier_hit,
        }


@dataclass
class TimelineMarker:
    seq: int
    name: str
    monotonic_ts: float = field(default_factory=time.perf_counter)

    def to_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "name": self.name}


class Barrier:
    """One-shot rendezvous that blocks a matched statement until released."""

    def __init__(self, matcher: StatementMatcher) -> None:
        self.matcher = matcher
        self.reached = asyncio.Event()
        self._release = asyncio.Event()
        self.consumed = False
        self.matched_seq: int | None = None

    async def wait_reached(self, timeout: float = 10.0) -> StatementRecord | None:
        await asyncio.wait_for(self.reached.wait(), timeout=timeout)
        return None

    async def release(self) -> None:
        self._release.set()

    async def wait_release(self) -> None:
        await self._release.wait()


class StatementRecorder:
    def __init__(self, client: Any) -> None:
        self.client = client
        self.records: list[StatementRecord] = []
        self.markers: list[TimelineMarker] = []
        self._seq = 0
        self._barrier: Barrier | None = None
        self._installed = False
        self._original_execute_query: Callable[..., Awaitable[Any]] | None = None
        self._original_execute_query_dict: Callable[..., Awaitable[Any]] | None = None
        self._condition = asyncio.Condition()

    # ------------------------------------------------------------------ #
    # Installation
    # ------------------------------------------------------------------ #

    def install(self) -> StatementRecorder:
        if self._installed:
            return self

        self._original_execute_query = self.client.execute_query
        self._original_execute_query_dict = getattr(self.client, "execute_query_dict", None)
        recorder = self

        async def recorded_execute_query(query: str, values: list | None = None) -> Any:
            return await recorder._record_query("execute_query", query, values)

        async def recorded_execute_query_dict(query: str, values: list | None = None) -> Any:
            return await recorder._record_query_dict(query, values)

        self.client.execute_query = recorded_execute_query  # type: ignore[method-assign]
        if self._original_execute_query_dict is not None:
            self.client.execute_query_dict = recorded_execute_query_dict  # type: ignore[method-assign]
        self._installed = True
        return self

    # ------------------------------------------------------------------ #
    # Recording
    # ------------------------------------------------------------------ #

    async def _record_query(
        self, kind: str, query: str, values: list | None
    ) -> tuple[int, list[Any]]:
        original = self._original_execute_query
        assert original is not None
        result = await original(query, values)
        _changes, rows = result
        columns = list(rows[0].keys()) if rows else []
        record = self._append(kind, query, values, columns, len(rows))
        await self._maybe_barrier(record)
        return result

    async def _record_query_dict(self, query: str, values: list | None) -> list[dict]:
        original = self._original_execute_query_dict
        assert original is not None
        rows = await original(query, values)
        columns = list(rows[0].keys()) if rows else []
        record = self._append("execute_query_dict", query, values, columns, len(rows))
        await self._maybe_barrier(record)
        return rows

    def _append(
        self,
        kind: str,
        query: str,
        values: list | None,
        columns: list[str],
        row_count: int,
    ) -> StatementRecord:
        self._seq += 1
        record = StatementRecord(
            seq=self._seq,
            label=active_label.get(),
            kind=kind,
            sql=query,
            params=list(values) if values else [],
            columns=columns,
            row_count=row_count,
        )
        self.records.append(record)
        return record

    async def _maybe_barrier(self, record: StatementRecord) -> None:
        barrier = self._barrier
        if barrier is None or barrier.consumed:
            return
        if not barrier.matcher(record):
            return
        barrier.consumed = True
        barrier.matched_seq = record.seq
        record.barrier_hit = True
        barrier.reached.set()
        async with self._condition:
            self._condition.notify_all()
        await barrier.wait_release()
        if self._barrier is barrier:
            self._barrier = None

    def mark(self, name: str) -> TimelineMarker:
        marker = TimelineMarker(seq=self._seq, name=name)
        self.markers.append(marker)
        return marker

    def arm_barrier(self, matcher: StatementMatcher) -> Barrier:
        barrier = Barrier(matcher)
        self._barrier = barrier
        return barrier

    # ------------------------------------------------------------------ #
    # Queries / waiting helpers
    # ------------------------------------------------------------------ #

    @property
    def seq(self) -> int:
        return self._seq

    def records_for(self, label: str) -> list[StatementRecord]:
        return [record for record in self.records if record.label == label]

    def sql_texts(self, label: str | None = None) -> list[str]:
        return [record.sql for record in self.records if label is None or record.label == label]

    async def wait_for_record(
        self, predicate: StatementMatcher, timeout: float = 10.0
    ) -> StatementRecord:
        async with self._condition:
            await asyncio.wait_for(
                self._condition.wait_for(lambda: any(predicate(r) for r in self.records)),
                timeout=timeout,
            )
        for record in self.records:
            if predicate(record):
                return record
        raise AssertionError("wait_for_record: predicate became true but record vanished")

    def snapshot(self) -> dict[str, Any]:
        return {
            "records": [record.to_dict() for record in self.records],
            "markers": [marker.to_dict() for marker in self.markers],
        }
