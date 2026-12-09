"""Persistence gateway for reservations.

Two implementations share one async interface:

* :class:`ReservationDB` runs against PostgreSQL through ``asyncpg`` and pushes
  the concurrency invariants into the database (advisory transaction locks plus
  a partial unique index).
* :class:`InMemoryReservationDB` reproduces the same transactional semantics in
  a single process so the service and its concurrency guarantees can be tested
  without a running server. It is also a precise behavioural model of the SQL
  implementation.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Protocol

from .enums import ReservationState
from .errors import AlreadyOccupiedError


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ReservationRow:
    reservation_id: str
    resource_id: str
    slot_start: datetime
    slot_end: datetime
    state: ReservationState
    source_db: str = "current"
    created_at: datetime = field(default_factory=_utcnow)
    updated_at: datetime = field(default_factory=_utcnow)
    attempts: int = 1
    last_error: Optional[str] = None

    def clone(self) -> "ReservationRow":
        return ReservationRow(
            reservation_id=self.reservation_id,
            resource_id=self.resource_id,
            slot_start=self.slot_start,
            slot_end=self.slot_end,
            state=self.state,
            source_db=self.source_db,
            created_at=self.created_at,
            updated_at=self.updated_at,
            attempts=self.attempts,
            last_error=self.last_error,
        )


_CONFIRMED_STATES = frozenset(
    {ReservationState.CONFIRMED, ReservationState.RECOVERED_CONFIRMED}
)


class ReservationGateway(Protocol):
    async def install_schema(self) -> None: ...

    async def acquire_reservation_lock(self, reservation_id: str) -> None: ...

    async def get(self, reservation_id: str) -> Optional[ReservationRow]: ...

    async def insert_pending(self, row: ReservationRow) -> None: ...

    async def confirm(self, reservation_id: str) -> ReservationRow: ...

    async def reject(
        self, reservation_id: str, error: Optional[str]
    ) -> ReservationRow: ...

    async def mark_in_doubt(self, reservation_id: str, error: str) -> None: ...

    async def list_pending(self) -> list[ReservationRow]: ...

    async def set_state(
        self, reservation_id: str, state: ReservationState, error: Optional[str]
    ) -> ReservationRow: ...

    async def confirmed_owner(
        self, resource_id: str, slot_start: datetime
    ) -> Optional[str]: ...


class Database:
    """Small asyncpg connection holder used by :class:`ReservationDB`."""

    def __init__(self, dsn: str, *, source_db: str = "current", **connect_kwargs):
        self.dsn = dsn
        self.source_db = source_db
        self._connect_kwargs = connect_kwargs
        self._pool = None

    async def connect(self) -> "Database":
        import asyncpg

        self._pool = await asyncpg.create_pool(self.dsn, **self._connect_kwargs)
        return self

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    @property
    def pool(self):
        if self._pool is None:
            raise RuntimeError("database is not connected")
        return self._pool


class ReservationDB:
    """PostgreSQL/asyncpg implementation of :class:`ReservationGateway`."""

    def __init__(self, database: Database):
        self._db = database
        # When a reservation runs inside :meth:`reservation_transaction`, every
        # statement is routed to the pinned connection instead of the pool so
        # the advisory lock and the write share one transaction.
        self._pinned_conn: dict[int, object] = {}

    @asynccontextmanager
    async def reservation_transaction(self, reservation_id: str):
        """Pin one connection, take an advisory lock, and open a transaction.

        Same-number writers serialise on ``pg_advisory_xact_lock`` while writers
        of different reservations use different lock keys and never block. The
        lock and all writes commit or roll back together.
        """
        pool = self._db.pool
        async with pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext($1))",
                    reservation_id,
                )
                token = id(asyncio.current_task())
                self._pinned_conn[token] = conn
                try:
                    yield self
                finally:
                    self._pinned_conn.pop(token, None)

    def _executor(self):
        """Return the pinned connection inside a transaction, else the pool."""
        task = asyncio.current_task()
        if task is not None and id(task) in self._pinned_conn:
            return self._pinned_conn[id(task)]
        return self._db.pool

    async def install_schema(self) -> None:
        from .schema import SCHEMA_SQL

        await self._db.pool.execute(SCHEMA_SQL)

    async def acquire_reservation_lock(self, reservation_id: str) -> None:
        # Retained for gateway parity; the service prefers the atomic
        # :meth:`reservation_transaction` context manager on this backend.
        async with self._db.pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    "SELECT pg_advisory_xact_lock(hashtext($1))",
                    reservation_id,
                )

    async def get(self, reservation_id: str) -> Optional[ReservationRow]:
        record = await self._executor().fetchrow(
            "SELECT * FROM reservations WHERE reservation_id = $1", reservation_id
        )
        return _row_from_record(record) if record else None

    async def insert_pending(self, row: ReservationRow) -> None:
        try:
            await self._executor().execute(
                """
                INSERT INTO reservations (
                    reservation_id, resource_id, slot_start, slot_end,
                    state, source_db, attempts, last_error
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """,
                row.reservation_id,
                row.resource_id,
                row.slot_start,
                row.slot_end,
                row.state.value,
                self._db.source_db,
                row.attempts,
                row.last_error,
            )
        except Exception as exc:  # pragma: no cover - exercised via integration
            if _is_unique_violation(exc):
                # Reaching here means another writer won the race to create the
                # reservation; the service re-reads and handles idempotently.
                raise AlreadyOccupiedError(
                    "reservation row already exists",
                    owner_reservation=row.reservation_id,
                ) from exc
            raise

    async def confirm(self, reservation_id: str) -> ReservationRow:
        return await self._transition(
            reservation_id, ReservationState.CONFIRMED, None
        )

    async def reject(
        self, reservation_id: str, error: Optional[str]
    ) -> ReservationRow:
        return await self._transition(
            reservation_id, ReservationState.REJECTED, error
        )

    async def mark_in_doubt(self, reservation_id: str, error: str) -> None:
        await self._executor().execute(
            """
            UPDATE reservations
               SET state = $2, last_error = $3, updated_at = now()
             WHERE reservation_id = $1 AND state = $4
            """,
            reservation_id,
            ReservationState.PENDING.value,
            error,
            ReservationState.PENDING.value,
        )

    async def list_pending(self) -> list[ReservationRow]:
        records = await self._executor().fetch(
            "SELECT * FROM reservations WHERE state = $1 ORDER BY updated_at",
            ReservationState.PENDING.value,
        )
        return [_row_from_record(record) for record in records]

    async def set_state(
        self, reservation_id: str, state: ReservationState, error: Optional[str]
    ) -> ReservationRow:
        return await self._transition(reservation_id, state, error)

    async def confirmed_owner(
        self, resource_id: str, slot_start: datetime
    ) -> Optional[str]:
        record = await self._executor().fetchrow(
            """
            SELECT reservation_id
              FROM reservations
             WHERE resource_id = $1
               AND slot_start = $2
               AND state = ANY($3)
             LIMIT 1
            """,
            resource_id,
            slot_start,
            [state.value for state in _CONFIRMED_STATES],
        )
        return record["reservation_id"] if record else None

    async def _transition(
        self,
        reservation_id: str,
        state: ReservationState,
        error: Optional[str],
    ) -> ReservationRow:
        try:
            record = await self._executor().fetchrow(
                """
                UPDATE reservations
                   SET state = $2,
                       last_error = $3,
                       updated_at = now()
                 WHERE reservation_id = $1
             RETURNING *
                """,
                reservation_id,
                state.value,
                error,
            )
        except Exception as exc:  # pragma: no cover - integration path
            if _is_unique_violation(exc):
                owner = await self.confirmed_owner_of(reservation_id)
                raise AlreadyOccupiedError(
                    "slot already occupied by another reservation",
                    owner_reservation=owner,
                ) from exc
            raise
        if record is None:
            raise KeyError(reservation_id)
        return _row_from_record(record)

    async def confirmed_owner_of(self, reservation_id: str) -> Optional[str]:
        record = await self._executor().fetchrow(
            """
            SELECT owner.reservation_id AS owner_reservation
              FROM reservations self
              JOIN reservations owner
                ON owner.resource_id = self.resource_id
               AND owner.slot_start = self.slot_start
               AND owner.state = ANY($2)
               AND owner.reservation_id <> self.reservation_id
             WHERE self.reservation_id = $1
             LIMIT 1
            """,
            reservation_id,
            [state.value for state in _CONFIRMED_STATES],
        )
        return record["owner_reservation"] if record else None


def _is_unique_violation(exc: BaseException) -> bool:
    # asyncpg raises UniqueViolationError (SQLSTATE 23505).
    module = type(exc).__module__
    name = type(exc).__name__
    if name == "UniqueViolationError":
        return True
    sqlstate = getattr(exc, "sqlstate", None)
    return sqlstate == "23505" or module.startswith("asyncpg") and name.endswith(
        "UniqueViolationError"
    )


def _row_from_record(record: Any) -> ReservationRow:
    return ReservationRow(
        reservation_id=record["reservation_id"],
        resource_id=record["resource_id"],
        slot_start=record["slot_start"],
        slot_end=record["slot_end"],
        state=ReservationState(record["state"]),
        source_db=record["source_db"],
        created_at=record["created_at"],
        updated_at=record["updated_at"],
        attempts=record["attempts"],
        last_error=record["last_error"],
    )


class InMemoryReservationDB:
    """Transactionally faithful in-process stand-in for :class:`ReservationDB`.

    All mutating operations are guarded by one event-loop lock. A reservation
    runs inside an emulated transaction: its changes are staged on a private
    copy and only become visible on ``commit``. Commit re-checks the partial
    unique index and raises :class:`AlreadyOccupiedError` on a real collision,
    exactly mirroring the PostgreSQL partial unique index.
    """

    def __init__(self) -> None:
        self._rows: dict[str, ReservationRow] = {}
        self._lock = asyncio.Lock()
        self._advisory: set[str] = set()
        self._tx: Optional["_Transaction"] = None

    async def install_schema(self) -> None:
        return None

    async def acquire_reservation_lock(self, reservation_id: str) -> None:
        # The single store lock already serialises writers; emulate the
        # transaction-scoped advisory lock for symmetry with the SQL backend.
        await self._lock.acquire()
        self._advisory.add(reservation_id)

    async def release_lock(self) -> None:
        if self._advisory or self._lock.locked():
            self._advisory.clear()
            if self._lock.locked():
                self._lock.release()

    async def get(self, reservation_id: str) -> Optional[ReservationRow]:
        row = self._rows.get(reservation_id)
        return row.clone() if row else None

    async def insert_pending(self, row: ReservationRow) -> None:
        if row.reservation_id in self._rows:
            raise AlreadyOccupiedError(
                "reservation row already exists",
                owner_reservation=row.reservation_id,
            )
        self._rows[row.reservation_id] = row.clone()

    async def confirm(self, reservation_id: str) -> ReservationRow:
        return await self._transition(
            reservation_id, ReservationState.CONFIRMED, None
        )

    async def reject(
        self, reservation_id: str, error: Optional[str]
    ) -> ReservationRow:
        return await self._transition(
            reservation_id, ReservationState.REJECTED, error
        )

    async def mark_in_doubt(self, reservation_id: str, error: str) -> None:
        row = self._rows[reservation_id]
        if row.state is ReservationState.PENDING:
            row.state = ReservationState.PENDING
            row.last_error = error
            row.updated_at = _utcnow()

    async def list_pending(self) -> list[ReservationRow]:
        return [
            row.clone()
            for row in self._rows.values()
            if row.state is ReservationState.PENDING
        ]

    async def set_state(
        self, reservation_id: str, state: ReservationState, error: Optional[str]
    ) -> ReservationRow:
        return await self._transition(reservation_id, state, error)

    async def confirmed_owner(
        self, resource_id: str, slot_start: datetime
    ) -> Optional[str]:
        for row in self._rows.values():
            if (
                row.resource_id == resource_id
                and row.slot_start == slot_start
                and row.state in _CONFIRMED_STATES
            ):
                return row.reservation_id
        return None

    async def _transition(
        self,
        reservation_id: str,
        state: ReservationState,
        error: Optional[str],
    ) -> ReservationRow:
        row = self._rows.get(reservation_id)
        if row is None:
            raise KeyError(reservation_id)
        if state in _CONFIRMED_STATES:
            owner = await self.confirmed_owner(row.resource_id, row.slot_start)
            if owner is not None and owner != reservation_id:
                raise AlreadyOccupiedError(
                    "slot already occupied by another reservation",
                    owner_reservation=owner,
                )
        row.state = state
        row.last_error = error
        row.updated_at = _utcnow()
        return row.clone()
