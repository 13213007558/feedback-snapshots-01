"""Storage adapters for the two independent PostgreSQL timelines.

:class:`SideStore` owns one asyncpg pool bound to exactly one instance.  The
gateway never repoints a pool between hosts; cutover changes routing and bumps
pool generations (``Pool.expire_connections``) so pooled connections are
replaced after a topology change.
"""

from __future__ import annotations

import asyncio
import os
from typing import Any, Mapping, Optional

import asyncpg

from .core import Side, SideView

DDL_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS t13_versions (
        number       text        NOT NULL,
        version      bigint      NOT NULL,
        origin       text        NOT NULL CHECK (origin IN ('old', 'new')),
        payload      text        NOT NULL,
        txid         bigint      NOT NULL DEFAULT txid_current(),
        seq          bigserial   NOT NULL,
        committed_at timestamptz NOT NULL DEFAULT now(),
        PRIMARY KEY (number, version)
    )
    """,
    "CREATE INDEX IF NOT EXISTS t13_versions_number_version_idx "
    "ON t13_versions (number, version DESC)",
    """
    CREATE TABLE IF NOT EXISTS t13_pressure (
        id         bigserial   PRIMARY KEY,
        lane       integer     NOT NULL,
        note       text        NOT NULL,
        created_at timestamptz NOT NULL DEFAULT now()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS t13_progress (
        side       text        PRIMARY KEY CHECK (side IN ('old', 'new')),
        versions   bigint      NOT NULL DEFAULT 0,
        pressure   bigint      NOT NULL DEFAULT 0,
        updated_at timestamptz NOT NULL DEFAULT now()
    )
    """,
)


class DSNNotConfigured(RuntimeError):
    pass


def resolve_dsn(side: Side, env: Optional[Mapping[str, str]] = None) -> str:
    """Resolve a side DSN from T13_<SIDE>_DSN or the LAB_* fixture variables."""

    environment: Mapping[str, str] = os.environ if env is None else env
    explicit = environment.get(f"T13_{side.value.upper()}_DSN")
    if explicit:
        return explicit
    host = environment.get(f"LAB_{side.value.upper()}_HOST")
    if host:
        port = environment.get(f"LAB_{side.value.upper()}_PORT", "5432")
        user = environment.get("LAB_USER", "lab")
        password = environment.get("LAB_PASSWORD", "lab")
        database = environment.get("LAB_DB", "lab")
        return (
            f"postgresql://{user}:{password}@{host}:{port}/{database}"
            "?sslmode=disable"
        )
    raise DSNNotConfigured(
        f"no DSN for side {side.value!r}: set T13_{side.value.upper()}_DSN "
        f"or LAB_{side.value.upper()}_HOST/PORT"
    )


def row_to_dict(row: Optional[asyncpg.Record]) -> Optional[dict[str, Any]]:
    return None if row is None else dict(row)


def view_from_row(side: Side, row: Optional[dict[str, Any]]) -> SideView:
    if row is None:
        return SideView(side=side, present=False)
    committed_at = row.get("committed_at")
    if hasattr(committed_at, "isoformat"):
        committed_at = committed_at.isoformat()
    return SideView(
        side=side,
        present=True,
        version=int(row["version"]),
        origin=Side.parse(row["origin"]),
        xid=int(row["txid"]) if row.get("txid") is not None else None,
        seq=int(row["seq"]) if row.get("seq") is not None else None,
        payload=row.get("payload"),
        committed_at=committed_at,
    )


class SideStore:
    """asyncpg-backed store for one PostgreSQL instance."""

    def __init__(
        self,
        side: Side,
        dsn: str,
        *,
        min_size: int = 2,
        max_size: int = 12,
        command_timeout: float = 10.0,
        ssl: Optional[bool] = None,
    ) -> None:
        self.side = side
        self.dsn = dsn
        self.min_size = min_size
        self.max_size = max_size
        self.command_timeout = command_timeout
        self.ssl = ssl
        self.pool: Optional[asyncpg.Pool] = None

    async def connect(self) -> "SideStore":
        kwargs: dict[str, Any] = dict(
            min_size=self.min_size,
            max_size=self.max_size,
            command_timeout=self.command_timeout,
        )
        if self.ssl is not None:
            kwargs["ssl"] = self.ssl
        self.pool = await asyncpg.create_pool(self.dsn, **kwargs)
        return self

    async def close(self) -> None:
        if self.pool is not None:
            pool = self.pool
            self.pool = None
            try:
                await asyncio.wait_for(pool.close(), timeout=5.0)
            except Exception:  # noqa: BLE001 - force-close if a bridge hangs
                pool.terminate()

    async def expire_connections(self) -> None:
        """Bump the pool generation; idle connections are replaced on reacquire."""

        if self.pool is not None:
            await self.pool.expire_connections()

    async def install_schema(self) -> None:
        assert self.pool is not None
        for statement in DDL_STATEMENTS:
            await self.pool.execute(statement)
        await self.pool.execute(
            "INSERT INTO t13_progress(side) VALUES ($1) "
            "ON CONFLICT (side) DO NOTHING",
            self.side.value,
        )

    async def record_version(
        self,
        number: str,
        version: int,
        origin: Side,
        payload: str,
    ) -> dict[str, Any]:
        """Atomically insert one immutable ``(number, version)`` confirmation."""

        assert self.pool is not None
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                row = await connection.fetchrow(
                    """
                    INSERT INTO t13_versions
                        (number, version, origin, payload, txid)
                    VALUES ($1, $2, $3, $4, txid_current())
                    ON CONFLICT (number, version) DO NOTHING
                    RETURNING number, version, origin, payload, txid, seq,
                              committed_at
                    """,
                    number,
                    version,
                    origin.value,
                    payload,
                )
                if row is None:
                    row = await connection.fetchrow(
                        """
                        SELECT number, version, origin, payload, txid, seq,
                               committed_at
                        FROM t13_versions
                        WHERE number = $1 AND version = $2
                        """,
                        number,
                        version,
                    )
        assert row is not None
        return dict(row)

    async def latest(self, number: str) -> Optional[dict[str, Any]]:
        """Hot read: newest committed generation of ``number`` on this side."""

        assert self.pool is not None
        return row_to_dict(
            await self.pool.fetchrow(
                """
                SELECT number, version, origin, payload, txid, seq, committed_at
                FROM t13_versions
                WHERE number = $1
                ORDER BY version DESC
                LIMIT 1
                """,
                number,
            )
        )

    async def observe(self, number: str) -> SideView:
        return view_from_row(self.side, await self.latest(number))

    async def evidence(self) -> dict[str, Any]:
        """Local transaction-visibility evidence for the terminal comparison."""

        assert self.pool is not None
        row = await self.pool.fetchrow(
            """
            SELECT txid_current()::text              AS snapshot_xid,
                   pg_current_wal_lsn()::text        AS lsn,
                   count(*)                           AS total_versions,
                   COALESCE(max(seq), 0)              AS max_seq
            FROM t13_versions
            """
        )
        return dict(row) if row is not None else {}

    async def record_pressure(self, lane: int, note: str) -> None:
        assert self.pool is not None
        await self.pool.execute(
            "INSERT INTO t13_pressure(lane, note) VALUES ($1, $2)",
            lane,
            note,
        )

    async def bump_progress(self, *, versions: int = 0, pressure: int = 0) -> None:
        assert self.pool is not None
        await self.pool.execute(
            """
            INSERT INTO t13_progress(side, versions, pressure)
            VALUES ($1, $2, $3)
            ON CONFLICT (side) DO UPDATE SET
                versions = t13_progress.versions + EXCLUDED.versions,
                pressure = t13_progress.pressure + EXCLUDED.pressure,
                updated_at = now()
            """,
            self.side.value,
            versions,
            pressure,
        )

    async def pressure_count(self) -> int:
        assert self.pool is not None
        return int(
            await self.pool.fetchval("SELECT count(*) FROM t13_pressure")
        )

    async def fetch_after_seq(
        self, after_seq: int, limit: int = 500
    ) -> list[dict[str, Any]]:
        """Fetch source rows past a LOCAL seq cursor.

        ``seq`` orders commits on this one timeline only; it is used purely to
        page the copy stream and is never compared with the other instance.
        """

        assert self.pool is not None
        rows = await self.pool.fetch(
            """
            SELECT number, version, origin, payload, seq
            FROM t13_versions
            WHERE seq > $1
            ORDER BY seq
            LIMIT $2
            """,
            after_seq,
            limit,
        )
        return [dict(row) for row in rows]

    async def insert_copied(self, rows: list[dict[str, Any]]) -> int:
        if not rows:
            return 0
        assert self.pool is not None
        async with self.pool.acquire() as connection:
            async with connection.transaction():
                for row in rows:
                    await connection.execute(
                        """
                        INSERT INTO t13_versions
                            (number, version, origin, payload)
                        VALUES ($1, $2, $3, $4)
                        ON CONFLICT (number, version) DO NOTHING
                        """,
                        row["number"],
                        int(row["version"]),
                        str(row["origin"]),
                        str(row["payload"]),
                    )
        return len(rows)


class MemorySideStore:
    """In-memory twin of :class:`SideStore` for offline orchestration tests."""

    def __init__(self, side: Side, *, latency_ms: float = 0.0) -> None:
        self.side = side
        self.latency_ms = latency_ms
        self.versions: dict[tuple[str, int], dict[str, Any]] = {}
        self.pressure_rows = 0
        self.expire_calls = 0
        self.connected = False
        self.progress = {"versions": 0, "pressure": 0}

    async def connect(self) -> "MemorySideStore":
        self.connected = True
        return self

    async def close(self) -> None:
        self.connected = False

    async def expire_connections(self) -> None:
        self.expire_calls += 1

    async def install_schema(self) -> None:
        return None

    async def record_version(
        self,
        number: str,
        version: int,
        origin: Side,
        payload: str,
    ) -> dict[str, Any]:
        key = (number, version)
        if key not in self.versions:
            self.versions[key] = {
                "number": number,
                "version": version,
                "origin": origin.value,
                "payload": payload,
                "txid": 1000 + len(self.versions),
                "seq": len(self.versions) + 1,
                "committed_at": None,
            }
            self.progress["versions"] += 1
        return dict(self.versions[key])

    async def latest(self, number: str) -> Optional[dict[str, Any]]:
        candidates = [
            row for (num, _ver), row in self.versions.items() if num == number
        ]
        if not candidates:
            return None
        return dict(max(candidates, key=lambda row: int(row["version"])))

    async def observe(self, number: str) -> SideView:
        row = await self.latest(number)
        if row is None:
            return SideView(side=self.side, present=False)
        return SideView(
            side=self.side,
            present=True,
            version=int(row["version"]),
            origin=Side.parse(row["origin"]),
            xid=row["txid"],
            seq=row["seq"],
            payload=row["payload"],
        )

    async def evidence(self) -> dict[str, Any]:
        return {
            "snapshot_xid": 2000 + len(self.versions),
            "lsn": f"0/{len(self.versions):08X}",
            "total_versions": len(self.versions),
            "max_seq": len(self.versions),
        }

    async def record_pressure(self, lane: int, note: str) -> None:
        self.pressure_rows += 1

    async def bump_progress(self, *, versions: int = 0, pressure: int = 0) -> None:
        self.progress["versions"] += versions
        self.progress["pressure"] += pressure

    async def pressure_count(self) -> int:
        return self.pressure_rows

    async def fetch_after_seq(
        self, after_seq: int, limit: int = 500
    ) -> list[dict[str, Any]]:
        rows = [
            dict(row)
            for row in sorted(
                self.versions.values(), key=lambda item: int(item["seq"])
            )
            if int(row["seq"]) > after_seq
        ]
        return rows[:limit]

    async def insert_copied(self, rows: list[dict[str, Any]]) -> int:
        for row in rows:
            key = (row["number"], int(row["version"]))
            if key not in self.versions:
                # The target assigns its own local sequence/xid, exactly like
                # the PostgreSQL insert path (copied origin evidence is the
                # ``origin`` column and the per-number version gate).
                self.versions[key] = {
                    "number": row["number"],
                    "version": int(row["version"]),
                    "origin": str(row["origin"]),
                    "payload": str(row["payload"]),
                    "txid": 3000 + len(self.versions),
                    "seq": len(self.versions) + 1,
                    "committed_at": None,
                }
        self.progress["versions"] = len(self.versions)
        return len(rows)
