"""Real PostgreSQL backends wired to Psycopg COPY streams.

The in-memory backends reproduce the acceptance rules for fast tests; these
backends perform the actual work against two databases. Idempotency for
retries is provided without losing the COPY fast path: rows are streamed with
``COPY`` into a session-local staging table and then merged with
``INSERT ... ON CONFLICT DO NOTHING`` on the immutable ``business_seq`` key.
Re-sending a segment therefore never creates duplicates.
"""

from __future__ import annotations

from typing import Any, Callable, Sequence

import psycopg
from psycopg import sql as _sql

from .model import Target


class IdempotentCopyBackend:
    """COPY into a temp table, then upsert into the real target table."""

    def __init__(
        self,
        target: Target,
        dsn: str,
        table: str,
        columns: tuple[str, ...],
        binary: bool,
        type_names: tuple[str, ...] | None,
        connect: Callable[..., Any] = psycopg.connect,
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
        conn = self._connection()
        temp_name = f"_copy_stage_{self.target.value}"
        col_sql = _sql.SQL(", ").join(_sql.Identifier(c) for c in columns)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    _sql.SQL(
                        "CREATE TEMP TABLE {stage} (LIKE {real} INCLUDING DEFAULTS)"
                        " ON COMMIT DROP"
                    ).format(
                        stage=_sql.Identifier(temp_name),
                        real=_sql.Identifier(table),
                    )
                )
                fmt = "binary" if binary else "text"
                statement = _sql.SQL(
                    "COPY {stage} ({cols}) FROM STDIN (FORMAT {fmt})"
                ).format(
                    stage=_sql.Identifier(temp_name),
                    cols=col_sql,
                    fmt=_sql.SQL(fmt),
                )
                with cur.copy(statement) as copy:
                    if binary and type_names:
                        copy.set_types(list(type_names))
                    for row in rows:
                        copy.write_row(row)

                insert = _sql.SQL(
                    "INSERT INTO {real} ({cols}) "
                    "SELECT {cols} FROM {stage} "
                    "ON CONFLICT (business_seq) DO NOTHING"
                ).format(
                    real=_sql.Identifier(table),
                    stage=_sql.Identifier(temp_name),
                    cols=col_sql,
                )
                cur.execute(insert)
                inserted = cur.rowcount
            conn.commit()
        except psycopg.Error:
            conn.rollback()
            raise
        return int(inserted)

    def close(self) -> None:
        if self._conn is not None and not self._conn.closed:
            self._conn.close()


def build_real_endpoints(
    legacy_dsn: str,
    staging_dsn: str,
    *,
    connect: Callable[..., Any] = psycopg.connect,
):
    """Construct legacy/staging endpoints backed by real PostgreSQL servers."""
    from .endpoints import EndpointConfig, LegacyEndpoint, StagingEndpoint

    columns = (
        "business_seq",
        "captured_at",
        "payload",
        "sensor",
        "segment_id",
        "attempt",
    )
    legacy_backend = IdempotentCopyBackend(
        Target.LEGACY,
        legacy_dsn,
        "acq_legacy",
        columns,
        binary=False,
        type_names=None,
        connect=connect,
    )
    staging_backend = IdempotentCopyBackend(
        Target.STAGING,
        staging_dsn,
        "acq_staging",
        columns,
        binary=True,
        type_names=(
            "int8",
            "timestamptz",
            "bytea",
            "text",
            "text",
            "int4",
        ),
        connect=connect,
    )
    legacy = LegacyEndpoint(
        EndpointConfig("legacy", "acq_legacy", dsn=legacy_dsn), legacy_backend
    )
    staging = StagingEndpoint(
        EndpointConfig("staging", "acq_staging", dsn=staging_dsn), staging_backend
    )
    return legacy, staging


def fetch_sequences(dsn: str, table: str) -> list[int]:
    """Return stored business sequences for cross-database reconciliation."""
    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute(
            _sql.SQL("SELECT business_seq FROM {t} ORDER BY 1").format(
                t=_sql.Identifier(table)
            )
        )
        return [row[0] for row in cur.fetchall()]


def apply_schema(dsn: str, statements: Sequence[str]) -> None:
    with psycopg.connect(dsn, autocommit=True) as conn, conn.cursor() as cur:
        for statement in statements:
            cur.execute(statement)
