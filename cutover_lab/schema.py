"""Schema, deterministic workload and cutover data movement."""
from __future__ import annotations

import time
from typing import Any, Iterable

from sqlalchemy import text
from sqlalchemy.engine import Engine

from .config import LabConfig

ITEMS_TABLE = "export_items"
ANCHORS_TABLE = "cutover_view_anchors"
MEM_TABLE = "cutover_mem_probe"

DDL_ITEMS = f"""
create table if not exists {ITEMS_TABLE} (
    id bigint primary key,
    sort_key bigint not null,
    payload text not null
)
"""
DDL_ORDER_INDEX = f"""
create index if not exists ix_{ITEMS_TABLE}_order
    on {ITEMS_TABLE} (sort_key asc, id asc)
"""
DDL_ANCHORS = f"""
create table if not exists {ANCHORS_TABLE} (
    view_id text primary key,
    generation text not null,
    system_identifier text not null,
    db_oid text not null,
    snapshot_id text,
    snapshot_label text,
    order_spec text not null,
    fingerprint jsonb not null,
    created_at timestamptz not null default now()
)
"""


def ensure_schema(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(text(DDL_ITEMS))
        conn.execute(text(DDL_ORDER_INDEX))
        conn.execute(text(DDL_ANCHORS))


def db_identity(engine: Engine) -> tuple[str, str]:
    """Return ``(system_identifier, database_oid)`` for the connected cluster."""
    with engine.connect() as conn:
        system_id = conn.execute(text("select system_identifier from pg_control_system()")).scalar()
        db_oid = conn.execute(
            text("select oid from pg_database where datname = current_database()")
        ).scalar()
    return str(system_id), str(db_oid)


def sort_key_for(item_id: int, modulus: int = 12) -> int:
    # Coprime multiplier with the modulus keeps every bucket well populated;
    # the small modulus deliberately produces many equal sort keys so the
    # ``id`` tie-breaker is exercised on every page.
    return (item_id * 13 + 5) % modulus


def seed_items(engine: Engine, count: int, modulus: int = 12) -> int:
    with engine.begin() as conn:
        conn.execute(text(f"truncate table {ITEMS_TABLE} restart identity"))
        conn.execute(
            text(
                f"""
                insert into {ITEMS_TABLE} (id, sort_key, payload)
                select g,
                       (g * 13 + 5) % :mod,
                       'seed-payload-' || g || '-' || repeat('x', 24)
                from generate_series(1, :count) as g
                """
            ),
            {"mod": modulus, "count": count},
        )
        total = conn.execute(text(f"select count(*) from {ITEMS_TABLE}")).scalar()
    return int(total)


def insert_item_batch(engine: Engine, rows: list[tuple[int, int, str]]) -> int:
    if not rows:
        return 0
    with engine.begin() as conn:
        result = conn.execute(
            text(f"insert into {ITEMS_TABLE} (id, sort_key, payload) values (:id, :sk, :pl)"),
            [{"id": i, "sk": sk, "pl": p} for i, sk, p in rows],
        )
        return int(result.rowcount or len(rows))


def delete_ids(engine: Engine, ids: Iterable[int]) -> int:
    ids = list(ids)
    if not ids:
        return 0
    total = 0
    with engine.begin() as conn:
        for start in range(0, len(ids), 500):
            chunk = ids[start : start + 500]
            result = conn.execute(
                text(f"delete from {ITEMS_TABLE} where id = any(:ids)"),
                {"ids": chunk},
            )
            total += int(result.rowcount or 0)
    return total


def table_count(engine: Engine, table: str = ITEMS_TABLE) -> int:
    with engine.connect() as conn:
        return int(conn.execute(text(f"select count(*) from {table}")).scalar())


def fingerprint(engine: Engine, table: str = ITEMS_TABLE) -> dict[str, Any]:
    with engine.connect() as conn:
        row = conn.execute(
            text(
                f"""
                select count(*), coalesce(min(id), 0), coalesce(max(id), 0),
                       coalesce(sum(hashtextextended(sort_key::text || '#' || id::text, 0)), 0)
                from {table}
                """
            )
        ).one()
    return {"count": int(row[0]), "min_id": int(row[1]), "max_id": int(row[2]), "hash_sum": int(row[3])}


def consistent_copy_old_to_new(cfg: LabConfig, batch_size: int = 1000) -> dict[str, int]:
    """Copy the OLD table to NEW under one REPEATABLE READ snapshot.

    The read side streams with a SQLAlchemy server-side cursor so the copy
    itself stays memory-bounded; the write side batches inserts into NEW.
    Returns counts observed at the migration boundary.
    """
    from sqlalchemy import create_engine

    old = create_engine(cfg.url("old"), future=True)
    new = create_engine(cfg.url("new"), future=True)
    ensure_schema(new)
    copied = 0
    started = time.monotonic()
    with new.begin() as conn:
        conn.execute(text(f"truncate table {ITEMS_TABLE}"))
    with old.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        stmt = text(
            f"select id, sort_key, payload from {ITEMS_TABLE} order by id asc"
        ).execution_options(stream_results=True)
        result = conn.execute(stmt).yield_per(batch_size)
        buffer: list[tuple[Any, ...]] = []

        def flush(buf: list[tuple[Any, ...]]) -> None:
            nonlocal copied
            if not buf:
                return
            with new.begin() as wconn:
                wconn.execute(
                    text(
                        f"insert into {ITEMS_TABLE} (id, sort_key, payload) "
                        "values (:id, :sk, :pl) on conflict (id) do update set "
                        "sort_key = excluded.sort_key, payload = excluded.payload"
                    ),
                    [{"id": r[0], "sk": r[1], "pl": r[2]} for r in buf],
                )
            copied += len(buf)

        for row in result:
            buffer.append((row[0], row[1], row[2]))
            if len(buffer) >= batch_size:
                flush(buffer)
                buffer.clear()
        flush(buffer)
        result.close()
    old_count = table_count(old)
    new_count = table_count(new)
    old_fp = fingerprint(old)
    new_fp = fingerprint(new)
    old.dispose()
    new.dispose()
    return {
        "copied_rows": copied,
        "old_count": old_count,
        "new_count": new_count,
        "old_fingerprint": old_fp,
        "new_fingerprint": new_fp,
        "elapsed_s": round(time.monotonic() - started, 2),
    }


def seed_memory_probe(engine: Engine, rows: int) -> int:
    with engine.begin() as conn:
        conn.execute(text(f"drop table if exists {MEM_TABLE}"))
        conn.execute(
            text(
                f"""
                create table {MEM_TABLE} (
                    id bigint primary key,
                    sort_key bigint not null,
                    payload text not null
                )
                """
            )
        )
        conn.execute(
            text(
                f"""
                insert into {MEM_TABLE} (id, sort_key, payload)
                select g, (g * 13 + 5) % :mod, repeat('m', 56) || g
                from generate_series(1, :rows) as g
                """
            ),
            {"mod": 12, "rows": rows},
        )
    return table_count(engine, MEM_TABLE)
