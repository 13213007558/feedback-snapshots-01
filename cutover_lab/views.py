"""Deterministic view authority: pinned snapshots + anchor records.

A view is created by a *keeper* process that opens one REPEATABLE READ
connection, exports its snapshot with ``pg_export_snapshot()`` and keeps
that transaction open for the lifetime of the experiment.  Any export or
resume process (including one started after a smooth reload) can run
``SET TRANSACTION SNAPSHOT '<id>'`` on its own REPEATABLE READ connection
and thereby read exactly the same deterministic view.

The anchor is persisted in ``cutover_view_anchors`` and mirrored to a JSON
file in the shared runtime directory for cheap discovery by peer containers.
"""
from __future__ import annotations

import json
import os
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

import psycopg
from sqlalchemy import create_engine, text

from .config import LabConfig
from .tokens import ViewBinding


class ViewKeeper:
    """Holds one exported snapshot open on a raw psycopg connection."""

    def __init__(self, cfg: LabConfig, generation: str, view_id: str | None = None):
        self.cfg = cfg
        self.generation = generation
        self.view_id = view_id or ("V_" + uuid.uuid4().hex[:10])
        self.conn: psycopg.Connection | None = None
        self.cursor: psycopg.Cursor | None = None
        self.binding: ViewBinding | None = None

    def create(self) -> ViewBinding:
        cfg = self.cfg
        self.conn = psycopg.connect(cfg.dsn(self.generation))
        self.cursor = self.conn.cursor()
        # Pin a repeatable-read transaction and export its snapshot before
        # any data query; the snapshot stays valid while this txn is open.
        self.cursor.execute("BEGIN ISOLATION LEVEL REPEATABLE READ")
        self.cursor.execute("SELECT pg_export_snapshot()")
        snapshot_id = self.cursor.fetchone()[0]

        self.cursor.execute("select system_identifier from pg_control_system()")
        system_identifier = str(self.cursor.fetchone()[0])
        self.cursor.execute(
            "select oid from pg_database where datname = current_database()"
        )
        db_oid = str(self.cursor.fetchone()[0])

        self.cursor.execute(
            """
            select count(*), coalesce(min(id), 0), coalesce(max(id), 0),
                   coalesce(sum(hashtextextended(sort_key::text || '#' || id::text, 0)), 0)
            from export_items
            """
        )
        count, min_id, max_id, hash_sum = self.cursor.fetchone()
        fingerprint = {
            "count": int(count),
            "min_id": int(min_id),
            "max_id": int(max_id),
            "hash_sum": int(hash_sum),
        }
        label_row = None
        try:
            self.cursor.execute("select pg_current_snapshot()::text")
            label_row = self.cursor.fetchone()[0]
        except Exception:  # noqa: BLE001
            label_row = None

        binding = ViewBinding(
            view_id=self.view_id,
            generation=self.generation,
            system_identifier=system_identifier,
            db_oid=db_oid,
            snapshot_id=str(snapshot_id),
            order_spec=(("sort_key", "ASC"), ("id", "ASC")),
            fingerprint=fingerprint,
        )
        self.binding = binding

        engine = create_engine(cfg.url(self.generation), future=True)
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        """
                        insert into cutover_view_anchors
                            (view_id, generation, system_identifier, db_oid,
                             snapshot_id, snapshot_label, order_spec, fingerprint)
                        values (:vid, :gen, :sid, :oid, :snap, :label, :order,
                                cast(:fp as jsonb))
                        on conflict (view_id) do update set
                            snapshot_id = excluded.snapshot_id,
                            fingerprint = excluded.fingerprint
                        """
                    ),
                    {
                        "vid": binding.view_id,
                        "gen": binding.generation,
                        "sid": binding.system_identifier,
                        "oid": binding.db_oid,
                        "snap": binding.snapshot_id,
                        "label": label_row,
                        "order": json.dumps([list(p) for p in binding.order_spec]),
                        "fp": json.dumps(binding.fingerprint),
                    },
                )
        finally:
            engine.dispose()

        record = {
            **binding.to_payload(),
            "snapshot_label": label_row,
            "keeper_pid": os.getpid(),
            "created_at": time.time(),
        }
        path = cfg.view_file(self.view_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        return binding

    def close(self) -> None:
        for obj in (self.cursor, self.conn):
            try:
                if obj is not None:
                    obj.close()
            except Exception:  # noqa: BLE001
                pass
        self.cursor = None
        self.conn = None


def load_view_record(cfg: LabConfig, view_id: str) -> dict[str, Any]:
    path = cfg.view_file(view_id)
    if not path.is_file():
        raise FileNotFoundError(f"view record not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def binding_from_record(record: dict[str, Any]) -> ViewBinding:
    return ViewBinding.from_payload(record)


def fetch_anchor_binding(cfg: LabConfig, generation: str, view_id: str) -> ViewBinding | None:
    """Look up an anchor row in the *target* database."""
    engine = create_engine(cfg.url(generation), future=True)
    try:
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    """
                    select view_id, generation, system_identifier, db_oid,
                           snapshot_id, order_spec, fingerprint
                    from cutover_view_anchors where view_id = :vid
                    """
                ),
                {"vid": view_id},
            ).first()
    finally:
        engine.dispose()
    if row is None:
        return None
    order = tuple(tuple(pair) for pair in json.loads(row[5]))
    fp = row[6] if isinstance(row[6], dict) else json.loads(row[6])
    return ViewBinding(
        view_id=str(row[0]),
        generation=str(row[1]),
        system_identifier=str(row[2]),
        db_oid=str(row[3]),
        snapshot_id=str(row[4]) if row[4] is not None else None,
        order_spec=order,
        fingerprint=dict(fp),
    )


def wait_for_file(path: Path, timeout: float = 120.0, interval: float = 0.25) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(interval)
    return path.exists()
