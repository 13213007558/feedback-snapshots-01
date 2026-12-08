"""Continuous writer workload with the old->new cutover choreography.

Runs as the independent *writer* container/process:

1. bootstrap schema on both PostgreSQL instances and seed the OLD sequence
   with a deterministic order key that has many duplicate values;
2. mutate OLD (inserts in a high id band + deterministic deletes) while
   old-generation export cursors are open;
3. take a consistent REPEATABLE READ copy OLD -> NEW at the cutover barrier;
4. switch all further writes to NEW and keep inserting/deleting for the
   remainder of the window.  Post-switch writes are counted and verified.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from sqlalchemy import create_engine

from .config import LabConfig
from .schema import (
    consistent_copy_old_to_new,
    delete_ids,
    ensure_schema,
    insert_item_batch,
    seed_items,
    sort_key_for,
    table_count,
)

LogFn = Callable[..., None]


def _emit(log: LogFn, message: str) -> None:
    log(message, flush=True)


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    os.replace(tmp, path)


def _old_delete_plan(cfg: LabConfig) -> list[int]:
    return [100 * k for k in range(1, cfg.seed_rows // 100 + 1) if 100 * k <= cfg.seed_rows]


def _new_delete_plan(cfg: LabConfig) -> list[int]:
    return [
        i
        for i in range(150, cfg.seed_rows + 1, 150)
        if i % 100 != 0  # multiples of 100 were deleted on OLD and not migrated
    ]


def _mutation_phase(
    cfg: LabConfig,
    *,
    generation: str,
    duration_s: float,
    id_band: int,
    delete_plan: list[int],
    log: LogFn,
    phase_name: str,
) -> dict[str, Any]:
    engine = create_engine(cfg.url(generation), future=True)
    deadline = time.monotonic() + duration_s
    seq = 0
    insert_batches = 0
    inserted_rows = 0
    delete_calls = 0
    deleted_rows = 0
    errors: list[str] = []
    plan_index = 0
    inserted_ids: list[int] = []
    cycle = 0
    while time.monotonic() < deadline:
        cycle += 1
        try:
            rows = []
            for _ in range(20):
                seq += 1
                item_id = id_band + seq
                sk = sort_key_for(item_id, cfg.sort_modulus)
                rows.append((item_id, sk, f"{phase_name}-write-{item_id}-payload"))
                inserted_ids.append(item_id)
            written = insert_item_batch(engine, rows)
            insert_batches += 1
            inserted_rows += written

            if cycle % 5 == 0:
                targets: list[int] = []
                while len(targets) < 3 and plan_index < len(delete_plan):
                    targets.append(delete_plan[plan_index])
                    plan_index += 1
                if not targets and inserted_ids:
                    # Plan exhausted: delete a few of the rows this writer
                    # itself inserted (always present in this generation).
                    base = max(0, len(inserted_ids) - 40)
                    targets = [inserted_ids[base + (cycle * 2 + j) % max(1, len(inserted_ids) - base)]
                               for j in range(2)]
                if targets:
                    removed = delete_ids(engine, targets)
                    delete_calls += 1
                    deleted_rows += removed
        except Exception as exc:  # noqa: BLE001 - record and keep the workload alive
            errors.append(f"{type(exc).__name__}: {exc}")
            _emit(log, f"[writer:{phase_name}] cycle {cycle} error: {errors[-1]}")
        time.sleep(0.12)

    count = table_count(engine)
    engine.dispose()
    report = {
        "phase": phase_name,
        "generation": generation,
        "duration_s": duration_s,
        "cycles": cycle,
        "insert_batches": insert_batches,
        "inserted_rows": inserted_rows,
        "delete_calls": delete_calls,
        "deleted_rows": deleted_rows,
        "table_count_at_end": count,
        "error_count": len(errors),
        "errors": errors[-5:],
    }
    _write_json(cfg.runtime_dir / f"writer_{phase_name}.json", report)
    _emit(
        log,
        f"[writer:{phase_name}] done inserts={inserted_rows} deletes={deleted_rows} "
        f"count={count} errors={len(errors)}",
    )
    return report


def run_writer_cutover(cfg: LabConfig, log: LogFn = print) -> dict[str, Any]:
    cfg.ensure_dirs()
    started = time.monotonic()
    _emit(log, f"[writer] runtime={cfg.runtime_dir} experiment={cfg.experiment}")

    old_engine = create_engine(cfg.url("old"), future=True)
    new_engine = create_engine(cfg.url("new"), future=True)
    ensure_schema(old_engine)
    ensure_schema(new_engine)
    seed_count = seed_items(old_engine, cfg.seed_rows, cfg.sort_modulus)
    old_engine.dispose()
    new_engine.dispose()
    boot = {"seed_rows": seed_count, "seed_sort_modulus": cfg.sort_modulus, "ts": time.time()}
    _write_json(cfg.flag("boot.json"), boot)
    cfg.flag("boot.flag").write_text(json.dumps(boot), encoding="utf-8")
    _emit(log, f"[writer] OLD seeded {seed_count} rows with sort modulus {cfg.sort_modulus}")

    old_plan = _old_delete_plan(cfg)
    old_phase = _mutation_phase(
        cfg,
        generation="old",
        duration_s=cfg.old_phase_seconds,
        id_band=cfg.old_band,
        delete_plan=old_plan,
        log=log,
        phase_name="old",
    )

    _emit(log, "[writer] cutover barrier: consistent copy OLD -> NEW")
    migration = consistent_copy_old_to_new(cfg)
    migration["ts"] = time.time()
    _write_json(cfg.flag("migration.json"), migration)
    cfg.flag("cutover.flag").write_text(json.dumps(migration), encoding="utf-8")
    _emit(
        log,
        f"[writer] migration copied={migration['copied_rows']} "
        f"old_count={migration['old_count']} new_count={migration['new_count']} "
        f"fp_match={migration['old_fingerprint'] == migration['new_fingerprint']}",
    )

    new_plan = _new_delete_plan(cfg)
    new_phase = _mutation_phase(
        cfg,
        generation="new",
        duration_s=cfg.new_phase_seconds,
        id_band=cfg.new_band,
        delete_plan=new_plan,
        log=log,
        phase_name="new",
    )

    ok = (
        seed_count == cfg.seed_rows
        and old_phase["error_count"] == 0
        and new_phase["error_count"] == 0
        and new_phase["inserted_rows"] >= 500
        and migration["old_fingerprint"] == migration["new_fingerprint"]
        and migration["copied_rows"] == migration["new_count"]
    )
    report = {
        "ok": ok,
        "elapsed_s": round(time.monotonic() - started, 2),
        "boot": boot,
        "old_phase": old_phase,
        "migration": migration,
        "new_phase": new_phase,
        "post_cutover_writes_succeeded": new_phase["error_count"] == 0
        and new_phase["inserted_rows"] >= 500,
    }
    _write_json(cfg.runtime_dir / "writer_report.json", report)
    _emit(log, f"[writer] CUTOVER_WRITER_REPORT ok={ok} {json.dumps({k: report[k] for k in ('elapsed_s','post_cutover_writes_succeeded')})}")
    return report
