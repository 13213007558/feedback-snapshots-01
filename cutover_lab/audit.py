"""Compare exported artifacts against the canonical pinned view sequence.

The oracle is an independent ordered read through the *same* exported
snapshot, so row-by-row equality proves the delivered stream is exactly the
deterministic view: no duplicate id, no missing id, no ordering drift.
Comparison is streaming (constant memory) and additionally hashes the
canonical ``sort_key\\tid\\n`` lines on both sides.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from sqlalchemy import create_engine, text

from .config import LabConfig
from .tokens import ViewBinding


def iter_jsonl(paths: list[Path]) -> Iterable[dict[str, Any]]:
    for path in paths:
        with Path(path).open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    yield json.loads(line)


def oracle_sequence(
    cfg: LabConfig, binding: ViewBinding, *, resume_after: tuple[int, int] | None = None
) -> Iterable[dict[str, int]]:
    """Stream the canonical ordered keys of a pinned view (or suffix)."""
    engine = create_engine(cfg.url(binding.generation), future=True)
    conn = engine.connect().execution_options(isolation_level="REPEATABLE READ")
    try:
        if binding.snapshot_id:
            binding.validate_snapshot_ref()
            conn.execute(text(f"SET TRANSACTION SNAPSHOT '{binding.snapshot_id}'"))
        if resume_after is not None:
            sql = (
                "select id, sort_key from export_items "
                "where (sort_key, id) > (:sk, :id) "
                "order by sort_key asc, id asc"
            )
            params = {"sk": resume_after[0], "id": resume_after[1]}
        else:
            sql = "select id, sort_key from export_items order by sort_key asc, id asc"
            params = {}
        result = conn.execute(text(sql).execution_options(stream_results=True), params).yield_per(512)
        for row in result:
            yield {"id": int(row[0]), "sort_key": int(row[1])}
        result.close()
    finally:
        conn.close()
        engine.dispose()


def audit_artifacts(
    cfg: LabConfig,
    binding: ViewBinding,
    artifact_paths: list[Path],
    *,
    resume_after: tuple[int, int] | None = None,
    label: str = "",
) -> dict[str, Any]:
    oracle_iter = oracle_sequence(cfg, binding, resume_after=resume_after)
    artifact_iter = iter_jsonl(artifact_paths)

    oracle_hash = hashlib.sha256()
    artifact_hash = hashlib.sha256()
    oracle_count = 0
    artifact_count = 0
    mismatches: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    duplicate_ids: list[int] = []
    order_regressions: list[dict[str, Any]] = []
    previous_key: tuple[int, int] | None = None

    for index, (expected, actual) in enumerate(zip(oracle_iter, artifact_iter)):
        oracle_count += 1
        oracle_hash.update(f"{expected['sort_key']}\t{expected['id']}\n".encode())
        artifact_count += 1
        artifact_hash.update(f"{actual['sort_key']}\t{actual['id']}\n".encode())
        actual_key = (int(actual["sort_key"]), int(actual["id"]))
        item_id = int(actual["id"])
        if item_id in seen_ids:
            duplicate_ids.append(item_id)
        seen_ids.add(item_id)
        if previous_key is not None and actual_key <= previous_key:
            order_regressions.append({"index": index, "key": actual_key, "prev": previous_key})
        previous_key = actual_key
        if expected["id"] != item_id or expected["sort_key"] != actual["sort_key"]:
            if len(mismatches) < 10:
                mismatches.append(
                    {
                        "index": index,
                        "expected": [expected["sort_key"], expected["id"]],
                        "actual": [actual["sort_key"], item_id],
                    }
                )

    # Drain remaining sides to detect length gaps.
    extra_oracle = sum(1 for _ in oracle_iter)
    extra_artifact = sum(1 for _ in artifact_iter)

    ok = (
        not mismatches
        and not duplicate_ids
        and not order_regressions
        and extra_oracle == 0
        and extra_artifact == 0
        and oracle_count == artifact_count
        and oracle_hash.hexdigest() == artifact_hash.hexdigest()
    )
    return {
        "label": label,
        "ok": ok,
        "view_id": binding.view_id,
        "generation": binding.generation,
        "snapshot_id": binding.snapshot_id,
        "oracle_rows": oracle_count + extra_oracle,
        "artifact_rows": artifact_count + extra_artifact,
        "pairwise_compared": min(oracle_count, artifact_count),
        "duplicate_ids": duplicate_ids[:20],
        "duplicate_count": len(duplicate_ids),
        "order_regressions": order_regressions[:10],
        "mismatches": mismatches,
        "extra_oracle_rows": extra_oracle,
        "extra_artifact_rows": extra_artifact,
        "oracle_sha256": oracle_hash.hexdigest(),
        "artifact_sha256": artifact_hash.hexdigest(),
        "resume_after": list(resume_after) if resume_after else None,
    }
