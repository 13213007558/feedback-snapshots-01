"""Build the legacy sqlite-utils-managed content table used by the drill."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import sqlite_utils


SEED_ROWS: list[dict[str, Any]] = [
    {
        "id": 1,
        "title": "FTS5 迁移指南：索引与触发器切换",
        "body": "使用 sqlite-utils 管理内容表，重建全文索引并同步替换历史触发器，保证切换期间原搜索入口可用。",
        "tags": "fts5 migration sqlite-utils 演练",
        "legacy_keywords": "oldkeyword alpha 历史索引词",
    },
    {
        "id": 2,
        "title": "Search Safety BlueGreen",
        "body": "Blue-green cutover keeps the original search entry available while the new index is rebuilt.",
        "tags": "search safety cutover",
        "legacy_keywords": "oldkeyword beta 旧版关键词",
    },
    {
        "id": 3,
        "title": "列授权清单与核对",
        "body": "只有获准的列 title、body、tags 可以进入 FTS 索引；未授权的 legacy_keywords 必须退出索引。",
        "tags": "governance columns authorization",
        "legacy_keywords": "legacygamma 内部备注",
    },
    {
        "id": 4,
        "title": "Trigger Scope Audit",
        "body": "Insert update delete triggers must reference exactly the approved columns and nothing else.",
        "tags": "triggers audit scope",
        "legacy_keywords": "legacydelta 触发器旧列",
    },
    {
        "id": 5,
        "title": "失败演练与回滚",
        "body": "在重建完成、触发器尚未全注册时注入 DDL 失败，旧索引仍可搜索；原子切换事务可回滚。",
        "tags": "rollback drill resilience",
        "legacy_keywords": "legacyepsilon 演练旧词",
    },
    {
        "id": 6,
        "title": "办公通知",
        "body": "周五下午茶与工位整理通知，officemarker 仅用于删除核对。",
        "tags": "office notice",
        "legacy_keywords": "legacyzeta 办公旧词",
    },
]


def remove_database_files(db_path: str | Path) -> None:
    path = Path(db_path)
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            Path(str(path) + suffix).unlink()
        except FileNotFoundError:
            pass


def build_legacy_database(db_path: str | Path, manifest: dict[str, Any]) -> dict[str, Any]:
    """Create the pre-migration state exactly as sqlite-utils would manage it.

    The legacy FTS indexes ``legacy_columns`` (title, body, legacy_keywords) and
    sqlite-utils' own ``_ai/_ad/_au`` triggers keep it synchronized.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    remove_database_files(path)

    database = sqlite_utils.Database(str(path))
    table = database[manifest["table"]]
    table.create(
        {
            manifest["primary_key"]: int,
            "title": str,
            "body": str,
            "tags": str,
            "legacy_keywords": str,
        },
        pk=manifest["primary_key"],
    )
    table.insert_all(SEED_ROWS)
    table.enable_fts(
        manifest["legacy_columns"],
        fts_version=manifest["fts_version"],
        create_triggers=True,
        tokenize=manifest["tokenize"],
    )
    database.conn.commit()
    database.close()
    return {
        "db_path": str(path.resolve()),
        "seed_rows": len(SEED_ROWS),
        "legacy_fts_columns": manifest["legacy_columns"],
        "tokenize": manifest["tokenize"],
        "managed_by": f"sqlite-utils {sqlite_utils.__file__}",
    }
