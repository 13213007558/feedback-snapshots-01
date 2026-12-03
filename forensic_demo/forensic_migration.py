#!/usr/bin/env python3
"""SQLite 重建迁移 + 可选取证收据演示。

场景:运营撤下两列(score INT, tmp_flag),把 legacy_code 改名为 score
(重用刚撤下的历史列名),并新增带默认值的 review_state 列。
同一张小表跑两次:run1 正常提交;run2 在复制之后因预设条件中止。
每次运行写独立收据文件,未提交的重建不会替换对旧表的结论。
"""
import hashlib
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).parent
RECEIPTS = BASE / "receipts"

DDL_OLD = """CREATE TABLE ops_metrics (
    id INTEGER PRIMARY KEY,
    note TEXT,
    score INTEGER,      -- 将被撤下;列名随后被重用
    tmp_flag TEXT,      -- 将被撤下
    legacy_code TEXT    -- 将改名为 score
)"""

SEED = [
    (1, "alpha", 10, "x", "A-1"),
    (2, "beta", 20, "y", "B-2"),
    (3, "gamma", 30, "z", "C-3"),
]

# 新表每个列的来源声明:retained(保留)/ renamed(改名)/ default(新列默认值)
COLUMN_MAP = {
    "id":           {"origin": "retained", "from": "id"},
    "note":         {"origin": "retained", "from": "note"},
    "score":        {"origin": "renamed",  "from": "legacy_code"},
    "review_state": {"origin": "default",  "default": "pending"},
}

DDL_NEW = """CREATE TABLE ops_metrics_new (
    id INTEGER PRIMARY KEY,
    note TEXT,
    score TEXT,
    review_state TEXT NOT NULL DEFAULT 'pending'
)"""

COPY_SQL = "INSERT INTO ops_metrics_new (id, note, score) SELECT id, note, legacy_code FROM ops_metrics"


class PlannedAbort(Exception):
    """预设中止条件:复制完成后、替换旧表之前停止。"""


def schema_fingerprint(conn, table):
    cols = conn.execute(f"PRAGMA table_info({table})").fetchall()
    if not cols:
        return None
    text = ";".join(f"{c[1]}:{c[2]}:pk={c[5]}:dflt={c[4]}" for c in cols)
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def table_rows(conn, table):
    return conn.execute(f"SELECT * FROM {table} ORDER BY id").fetchall()


def value_provenance(conn, table, column_map, schema_version):
    """为成品表里每个普通(非主键)值标注来源。"""
    pk_cols = {c[1] for c in conn.execute(f"PRAGMA table_info({table})") if c[5]}
    out = []
    for row in conn.execute(f"SELECT * FROM {table} ORDER BY id"):
        names = [d[0] for d in conn.execute(f"SELECT * FROM {table} LIMIT 0").description]
        record = dict(zip(names, row))
        key = {c: record[c] for c in sorted(pk_cols)}
        values = {}
        for col, val in record.items():
            if col in pk_cols:
                continue
            spec = column_map[col]
            if spec["origin"] == "retained":
                src = f"retained:{schema_version}.{col}"
            elif spec["origin"] == "renamed":
                src = f"renamed:{schema_version}.{spec['from']} -> {col}"
            else:
                src = f"default:{spec['default']!r} (new column)"
            values[col] = {"value": val, "origin": src}
        out.append({"key": key, "values": values})
    return out


def write_receipt(receipt):
    RECEIPTS.mkdir(exist_ok=True)
    path = RECEIPTS / f"ops_metrics.{receipt['run_id']}.json"
    path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False))
    return path


def seed_db(db_path):
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(db_path)
    conn.execute(DDL_OLD)
    conn.executemany("INSERT INTO ops_metrics VALUES (?,?,?,?,?)", SEED)
    conn.commit()
    return conn


def baseline_receipt(conn, run_id):
    """迁移前对旧表立结论:每个普通值都来自旧表自身。"""
    old_map = {c[1]: {"origin": "retained", "from": c[1]}
               for c in conn.execute("PRAGMA table_info(ops_metrics)")}
    receipt = {
        "run_id": run_id,
        "kind": "baseline",
        "table": "ops_metrics",
        "schema_fingerprint": schema_fingerprint(conn, "ops_metrics"),
        "committed": True,
        "supersedes": None,
        "note": "旧表基线结论;后续任何未提交的重建都不得替换本收据。",
        "rows": value_provenance(conn, "ops_metrics", old_map, "ops_metrics@baseline"),
    }
    return write_receipt(receipt)


def migrate(db_path, run_id, abort_after_copy=False, receipt=True):
    conn = sqlite3.connect(db_path)
    old_fp = schema_fingerprint(conn, "ops_metrics")
    rec = {
        "run_id": run_id,
        "kind": "migration",
        "table": "ops_metrics",
        "time": datetime.now(timezone.utc).isoformat(),
        "old_schema_fingerprint": old_fp,
        "column_map": COLUMN_MAP,
        "phases": [],
        "committed": False,
        "supersedes": None,
    }
    staged = None
    try:
        conn.execute("BEGIN")
        conn.execute(DDL_NEW)
        rec["phases"].append("shadow table ops_metrics_new created")
        conn.execute(COPY_SQL)
        rec["phases"].append(f"copied {conn.execute('SELECT COUNT(*) FROM ops_metrics_new').fetchone()[0]} rows")
        staged = value_provenance(conn, "ops_metrics_new", COLUMN_MAP,
                                  f"ops_metrics@{old_fp}")
        if abort_after_copy:
            raise PlannedAbort("pre-set condition: stop after copy, before drop/rename")
        conn.execute("DROP TABLE ops_metrics")
        conn.execute("ALTER TABLE ops_metrics_new RENAME TO ops_metrics")
        conn.commit()
        rec["committed"] = True
        rec["phases"].append("dropped old table, renamed shadow, COMMIT")
        rec["new_schema_fingerprint"] = schema_fingerprint(conn, "ops_metrics")
        rec["supersedes"] = f"ops_metrics@{old_fp}"
        rec["rows"] = staged
    except PlannedAbort as exc:
        conn.rollback()
        rec["abort_reason"] = str(exc)
        rec["phases"].append("ROLLBACK: shadow table discarded, old table untouched")
        rec["staged_but_uncommitted"] = staged
        rec["note"] = ("本次重建未提交:以上 staged 值不构成成品,"
                       f"对 ops_metrics@{old_fp} 的结论仍以基线收据为准。")
    finally:
        conn.close()
    return write_receipt(rec) if receipt else None


def show(conn, label):
    cols = conn.execute("PRAGMA table_info(ops_metrics)").fetchall()
    print(f"  [{label}] schema: " + ", ".join(f"{c[1]} {c[2]}" for c in cols))
    for row in table_rows(conn, "ops_metrics"):
        print(f"  [{label}] row: {row}")
    shadow = conn.execute(
        "SELECT name FROM sqlite_master WHERE name='ops_metrics_new'").fetchone()
    print(f"  [{label}] shadow table present: {bool(shadow)}")


def main():
    # run0: 基线(旧表结论)
    db1 = BASE / "demo_commit.db"
    conn = seed_db(db1)
    p0 = baseline_receipt(conn, "run0-baseline")
    print("== run0: baseline (old table) ==")
    show(conn, "run0")
    conn.close()

    # run1: 正常提交
    print("\n== run1: migration, commit ==")
    p1 = migrate(db1, "run1-commit")
    conn = sqlite3.connect(db1)
    show(conn, "run1")
    conn.close()

    # run2: 全新同样的旧表,复制后按预设条件中止
    db2 = BASE / "demo_abort.db"
    conn = seed_db(db2)
    baseline_receipt(conn, "run2-baseline")
    conn.close()
    print("\n== run2: migration, abort after copy ==")
    p2 = migrate(db2, "run2-abort", abort_after_copy=True)
    conn = sqlite3.connect(db2)
    show(conn, "run2")
    conn.close()

    print("\n== receipts ==")
    for p in sorted(RECEIPTS.glob("*.json")):
        r = json.loads(p.read_text())
        print(f"  {p.name}: kind={r['kind']} committed={r['committed']} "
              f"supersedes={r.get('supersedes')}")
    print(f"\nreceipt files: {p0.name}, {p1.name}, {p2.name}")


if __name__ == "__main__":
    sys.exit(main())
