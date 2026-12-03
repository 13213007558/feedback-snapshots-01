#!/usr/bin/env python3
"""End-to-end drill for schema-bound migration rehearsal and sign-off.

Two short SQL migrations (``migrations/001_add_priority.sql`` and
``migrations/002_add_assignee.sql``) drive two independent scenarios under
``demo_signoff/evidence/``:

* ``scenario-drift`` - rehearse -> sign-off v1 -> another source normally
  alters the table -> the executor is blocked and the original sign-off gets
  an explicit DRIFTED_REQUIRES_REVIEW disposition -> re-rehearse against the
  new schema -> sign-off v2 (linking/replacing v1) -> execute -> reconcile.
* ``scenario-recovery`` - rehearse -> sign-off -> attempt 1 fails while
  applying step 002 (fault drill after its SQL, transaction rolls back) ->
  read back the committed prefix (step 001 effective, step 002 pending) ->
  resume with the same original plan and sign-off -> only step 002 runs ->
  reconcile proves the preserved plan still matches the final schema.

The script writes ``evidence/verification.json`` and
``evidence/RECONCILIATION.md`` and exits non-zero if any acceptance check
fails.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEMO_DIR.parent
sys.path.insert(0, str(REPO_ROOT))

from sqlite_utils import Database  # noqa: E402
from sqlite_utils import migration_signoff as ms  # noqa: E402

SCRIPTS_DIR = DEMO_DIR / "migrations"
EXTERNAL_SQL = DEMO_DIR / "external-adjustment.sql"
EVIDENCE_DIR = DEMO_DIR / "evidence"

EXPECTED_ORDER = ["001_add_priority", "002_add_assignee"]

REQUIREMENT_ROWS = [
    (
        "先预演再交签收",
        "预演在目标库副本上按序跑两项脚本，产出不可变计划",
        "`scenario-*/records/plan.json`、`schema/plan/00-target-baseline.sql`、"
        "`schema/plan/01-rehearsal-expected.sql`、`rehearsal/plan/rehearsed.db`",
    ),
    (
        "审批绑定当时模式与实际脚本顺序",
        "签收记录内嵌业务 schema 指纹 + 有序脚本清单（文件名/顺序/sha256）及整单摘要",
        "`scenario-*/records/signoff-v*.json`",
    ),
    (
        "部分成功后确认哪些步骤生效",
        "仓库 `_sqlite_migrations` 台账按步提交，JSONL 迁移日志逐事件记录，schema 检查点快照",
        "`records/ledger/ledger-after-attempt-1.json`、"
        "`records/status-after-attempt-1.json`、"
        "`records/schema/98-after-attempt-1-partial.sql`、"
        "`records/logs/migration-log.jsonl`",
    ),
    (
        "旧批准遇其他来源改表要求复核",
        "执行前比对“签收基线（或基线+已提交前缀）”与实际 schema，漂移即阻断并写处置记录",
        "`scenario-drift/records/dispositions/*.json`、"
        "`schema/disposition-*.diff`、`logs/cli-03-execute-v1-blocked.log`",
    ),
    (
        "预演后表被别人正常调整，原签收有明确处置",
        "处置判定 `DRIFTED_REQUIRES_REVIEW` / 旧签收失效；复核重签 v2 并闭环处置",
        "`scenario-drift/records/signoff-v1.json`（保留）、`signoff-v2.json`"
        "（`replaces_signoff_id`）、处置记录 `resolution`",
    ),
    (
        "中途失败后只重试未完成部分并保留最初计划",
        "每步事务+台账原子提交；续跑读回前缀并做前缀重放校验，仅执行 pending 的 002；"
        "`plan.json` 字节哈希不变",
        "`scenario-recovery/records/logs/cli-03-attempt-1-failed.log`、"
        "`cli-05-attempt-2-resume.log`、`plan.json`、`status-final.json`、"
        "`reconciliation.json`",
    ),
    (
        "保留最初计划、实际表结构、迁移日志供对账",
        "计划/签收/处置/日志/快照/台账全部落盘，`reconcile_scenario` 交叉校验",
        "两个场景各自的 `records/reconciliation.json` 与本文件、`verification.json`",
    ),
]

BASE_SCHEMA_SQL = """CREATE TABLE work_orders (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);"""

SEED_ROWS = [
    ("登录页偶发 500", "open", "2026-12-01T09:15:00+00:00"),
    ("导出报表超时", "in_progress", "2026-12-02T14:40:00+00:00"),
    ("工单列表筛选失效", "done", "2026-12-03T08:05:00+00:00"),
]


class ScenarioReport:
    def __init__(self, key: str, title: str):
        self.key = key
        self.title = title
        self.checks: list[dict[str, Any]] = []
        self.timeline: list[dict[str, str]] = []
        self.data: dict[str, Any] = {}

    def check(self, check_id: str, description: str, ok: bool,
              evidence: str = "") -> bool:
        self.checks.append(
            {
                "id": f"{self.key}:{check_id}",
                "description": description,
                "ok": bool(ok),
                "evidence": evidence,
            }
        )
        marker = "PASS" if ok else "FAIL"
        print(f"  [{marker}] {check_id} - {description}" + (f" ({evidence})" if evidence and not ok else ""))
        return bool(ok)

    def note(self, message: str) -> None:
        entry = {"ts": ms._now_iso(), "message": message}
        self.timeline.append(entry)
        print(f"  ... {message}")


def run_cli(report: ScenarioReport, args: list[str], log_path: Path,
            label: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "sqlite_utils.migration_signoff", *args]
    env = dict(os.environ)
    pythonpath = str(REPO_ROOT)
    if env.get("PYTHONPATH"):
        pythonpath = pythonpath + os.pathsep + env["PYTHONPATH"]
    env["PYTHONPATH"] = pythonpath
    proc = subprocess.run(
        command, cwd=str(REPO_ROOT), env=env, text=True, capture_output=True
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text(
        f"$ {' '.join(command)}\n[exit code] {proc.returncode}\n\n"
        f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}\n",
        encoding="utf-8",
    )
    report.note(f"CLI {label}: exit={proc.returncode} (log {log_path.relative_to(EVIDENCE_DIR)})")
    return proc


def bootstrap_database(db_path: Path, bootstrap_sql_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm"):
        stale = Path(str(db_path) + suffix)
        if stale.exists():
            stale.unlink()
    db = Database(str(db_path))
    try:
        db.executescript(BASE_SCHEMA_SQL)
        db.execute(
            "INSERT INTO work_orders (title, status, created_at) VALUES (?, ?, ?)",
            SEED_ROWS[0],
        )
        for row in SEED_ROWS[1:]:
            db.execute(
                "INSERT INTO work_orders (title, status, created_at) VALUES (?, ?, ?)",
                row,
            )
    finally:
        db.close()
    seed_sql = "\n".join(
        f"INSERT INTO work_orders (title, status, created_at) VALUES "
        f"('{title}', '{status}', '{created_at}');"
        for title, status, created_at in SEED_ROWS
    )
    bootstrap_sql_path.write_text(
        "-- 场景初始化：目标库初始模式（两项迁移执行前的“当时模式”）\n"
        + BASE_SCHEMA_SQL
        + "\n\n"
        + seed_sql
        + "\n",
        encoding="utf-8",
    )


def snapshot_scripts(records_dir: Path) -> list[dict[str, Any]]:
    snapshot_dir = records_dir / "scripts-snapshot"
    if snapshot_dir.exists():
        shutil.rmtree(snapshot_dir)
    shutil.copytree(SCRIPTS_DIR, snapshot_dir)
    manifest = ms.discover_scripts(snapshot_dir)
    ms.write_json(records_dir / "scripts-snapshot-manifest.json", manifest)
    return manifest


def apply_external_adjustment(db_path: Path, work_dir: Path,
                              report: ScenarioReport) -> dict[str, Any]:
    external_sql_path = work_dir / "external-adjustment.sql"
    shutil.copy2(EXTERNAL_SQL, external_sql_path)
    sql_text = external_sql_path.read_text(encoding="utf-8")
    sqlite3_binary = shutil.which("sqlite3")
    if sqlite3_binary:
        proc = subprocess.run(
            [sqlite3_binary, str(db_path)],
            input=sql_text,
            text=True,
            capture_output=True,
        )
        tool = f"sqlite3 CLI ({sqlite3_binary})"
        returncode = proc.returncode
        output = proc.stderr
        report.check(
            "external-change-applied",
            "外部来源用 sqlite3 CLI 正常执行改表脚本",
            returncode == 0,
            proc.stderr.strip() or "ALTER TABLE + CREATE INDEX applied",
        )
    else:
        connection = sqlite3.connect(str(db_path))
        try:
            connection.executescript(sql_text)
            connection.commit()
        finally:
            connection.close()
        tool = "python sqlite3 (sqlite3 CLI not found)"
        returncode = 0
        output = ""
        report.check("external-change-applied", "外部来源正常执行改表脚本", True, tool)
    record = {
        "record_type": "external_schema_change",
        "applied_at": ms._now_iso(),
        "source": "team-ingest-sync（接入团队工单同步服务，另一来源）",
        "actor": "ingest-bot@other-team",
        "tool": tool,
        "script_file": "work/external-adjustment.sql",
        "sql": sql_text,
        "returncode": returncode,
        "stderr": output,
        "note": "这是预演/签收之后由其他来源做出的正常表结构调整，不属于本次签收的两项迁移脚本。",
    }
    ms.write_json(work_dir / "external-change-record.json", record)
    return record


def load_json(path: Path) -> dict[str, Any]:
    return ms.load_json(path)


def scenario_drift() -> ScenarioReport:
    report = ScenarioReport(
        "scenario-drift",
        "场景一：预演签收后被其他来源正常改表 → 原签收明确处置 → 复核重签后执行",
    )
    scenario_dir = EVIDENCE_DIR / "scenario-drift"
    work_dir = scenario_dir / "work"
    records_dir = scenario_dir / "records"
    if scenario_dir.exists():
        shutil.rmtree(scenario_dir)
    work_dir.mkdir(parents=True)
    records_dir.mkdir(parents=True)

    db_path = work_dir / "app.db"
    report.note("初始化目标库 work/app.db（work_orders 基础表 + 3 行种子数据）")
    bootstrap_database(db_path, work_dir / "00-bootstrap.sql")
    snapshot_scripts(records_dir)
    report.check(
        "two-short-migrations",
        "签收绑定的脚本恰好是两项短迁移且顺序固定",
        [step["name"] for step in ms.discover_scripts(SCRIPTS_DIR)] == EXPECTED_ORDER,
        ", ".join(EXPECTED_ORDER),
    )

    report.note("维护员对目标库副本预演两项迁移，生成不可变的最初计划 plan.json")
    proc = run_cli(
        report,
        [
            "rehearse", "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--records", str(records_dir), "--by", "值班维护员 周衡",
            "--plan-name", "plan.json", "--label", "work-orders/app.db",
        ],
        records_dir / "logs" / "cli-01-rehearse-plan.log",
        "rehearse plan.json",
    )
    report.check("rehearse-rc0", "预演 CLI 成功", proc.returncode == 0, proc.stdout.strip()[:200])
    plan_v1 = load_json(records_dir / "plan.json")
    ms.verify_record_integrity(plan_v1, "plan_sha256", "plan")
    report.check(
        "original-plan-preserved",
        "最初的计划 plan.json 含脚本顺序/哈希、基线与预期模式指纹",
        plan_v1["record_type"] == ms.PLAN_RECORD_TYPE
        and [s["name"] for s in plan_v1["scripts"]] == EXPECTED_ORDER
        and bool(plan_v1["plan_sha256"]),
        plan_v1["plan_id"],
    )
    report.data["plan_v1_id"] = plan_v1["plan_id"]
    report.data["plan_v1_sha256"] = plan_v1["plan_sha256"]
    report.data["baseline_fingerprint"] = plan_v1["baseline_schema"]["fingerprint"]
    report.data["rehearsed_expected_fingerprint"] = plan_v1["rehearsal"]["expected_schema"]["fingerprint"]

    report.note("维护负责人签发签收记录 signoff-v1.json，绑定当时模式指纹与实际脚本顺序/哈希")
    proc = run_cli(
        report,
        [
            "approve", "--plan", str(records_dir / "plan.json"),
            "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--approver", "维护负责人 林岚（签收 v1）",
        ],
        records_dir / "logs" / "cli-02-approve-v1.log",
        "approve signoff-v1",
    )
    report.check("approve-v1-rc0", "v1 签收 CLI 成功", proc.returncode == 0, proc.stdout.strip()[:200])
    signoff_v1 = load_json(records_dir / "signoff-v1.json")
    ms.verify_record_integrity(signoff_v1, "signoff_sha256", "sign-off")
    report.check(
        "signoff-binds-schema-and-order",
        "v1 签收绑定审批时模式指纹、脚本顺序与每个脚本 sha256",
        signoff_v1["approval_binding"]["schema_fingerprint"]
        == plan_v1["baseline_schema"]["fingerprint"]
        and signoff_v1["approval_binding"]["script_order"] == EXPECTED_ORDER
        and len(signoff_v1["approval_binding"]["scripts"]) == 2,
        signoff_v1["signoff_id"],
    )
    report.data["signoff_v1_id"] = signoff_v1["signoff_id"]
    report.data["signoff_v1_sha256"] = signoff_v1["signoff_sha256"]

    report.note("签收后，外部接入团队用 sqlite3 CLI 对 work_orders 做一次正常加列改表")
    external = apply_external_adjustment(db_path, work_dir, report)
    db = Database(str(db_path))
    try:
        schema_after_external = db.schema
        external_fp = ms.fingerprint_schema(db)["sha256"]
        ledger_before_block = ms.ledger_rows(db)
    finally:
        db.close()
    report.check(
        "external-drift-visible",
        "外部调整后实际模式指纹变化且包含 source 列/索引",
        "source" in schema_after_external
        and "idx_work_orders_source" in schema_after_external
        and external_fp != signoff_v1["approval_binding"]["schema_fingerprint"],
        external_fp[:12],
    )
    report.data["external_change_record"] = "work/external-change-record.json"
    report.data["external_fingerprint"] = external_fp

    report.note("执行者持旧签收 v1 执行：预检发现模式漂移，必须阻断并给原签收明确处置")
    proc = run_cli(
        report,
        [
            "execute", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--plan", str(records_dir / "plan.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
            "--executor", "执行者 陈默",
        ],
        records_dir / "logs" / "cli-03-execute-v1-blocked.log",
        "execute with stale signoff-v1",
    )
    report.check(
        "stale-signoff-blocked-exit2",
        "旧批准执行被阻断，CLI 退出码 2 且报 SCHEMA_DRIFT_REQUIRES_REVIEW",
        proc.returncode == ms.EXIT_DRIFT_BLOCKED
        and "SCHEMA_DRIFT_REQUIRES_REVIEW" in proc.stderr,
        f"exit={proc.returncode}",
    )

    dispositions = sorted((records_dir / "dispositions").glob("*.json"))
    report.check("disposition-record-written", "已为原签收写出 disposition 处置记录", len(dispositions) == 1,
                 dispositions[0].name if dispositions else "missing")
    disposition = load_json(dispositions[0]) if dispositions else {}
    diff_file_exists = bool(
        disposition
        and (records_dir / disposition.get("schema_diff_file", "")).exists()
    )
    report.check(
        "old-signoff-explicit-disposition",
        "原签收处置明确为 DRIFTED_REQUIRES_REVIEW / 旧签收失效并阻断执行，且附 schema diff",
        bool(
            disposition
            and disposition.get("signoff_id") == signoff_v1["signoff_id"]
            and disposition.get("verdict") == "DRIFTED_REQUIRES_REVIEW"
            and disposition.get("disposition")
            == "OLD_SIGNOFF_INVALIDATED_EXECUTION_BLOCKED"
            and diff_file_exists
        ),
        disposition.get("disposition_id", ""),
    )
    report.data["disposition_v1_file"] = str(
        dispositions[0].relative_to(EVIDENCE_DIR) if dispositions else ""
    )
    report.data["disposition_v1_id"] = disposition.get("disposition_id")

    db = Database(str(db_path))
    try:
        schema_blocked = db.schema
        ledger_after_block = ms.ledger_rows(db)
    finally:
        db.close()
    report.check(
        "blocked-run-left-db-untouched",
        "阻断发生在任何迁移之前：目标库无迁移台账行、两项迁移列均未生效",
        ledger_after_block == []
        and "priority" not in schema_blocked and "assignee" not in schema_blocked
        and "source" in schema_blocked,
        f"ledger_rows={len(ledger_after_block)}",
    )

    report.note("复核人针对被外部调整后的当前模式重新预演，生成 plan-rereview.json（原始 plan.json 保留不动）")
    proc = run_cli(
        report,
        [
            "rehearse", "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--records", str(records_dir),
            "--by", "值班维护员 周衡（漂移复核后重新预演）",
            "--plan-name", "plan-rereview.json", "--label", "work-orders/app.db",
        ],
        records_dir / "logs" / "cli-04-rehearse-rereview.log",
        "rehearse plan-rereview",
    )
    report.check("rerehearse-rc0", "复核后重新预演成功", proc.returncode == 0, proc.stdout.strip()[:200])
    plan_v2 = load_json(records_dir / "plan-rereview.json")
    ms.verify_record_integrity(plan_v2, "plan_sha256", "re-review plan")
    db = Database(str(db_path))
    try:
        current_fp = ms.fingerprint_schema(db)["sha256"]
        rerehearsed_expected = plan_v2["rehearsal"]["expected_schema"]["fingerprint"]
        expected_ddl = (records_dir / plan_v2["rehearsal"]["expected_schema"]["ddl_file"]).read_text(encoding="utf-8")
    finally:
        db.close()
    report.check(
        "rereview-baseline-includes-external-change",
        "新计划基线承认外部正常调整，且预演预期模式同时包含外部列与两项迁移结果",
        plan_v2["baseline_schema"]["fingerprint"] == current_fp
        and "source" in (records_dir / plan_v2["baseline_schema"]["ddl_file"]).read_text(encoding="utf-8")
        and all(token in expected_ddl for token in ("priority", "assignee", "idx_work_orders_status", "idx_work_orders_source")),
        plan_v2["plan_id"],
    )
    report.data["plan_v2_id"] = plan_v2["plan_id"]
    report.data["plan_v2_sha256"] = plan_v2["plan_sha256"]

    report.note("复核后签发 signoff-v2，并声明取代 v1；随后闭环 v1 的处置记录")
    proc = run_cli(
        report,
        [
            "approve", "--plan", str(records_dir / "plan-rereview.json"),
            "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--signoff", str(records_dir / "signoff-v2.json"),
            "--approver", "维护负责人 林岚（复核签收 v2）",
            "--replaces", str(records_dir / "signoff-v1.json"),
        ],
        records_dir / "logs" / "cli-05-approve-v2.log",
        "approve signoff-v2",
    )
    report.check("approve-v2-rc0", "v2 复核签收成功", proc.returncode == 0, proc.stdout.strip()[:200])
    signoff_v2 = load_json(records_dir / "signoff-v2.json")
    ms.verify_record_integrity(signoff_v2, "signoff_sha256", "sign-off v2")
    report.check(
        "v2-replaces-v1-link",
        "signoff-v2 显式链接并取代旧签收 v1",
        signoff_v2.get("replaces_signoff_id") == signoff_v1["signoff_id"],
        signoff_v2["signoff_id"],
    )
    resolved = ms.resolve_disposition(
        dispositions[0],
        new_signoff_id=signoff_v2["signoff_id"],
        note="外部正常改表已纳入复核基线；重新预演并签发 signoff-v2 后执行成功，原 v1 签收处置闭环为被取代。",
    )
    report.check(
        "disposition-closed-by-v2",
        "原签收处置记录被 v2 闭环（resolution 指向新签收）",
        bool(resolved.get("resolution", {}).get("resolved_by_signoff_id")),
    )
    report.data["signoff_v2_id"] = signoff_v2["signoff_id"]

    report.note("执行者持复核后的 signoff-v2 执行两项迁移")
    proc = run_cli(
        report,
        [
            "execute", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v2.json"),
            "--plan", str(records_dir / "plan-rereview.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
            "--executor", "执行者 陈默",
        ],
        records_dir / "logs" / "cli-06-execute-v2-success.log",
        "execute signoff-v2",
    )
    report.check("execute-v2-rc0", "v2 执行退出码 0", proc.returncode == 0, proc.stderr.strip()[:200])
    outcome_v2 = json.loads(proc.stdout)
    report.check(
        "v2-both-steps-applied",
        "两项迁移按脚本顺序全部生效",
        outcome_v2["ok"] is True and outcome_v2["committed"] == EXPECTED_ORDER,
        str(outcome_v2.get("committed")),
    )

    proc = run_cli(
        report,
        [
            "status", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v2.json"),
            "--plan", str(records_dir / "plan-rereview.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
        ],
        records_dir / "logs" / "cli-07-status-final.log",
        "status final drift scenario",
    )
    status_final = json.loads(proc.stdout)
    ms.write_json(records_dir / "status-final.json", status_final)
    report.check(
        "drift-final-reconciles-to-rerehearsal",
        "最终实际模式指纹与重新预演的预期一致，且无漂移",
        status_final["all_applied"] is True
        and status_final["drift"] is False
        and status_final["current_schema_fingerprint"]
        == plan_v2["rehearsal"]["expected_schema"]["fingerprint"],
        status_final["current_schema_fingerprint"][:12],
    )

    db = Database(str(db_path))
    try:
        ms.dump_schema(db, records_dir / "schema" / "99-final.sql")
        ms.dump_ledger(db, records_dir / "ledger" / "migrations-ledger.json")
        final_ddl = db.schema
    finally:
        db.close()
    report.check(
        "drift-final-schema-contains-all-changes",
        "最终表结构同时保留外部调整与两项迁移的成果",
        all(token in final_ddl for token in (
            "priority", "assignee", "source",
            "idx_work_orders_status", "idx_work_orders_source",
        )),
    )

    reconciliation = ms.reconcile_scenario(
        records_dir=records_dir,
        plan_path=records_dir / "plan-rereview.json",
        signoff_path=records_dir / "signoff-v2.json",
        db_path=db_path,
        scripts_dir=SCRIPTS_DIR,
        expect_disposition_signoff_id=signoff_v1["signoff_id"],
        resolved_disposition_id=disposition["disposition_id"],
    )
    for check in reconciliation["checks"]:
        report.check(f"reconcile-{check['id']}", f"对账 {check['id']}", check["ok"], check["detail"][:160])
    report.data["reconciliation_overall_ok"] = reconciliation["overall_ok"]
    return report


def scenario_recovery() -> ScenarioReport:
    report = ScenarioReport(
        "scenario-recovery",
        "场景二：第二项迁移中途失败 → 读回已生效步骤 → 用原计划/原签收续跑完成",
    )
    scenario_dir = EVIDENCE_DIR / "scenario-recovery"
    work_dir = scenario_dir / "work"
    records_dir = scenario_dir / "records"
    if scenario_dir.exists():
        shutil.rmtree(scenario_dir)
    work_dir.mkdir(parents=True)
    records_dir.mkdir(parents=True)

    db_path = work_dir / "app.db"
    report.note("初始化目标库 work/app.db（同一基础表与种子数据）")
    bootstrap_database(db_path, work_dir / "00-bootstrap.sql")
    snapshot_scripts(records_dir)

    report.note("预演两项短迁移，生成最初计划 plan.json（后续失败与续跑均不修改它）")
    proc = run_cli(
        report,
        [
            "rehearse", "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--records", str(records_dir), "--by", "值班维护员 周衡",
            "--plan-name", "plan.json", "--label", "work-orders/app.db",
        ],
        records_dir / "logs" / "cli-01-rehearse-plan.log",
        "rehearse plan.json",
    )
    report.check("rehearse-rc0", "预演 CLI 成功", proc.returncode == 0, proc.stdout.strip()[:200])
    plan = load_json(records_dir / "plan.json")
    ms.verify_record_integrity(plan, "plan_sha256", "plan")
    plan_bytes_before = ms.sha256_bytes((records_dir / "plan.json").read_bytes())
    report.data["plan_id"] = plan["plan_id"]
    report.data["plan_file_sha256_before_resume"] = plan_bytes_before

    report.note("签发 signoff-v1，绑定当时模式指纹与两项脚本的真实顺序和哈希")
    proc = run_cli(
        report,
        [
            "approve", "--plan", str(records_dir / "plan.json"),
            "--db", str(db_path), "--scripts", str(SCRIPTS_DIR),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--approver", "维护负责人 林岚（签收 v1）",
        ],
        records_dir / "logs" / "cli-02-approve.log",
        "approve signoff-v1",
    )
    report.check("approve-rc0", "签收 CLI 成功", proc.returncode == 0, proc.stdout.strip()[:200])
    signoff = load_json(records_dir / "signoff-v1.json")
    ms.verify_record_integrity(signoff, "signoff_sha256", "sign-off")
    report.data["signoff_id"] = signoff["signoff_id"]

    report.note("第一次执行：在第 2 项脚本 SQL 执行后注入故障（演练中途失败）；第 1 项已提交")
    proc = run_cli(
        report,
        [
            "execute", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--plan", str(records_dir / "plan.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
            "--executor", "执行者 陈默",
            "--fault-at", "002_add_assignee", "--fault-phase", "after_sql",
        ],
        records_dir / "logs" / "cli-03-attempt-1-failed.log",
        "attempt 1 with injected failure at step 002",
    )
    report.check("attempt1-exit1", "失败执行退出码 1（步骤失败而非漂移）",
                 proc.returncode == ms.EXIT_STEP_FAILED, f"exit={proc.returncode}")
    outcome_failed = json.loads(proc.stdout)
    report.check(
        "attempt1-step1-committed-step2-failed",
        "部分成功状态可确认：001 已生效入台账，002 失败并随事务回滚",
        outcome_failed["ok"] is False
        and outcome_failed["failed_step"] == "002_add_assignee"
        and outcome_failed["committed"] == ["001_add_priority"],
        f"committed={outcome_failed.get('committed')} failed={outcome_failed.get('failed_step')}",
    )
    shutil.copy2(
        records_dir / "ledger" / "migrations-ledger.json",
        records_dir / "ledger" / "ledger-after-attempt-1.json",
    )

    proc = run_cli(
        report,
        [
            "status", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--plan", str(records_dir / "plan.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
        ],
        records_dir / "logs" / "cli-04-status-after-failure.log",
        "status after partial failure",
    )
    status_partial = json.loads(proc.stdout)
    ms.write_json(records_dir / "status-after-attempt-1.json", status_partial)
    report.check(
        "partial-status-readback",
        "状态读回区分已提交与待审：applied=[001] pending=[002] 且无外部漂移",
        status_partial["applied_names"] == ["001_add_priority"]
        and status_partial["pending"] == ["002_add_assignee"]
        and status_partial["drift"] is False,
        f"applied={status_partial['applied_names']} pending={status_partial['pending']}",
    )

    db = Database(str(db_path))
    try:
        partial_ddl = db.schema
        ms.dump_schema(db, records_dir / "schema" / "98-after-attempt-1-partial.sql")
        partial_ledger = ms.ledger_rows(db)
    finally:
        db.close()
    report.check(
        "partial-schema-evidence",
        "实际表结构证明 001 的 priority 列已存在、002 的 assignee/索引不存在（回滚干净）",
        "priority" in partial_ddl and "assignee" not in partial_ddl
        and "idx_work_orders_status" not in partial_ddl
        and [row["name"] for row in partial_ledger] == ["001_add_priority"],
        "schema/98-after-attempt-1-partial.sql",
    )

    report.note("第二次执行（续跑）：同一计划、同一签收、无故障；预检按“基线+已提交前缀”核验后只跑未完成的 002")
    proc = run_cli(
        report,
        [
            "execute", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--plan", str(records_dir / "plan.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
            "--executor", "执行者 陈默（续跑）",
        ],
        records_dir / "logs" / "cli-05-attempt-2-resume.log",
        "attempt 2 resume",
    )
    report.check("resume-rc0", "续跑 CLI 成功", proc.returncode == 0, proc.stderr.strip()[:200])
    outcome_resume = json.loads(proc.stdout)
    report.check(
        "resume-only-pending-step",
        "续跑只执行实际未完成的 002；001 不重复执行",
        outcome_resume["ok"] is True
        and outcome_resume["applied_this_run"] == ["002_add_assignee"]
        and outcome_resume["committed"] == EXPECTED_ORDER,
        f"this_run={outcome_resume.get('applied_this_run')}",
    )

    proc = run_cli(
        report,
        [
            "status", "--db", str(db_path),
            "--signoff", str(records_dir / "signoff-v1.json"),
            "--plan", str(records_dir / "plan.json"),
            "--records", str(records_dir), "--scripts", str(SCRIPTS_DIR),
        ],
        records_dir / "logs" / "cli-06-status-final.log",
        "status final recovery scenario",
    )
    status_final = json.loads(proc.stdout)
    ms.write_json(records_dir / "status-final.json", status_final)
    report.check(
        "recovery-final-complete",
        "最终两项全部生效，实际模式指纹等于最初预演预期",
        status_final["all_applied"] is True
        and status_final["drift"] is False
        and status_final["current_schema_fingerprint"]
        == plan["rehearsal"]["expected_schema"]["fingerprint"],
        status_final["current_schema_fingerprint"][:12],
    )

    db = Database(str(db_path))
    try:
        final_ddl = db.schema
        ms.dump_schema(db, records_dir / "schema" / "99-final.sql")
        ms.dump_ledger(db, records_dir / "ledger" / "migrations-ledger.json")
        final_rows = ms.ledger_rows(db)
    finally:
        db.close()
    report.check(
        "recovery-final-schema-and-ledger",
        "最终表结构含 priority/assignee/状态索引，台账按顺序保留两行",
        all(token in final_ddl for token in ("priority", "assignee", "idx_work_orders_status"))
        and [row["name"] for row in final_rows] == EXPECTED_ORDER,
        json.dumps([row["name"] for row in final_rows], ensure_ascii=False),
    )
    shutil.copy2(
        records_dir / "ledger" / "migrations-ledger.json",
        records_dir / "ledger" / "ledger-final.json",
    )

    plan_bytes_after = ms.sha256_bytes((records_dir / "plan.json").read_bytes())
    report.check(
        "original-plan-unchanged-across-failure-and-resume",
        "中途失败与续跑全程未改写最初的 plan.json（字节哈希不变）",
        plan_bytes_before == plan_bytes_after,
        plan_bytes_after[:12],
    )
    ms.verify_record_integrity(load_json(records_dir / "plan.json"), "plan_sha256", "plan")

    events = ms.read_log(records_dir / "logs" / ms.LOG_FILENAME)
    committed_events = [e for e in events if e.get("event") == "step_committed"]
    failed_events = [e for e in events if e.get("event") == "step_failed"]
    commit_counts = {name: sum(1 for e in committed_events if e.get("step") == name)
                     for name in EXPECTED_ORDER}
    report.check(
        "migration-log-shows-failure-and-resume",
        "迁移日志记录 002 失败一次，并在后续 run 中提交；001 仅提交一次",
        len(failed_events) == 1 and failed_events[0]["step"] == "002_add_assignee"
        and commit_counts == {"001_add_priority": 1, "002_add_assignee": 1},
        f"commits={commit_counts} failures={len(failed_events)}",
    )
    report.data["migration_log_events"] = len(events)

    reconciliation = ms.reconcile_scenario(
        records_dir=records_dir,
        plan_path=records_dir / "plan.json",
        signoff_path=records_dir / "signoff-v1.json",
        db_path=db_path,
        scripts_dir=SCRIPTS_DIR,
        expect_failure_recovery=True,
    )
    for check in reconciliation["checks"]:
        report.check(f"reconcile-{check['id']}", f"对账 {check['id']}", check["ok"], check["detail"][:160])
    report.data["reconciliation_overall_ok"] = reconciliation["overall_ok"]
    return report


def build_markdown(reports: list[ScenarioReport], verification: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# SQLite 迁移预演—签收—恢复 对账报告")
    lines.append("")
    lines.append(f"- 生成时间（UTC）：{verification['generated_at']}")
    lines.append(f"- Python：{verification['python_version']}；SQLite：{verification['sqlite_version']}")
    lines.append(f"- 迁移脚本：`demo_signoff/migrations/001_add_priority.sql`、`002_add_assignee.sql`（两项短迁移，按文件名顺序）")
    lines.append("- 运行方式：`.venv/bin/python demo_signoff/run_demo.py`（可重复运行，会重建 `evidence/`）")
    lines.append("")
    lines.append("## 需求与证据对照")
    lines.append("")
    lines.append("| 需求 | 机制 | 留存证据 |")
    lines.append("| --- | --- | --- |")
    for requirement, mechanism, evidence in REQUIREMENT_ROWS:
        lines.append(f"| {requirement} | {mechanism} | {evidence} |")
    lines.append("")
    for report in reports:
        lines.append(f"## {report.title}")
        lines.append("")
        lines.append("### 时间线")
        lines.append("")
        for entry in report.timeline:
            lines.append(f"- `{entry['ts']}` {entry['message']}")
        lines.append("")
        lines.append("### 关键记录")
        lines.append("")
        for key, value in report.data.items():
            lines.append(f"- `{key}`: `{value}`")
        lines.append("")
        lines.append("### 校验项")
        lines.append("")
        lines.append("| 结果 | 检查 | 证据 |")
        lines.append("| --- | --- | --- |")
        for check in report.checks:
            marker = "✅" if check["ok"] else "❌"
            evidence = (check["evidence"] or "").replace("|", "\\|").replace("\n", " ")[:220]
            lines.append(f"| {marker} | `{check['id']}` {check['description']} | {evidence} |")
        lines.append("")
    lines.append("## 证据目录树")
    lines.append("")
    lines.append("```text")
    for path in sorted(EVIDENCE_DIR.rglob("*")):
        if path.is_file():
            lines.append(str(path.relative_to(EVIDENCE_DIR)))
    lines.append("```")
    lines.append("")
    lines.append(f"**总体结论：{'全部校验通过' if verification['all_ok'] else '存在失败项，见 verification.json'}**")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    print(f"== migration signoff drill; python={sys.executable}")
    if EVIDENCE_DIR.exists():
        shutil.rmtree(EVIDENCE_DIR)
    EVIDENCE_DIR.mkdir(parents=True)
    if not SCRIPTS_DIR.is_dir() or len(list(SCRIPTS_DIR.glob("*.sql"))) != 2:
        print("ERROR: expected exactly two short migration scripts in", SCRIPTS_DIR)
        return 2

    drift_report = scenario_drift()
    recovery_report = scenario_recovery()
    reports = [drift_report, recovery_report]

    all_checks = [check for report in reports for check in report.checks]
    verification = {
        "record_type": "demo_verification",
        "generated_at": ms._now_iso(),
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "repo_root": str(REPO_ROOT),
        "scripts_dir": str(SCRIPTS_DIR),
        "all_ok": all(check["ok"] for check in all_checks),
        "total_checks": len(all_checks),
        "passed_checks": sum(1 for check in all_checks if check["ok"]),
        "scenarios": [
            {"key": report.key, "title": report.title, "data": report.data,
             "checks": report.checks}
            for report in reports
        ],
    }
    ms.write_json(EVIDENCE_DIR / "verification.json", verification)
    markdown = build_markdown(reports, verification)
    (EVIDENCE_DIR / "RECONCILIATION.md").write_text(markdown, encoding="utf-8")

    print()
    print(f"== checks {verification['passed_checks']}/{verification['total_checks']} passed")
    print(f"== evidence: {EVIDENCE_DIR}")
    print(f"== report:   {EVIDENCE_DIR / 'RECONCILIATION.md'}")
    if not verification["all_ok"]:
        failed = [check["id"] for check in all_checks if not check["ok"]]
        print("FAILED:", ", ".join(failed))
        return 1
    print("== ALL SCENARIO CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
