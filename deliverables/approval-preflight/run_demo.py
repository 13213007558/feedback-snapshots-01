#!/usr/bin/env python3
"""End-to-end proof for the approval-gated multi-branch migration preflight.

This driver builds a *minimal temporary migration graph* (two branches that
merge at the next revision) by copying the reviewed fixture scripts into a
fresh directory under ``$TMPDIR``, seeds a SQLite baseline, and then drives
the real ``python -m alembic.approval`` program as separate processes for
every scenario.  After each run it reads the SQLite database directly with
the stdlib ``sqlite3`` module -- independent of Alembic -- to verify the
version table and the actual schema state.

Scenarios
---------
1. 合并前 / pre-merge branch A path : only the A-chain is approved; the
   optional ``--plan-only`` preflight lists a001_alpha -> a002_alpha, then
   the gated upgrade applies only branch A state.
2. 合并前 / pre-merge branch B path : only the B-chain is approved; the
   gated upgrade applies only branch B state.
3. 合并后 / merge path, partial approval REJECTED (the key security
   evidence): the approval set covers branch A and the merge point but omits
   b001_beta, which the merge depends on.  The program must exit with code 3
   at the planning phase, invoke no migration, and leave
   ``alembic_version`` readable at the baseline.
4. 合并后 / merge path, full approval: every planned revision is allowed;
   the gated upgrade applies both branches and the merge point and stamps
   m0001_merge.
5. The optional preflight alone (``--plan-only``) is non-mutating.

Run with the repository virtualenv::

    .venv/bin/python deliverables/approval-preflight/run_demo.py

The full transcript is written next to this file as ``TRANSCRIPT.txt``.
Exit code is 0 only if every assertion passes.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
FIXTURES = SCRIPT_DIR / "fixtures"
TRANSCRIPT_PATH = SCRIPT_DIR / "TRANSCRIPT.txt"

# Make the in-process structured planner available, and re-exec under the
# repository virtualenv when the caller used a bare system interpreter.
sys.path.insert(0, str(REPO_ROOT))
try:
    import alembic  # noqa: F401
except ImportError:
    _venv_python = REPO_ROOT / ".venv" / "bin" / "python"
    if _venv_python.exists():
        os.execv(str(_venv_python), [str(_venv_python), *sys.argv])
    raise

from alembic import approval  # noqa: E402

CHECKS: list[tuple[str, bool, str]] = []


class Tee:
    """Write every line to the original stdout and the transcript file."""

    def __init__(self, *streams) -> None:
        self._streams = streams

    def write(self, data: str) -> int:
        for stream in self._streams:
            stream.write(data)
            stream.flush()
        return len(data)

    def flush(self) -> None:
        for stream in self._streams:
            stream.flush()


def check(name: str, condition: bool, detail: str = "") -> bool:
    CHECKS.append((name, bool(condition), detail))
    marker = "PASS" if condition else "FAIL"
    print(f"  [{marker}] {name}" + (f"  ::  {detail}" if detail else ""))
    return bool(condition)


def banner(title: str) -> None:
    print()
    print("#" * 86)
    print(f"# {title}")
    print("#" * 86)


def subsection(title: str) -> None:
    print()
    print(f"--- {title} ---")


def sqlite_url(db_path: Path) -> str:
    # Absolute path -> four slashes after sqlite://  (sqlite:////abs/path).
    return f"sqlite:///{db_path.resolve()}"


def inspect_database(db_path: Path) -> tuple[list[str], list[str] | None, dict[str, list[str]]]:
    """Return (table names, alembic_version rows or None, table columns)."""

    connection = sqlite3.connect(str(db_path))
    try:
        tables = [
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        try:
            versions = [
                row[0]
                for row in connection.execute(
                    "SELECT version_num FROM alembic_version ORDER BY version_num"
                )
            ]
        except sqlite3.OperationalError:
            versions = None
        columns = {
            table: [row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')]
            for table in tables
        }
        return tables, versions, columns
    finally:
        connection.close()


def print_version_table_raw(db_path: Path) -> None:
    """Independently query the version table the way an operator would."""

    connection = sqlite3.connect(str(db_path))
    try:
        rows = list(connection.execute("SELECT version_num FROM alembic_version"))
    finally:
        connection.close()
    print(f"  [raw sqlite3] SELECT version_num FROM alembic_version; -> {rows}")


def run_cli(
    work_dir: Path,
    *,
    db_name: str,
    target: str,
    approval_file: str,
    plan_only: bool = False,
) -> subprocess.CompletedProcess[str]:
    db_path = work_dir / "db" / db_name
    command = [
        sys.executable,
        "-m",
        "alembic.approval",
        "--script-dir",
        str(work_dir / "migrations"),
        "--db-url",
        sqlite_url(db_path),
        "--target",
        target,
        "--approved-file",
        str(work_dir / "approvals" / approval_file),
    ]
    if plan_only:
        command.append("--plan-only")

    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    print(f"  $ {' '.join(command)}")
    return subprocess.run(
        command,
        cwd=str(REPO_ROOT),
        env=env,
        text=True,
        capture_output=True,
        timeout=180,
    )


def print_process_result(proc: subprocess.CompletedProcess[str]) -> None:
    if proc.stdout:
        print(proc.stdout.rstrip())
    if proc.stderr:
        print("  [stderr] " + proc.stderr.rstrip().replace("\n", "\n  [stderr] "))
    print(f"  [process exit code] {proc.returncode}")


def dump_fixture_sources(work_dir: Path) -> None:
    banner("0. 最小临时迁移脚本（运行时从 fixtures 复制到 $TMPDIR 临时目录）")
    print(f"  temporary workspace: {work_dir}")
    print("  graph: 0001_base -> a001_alpha -> a002_alpha   (branch A)")
    print("         0001_base -> b001_beta                 (branch B)")
    print("         a002_alpha + b001_beta -> m0001_merge   (next-version merge)")
    versions_dir = FIXTURES / "migrations" / "versions"
    for script_path in sorted(versions_dir.glob("*.py")):
        print()
        print(f"  ===== migrations/versions/{script_path.name} =====")
        for line in script_path.read_text(encoding="utf-8").splitlines():
            print(f"  | {line}")
    print()
    print("  ===== approvals/*.json (operator allow-lists) =====")
    for approval_path in sorted((FIXTURES / "approvals").glob("*.json")):
        print(f"  ----- approvals/{approval_path.name} -----")
        for line in approval_path.read_text(encoding="utf-8").splitlines():
            print(f"  | {line}")


def seed_baseline(work_dir: Path) -> Path:
    banner("1. 准备共享基线数据库：仅批准 0001_base，真实执行基线迁移")
    seed_db = work_dir / "db" / "seed_base.sqlite"
    proc = run_cli(
        work_dir,
        db_name="seed_base.sqlite",
        target="0001_base",
        approval_file="approve_base.json",
    )
    print_process_result(proc)
    check("基线迁移进程退出码为 0", proc.returncode == 0, f"rc={proc.returncode}")

    tables, versions, _ = inspect_database(seed_db)
    print_version_table_raw(seed_db)
    check(
        "基线版本表 alembic_version 可读且记录 0001_base",
        versions == ["0001_base"],
        f"versions={versions}",
    )
    check(
        "基线库只含 alembic_version 与 base_info",
        set(tables) == {"alembic_version", "base_info"},
        f"tables={tables}",
    )

    # One seeded file is copied to every scenario so all paths start from
    # the same controlled baseline state.
    scenario_dbs = {
        "branch_a": "db_branch_a.sqlite",
        "branch_b": "db_branch_b.sqlite",
        "merge_denied": "db_merge_denied.sqlite",
        "merge_ok": "db_merge_ok.sqlite",
        "plan_only": "db_plan_only.sqlite",
    }
    for name, filename in scenario_dbs.items():
        shutil.copy2(seed_db, work_dir / "db" / filename)
    print(f"  已复制基线库到 {len(scenario_dbs)} 个场景数据库：{sorted(scenario_dbs.values())}")
    return seed_db


def scenario_branch_a(work_dir: Path) -> None:
    banner("2. 合并前路径 A：两条分支尚未在目标中合并，只批准分支 A 链")
    db_name = "db_branch_a.sqlite"
    approval_file = "approve_branch_a.json"

    subsection("2a. 可选预检 --plan-only：执行前列出将真正运行的修订与依赖")
    proc_plan = run_cli(
        work_dir, db_name=db_name, target="a002_alpha",
        approval_file=approval_file, plan_only=True,
    )
    print_process_result(proc_plan)
    check("分支 A 预检进程退出码为 0", proc_plan.returncode == 0, f"rc={proc_plan.returncode}")
    check("预检报告包含 PLAN_OK", "PLAN_OK" in proc_plan.stdout)

    approved = approval.parse_approval_spec(
        None, work_dir / "approvals" / approval_file
    )
    plan = approval.build_plan(
        script_dir=work_dir / "migrations",
        db_url=sqlite_url(work_dir / "db" / db_name),
        target="a002_alpha",
        approved_ids=approved,
    )
    check(
        "规划的真实执行顺序为 a001_alpha -> a002_alpha",
        plan.revision_ids == ("a001_alpha", "a002_alpha"),
        f"order={plan.revision_ids}",
    )
    check("分支 A 规划全部在批准范围内", plan.approved_all)
    by_id = {step.revision: step for step in plan.steps}
    check(
        "a002_alpha 的依赖是 a001_alpha",
        by_id["a002_alpha"].down_revisions == ("a001_alpha",),
        str(by_id["a002_alpha"].down_revisions),
    )

    subsection("2b. 同一批准集下执行带门禁的真实升级")
    proc_up = run_cli(
        work_dir, db_name=db_name, target="a002_alpha", approval_file=approval_file
    )
    print_process_result(proc_up)
    check("分支 A 受控升级进程退出码为 0", proc_up.returncode == 0, f"rc={proc_up.returncode}")

    tables, versions, columns = inspect_database(work_dir / "db" / db_name)
    print_version_table_raw(work_dir / "db" / db_name)
    check("升级后版本表记录 a002_alpha", versions == ["a002_alpha"], f"versions={versions}")
    check("分支 A 状态变化已落库：alpha_widget 存在", "alpha_widget" in tables)
    check(
        "a002_alpha 的列变更已落库：alpha_widget.note 存在",
        "note" in columns.get("alpha_widget", []),
        str(columns.get("alpha_widget")),
    )
    check("分支 B 的 beta_widget 未被该路径触碰", "beta_widget" not in tables)
    check("合并点 merge_ledger 未被该路径触碰", "merge_ledger" not in tables)


def scenario_branch_b(work_dir: Path) -> None:
    banner("3. 合并前路径 B：只批准分支 B 链，验证另一条分支的独立路径")
    db_name = "db_branch_b.sqlite"
    approval_file = "approve_branch_b.json"
    db_path = work_dir / "db" / db_name

    # Compute the plan while the copied database is still at the baseline.
    approved = approval.parse_approval_spec(
        None, work_dir / "approvals" / approval_file
    )
    plan = approval.build_plan(
        script_dir=work_dir / "migrations",
        db_url=sqlite_url(db_path),
        target="b001_beta",
        approved_ids=approved,
    )
    check("分支 B 规划仅含 b001_beta 且全部批准",
          plan.revision_ids == ("b001_beta",) and plan.approved_all,
          f"order={plan.revision_ids}")

    proc = run_cli(
        work_dir, db_name=db_name, target="b001_beta", approval_file=approval_file
    )
    print_process_result(proc)
    check("分支 B 受控升级进程退出码为 0", proc.returncode == 0, f"rc={proc.returncode}")

    tables, versions, columns = inspect_database(work_dir / "db" / db_name)
    print_version_table_raw(work_dir / "db" / db_name)
    check("升级后版本表记录 b001_beta", versions == ["b001_beta"], f"versions={versions}")
    check("分支 B 状态变化已落库：beta_widget 存在", "beta_widget" in tables)
    check(
        "b001_beta 的列变更已落库：beta_widget.code 存在",
        "code" in columns.get("beta_widget", []),
        str(columns.get("beta_widget")),
    )
    check("分支 A 的 alpha_widget 未被该路径触碰", "alpha_widget" not in tables)
    check("合并点 merge_ledger 未被该路径触碰", "merge_ledger" not in tables)


def scenario_merge_denied(work_dir: Path) -> None:
    banner("4. 合并后路径（负向证据）：批准了分支 A 与合并点，却拒绝了分支 B 修订")
    db_path = work_dir / "db" / "db_merge_denied.sqlite"
    approval_file = "approve_merge_minus_beta.json"

    subsection("4a. 以真实升级入口运行（内置可选预检门禁），预期在规划阶段中止")
    proc = run_cli(
        work_dir,
        db_name="db_merge_denied.sqlite",
        target="m0001_merge",
        approval_file=approval_file,
    )
    print_process_result(proc)

    combined_output = proc.stdout + proc.stderr
    check("被拒绝时程序退出码为 3 (EXIT_DENIED)", proc.returncode == approval.EXIT_DENIED,
          f"rc={proc.returncode}")
    for revision_id in ("b001_beta", "a001_alpha", "a002_alpha", "m0001_merge"):
        check(f"预检报告列出真实将运行的修订 {revision_id}", revision_id in proc.stdout)
    check(
        "报告显式给出合并点依赖两条分支 (a002_alpha, b001_beta)",
        "a002_alpha, b001_beta" in proc.stdout,
    )
    check("b001_beta 在报告中被标记为 DENIED", "b001_beta" in proc.stdout and "DENIED" in proc.stdout)
    check("输出包含 STOP_AT_PLANNING 规划阶段中止标记", "STOP_AT_PLANNING" in combined_output)
    check(
        "stderr 明确说明没有任何迁移运行",
        "no migration ran" in proc.stderr or "no migration" in proc.stderr,
        proc.stderr.strip(),
    )

    approved = approval.parse_approval_spec(
        None, work_dir / "approvals" / approval_file
    )
    plan = approval.build_plan(
        script_dir=work_dir / "migrations",
        db_url=sqlite_url(db_path),
        target="m0001_merge",
        approved_ids=approved,
    )
    check(
        "结构化规划的唯一越权修订是合并依赖 b001_beta（批准合并点不等于批准其分支依赖）",
        [step.revision for step in plan.denied] == ["b001_beta"],
        f"denied={[s.revision for s in plan.denied]}",
    )
    check(
        "文本报告的 PLAN_ORDER 与 Alembic 运行时遍历顺序一致",
        f"PLAN_ORDER={','.join(plan.revision_ids)}" in proc.stdout,
        f"runtime order={plan.revision_ids}",
    )
    check(
        "规划顺序满足依赖约束（两个分支先于合并点，a001 先于 a002）",
        plan.revision_ids.index("a001_alpha") < plan.revision_ids.index("a002_alpha")
        and plan.revision_ids.index("a002_alpha") < plan.revision_ids.index("m0001_merge")
        and plan.revision_ids.index("b001_beta") < plan.revision_ids.index("m0001_merge"),
        str(plan.revision_ids),
    )

    subsection("4b. 进程已退出；独立连接检查 SQLite：版本表仍可读且停在基线")
    tables, versions, _ = inspect_database(db_path)
    print_version_table_raw(db_path)
    check("停止后 alembic_version 表仍可正常读取", versions is not None)
    check(
        "版本表仍为 0001_base —— 拒绝发生在任何状态变化之前",
        versions == ["0001_base"],
        f"versions={versions}",
    )
    check(
        "数据库表集合与基线完全一致（两条分支与合并点的 DDL 均未执行）",
        set(tables) == {"alembic_version", "base_info"},
        f"tables={tables}",
    )


def scenario_merge_approved(work_dir: Path) -> None:
    banner("5. 合并后路径（正向对照）：全部修订获批，两条分支在合并版本一起落地")
    db_name = "db_merge_ok.sqlite"

    proc = run_cli(
        work_dir,
        db_name=db_name,
        target="m0001_merge",
        approval_file="approve_all.json",
    )
    print_process_result(proc)
    check("全量批准的合并升级进程退出码为 0", proc.returncode == 0, f"rc={proc.returncode}")
    check("报告包含 RESULT: APPROVED / PLAN_OK", "PLAN_OK" in proc.stdout)
    check("升级完成标记 UPGRADE_OK 且当前头为 m0001_merge",
          "UPGRADE_OK" in proc.stdout and "current_heads=m0001_merge" in proc.stdout)

    tables, versions, columns = inspect_database(work_dir / "db" / db_name)
    print_version_table_raw(work_dir / "db" / db_name)
    check("合并升级后版本表记录 m0001_merge", versions == ["m0001_merge"], f"versions={versions}")
    check(
        "五条修订的状态变化全部落库（base + alpha + alpha-note + beta + merge）",
        set(tables) == {
            "alembic_version",
            "base_info",
            "alpha_widget",
            "beta_widget",
            "merge_ledger",
        },
        f"tables={tables}",
    )
    check("分支 A 的 note 列存在", "note" in columns.get("alpha_widget", []))
    check("分支 B 的 code 列存在", "code" in columns.get("beta_widget", []))
    check(
        "合并点 merge_ledger 及其两个分支引用列存在",
        {"alpha_rev", "beta_rev"}.issubset(set(columns.get("merge_ledger", []))),
        str(columns.get("merge_ledger")),
    )


def scenario_plan_only_nonmutating(work_dir: Path) -> None:
    banner("6. 可选预检的非变更性：--plan-only 全量规划合并路径但不执行")
    db_path = work_dir / "db" / "db_plan_only.sqlite"
    proc = run_cli(
        work_dir,
        db_name="db_plan_only.sqlite",
        target="m0001_merge",
        approval_file="approve_all.json",
        plan_only=True,
    )
    print_process_result(proc)
    check("plan-only 预检退出码为 0", proc.returncode == 0, f"rc={proc.returncode}")
    check("stderr 声明数据库未改变", "database unchanged" in proc.stderr, proc.stderr.strip())

    tables, versions, _ = inspect_database(db_path)
    print_version_table_raw(db_path)
    check("预检后版本表仍为基线 0001_base", versions == ["0001_base"], f"versions={versions}")
    check(
        "预检后没有任何新表",
        set(tables) == {"alembic_version", "base_info"},
        f"tables={tables}",
    )


def main() -> int:
    transcript_handle = TRANSCRIPT_PATH.open("w", encoding="utf-8")
    sys.stdout = Tee(sys.__stdout__, transcript_handle)

    print("=" * 86)
    print("多分支迁移「已批准路径预检」证据演示  (Alembic approval preflight + SQLite)")
    print(f"repository root : {REPO_ROOT}")
    print(f"python          : {sys.executable}")
    print(f"transcript file : {TRANSCRIPT_PATH}")
    print("=" * 86)

    work_dir = Path(
        tempfile.mkdtemp(prefix="alembic-approval-demo-", dir=os.environ.get("TMPDIR") or None)
    )
    shutil.copytree(FIXTURES / "migrations", work_dir / "migrations")
    shutil.copytree(FIXTURES / "approvals", work_dir / "approvals")
    (work_dir / "db").mkdir()

    try:
        dump_fixture_sources(work_dir)
        seed_baseline(work_dir)
        scenario_branch_a(work_dir)
        scenario_branch_b(work_dir)
        scenario_merge_denied(work_dir)
        scenario_merge_approved(work_dir)
        scenario_plan_only_nonmutating(work_dir)
    except Exception:  # noqa: BLE001 - the demo must report any harness failure
        import traceback

        traceback.print_exc()
        CHECKS.append(("demo runner did not raise", False, "unexpected exception"))

    passed = sum(1 for _, ok, _ in CHECKS if ok)
    total = len(CHECKS)
    banner("汇总")
    for name, ok, detail in CHECKS:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ::  {detail}" if (not ok and detail) else ""))
    print()
    print(f"RESULT: {passed}/{total} checks passed")
    print(f"temporary workspace retained at: {work_dir}")
    print(f"transcript written to: {TRANSCRIPT_PATH}")
    transcript_handle.flush()
    transcript_handle.close()
    sys.stdout = sys.__stdout__

    if passed == total:
        print(f"DEMO OK: all {total} evidence checks passed. Transcript: {TRANSCRIPT_PATH}")
        return 0
    print(f"DEMO FAILED: {total - passed} check(s) failed. See {TRANSCRIPT_PATH}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
