"""Acceptance scenario for deferred-QuerySet field authorization.

Story (mirrors the task brief):

1. Two SQLite tables: ``report_author`` (with the revocable
   ``sensitive_note`` column) and ``report_book`` (related via FK).
2. One shared QuerySet is previewed (SQL + final field set, no statements).
   A clone adds a delayed ``prefetch_related("books")`` and a
   ``Sum("books__pages")`` annotation and is queued to the report worker.
3. While an already-started permitted clone is parked at the SQLite boundary
   (its main statement has already been executed), the
   ``sensitive_note`` permission is revoked.
4. The parked read is released and completes under its frozen permit -- the
   revoked column and the post-revocation book prefetch results come back.
5. Post-revocation jobs run: a plain read-only query and a separate allowed
   prefetch query succeed; the preview-derived unauthorized clone is denied
   at the execution gate and sends **zero** statements to SQLite.

Run:

    .venv/bin/python -m report_guard.scenario
    # or: .venv/bin/python report_guard/scenario.py

Exit code 0 means every acceptance check passed.  Machine-readable evidence is
written to ``report_guard/evidence/verification_result.json`` and
``report_guard/evidence/VERIFICATION_REPORT.md``.
"""

from __future__ import annotations

import asyncio
import json
import sys
import traceback
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Allow direct execution (`python report_guard/scenario.py`) as well as `-m`.
_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from report_guard.guard import (  # noqa: E402
    ColumnRef,
    FieldAccessDenied,
    FieldGuard,
    FieldPolicy,
    active_label,
)
from report_guard.models import ReportAuthor, ReportBook  # noqa: E402
from report_guard.recorder import StatementRecorder  # noqa: E402
from report_guard.worker import ReportWorker  # noqa: E402
from tortoise.context import tortoise_test_context  # noqa: E402
from tortoise.functions import Sum  # noqa: E402

APP_LABEL = "reportguard"
MODULES = ["report_guard.models"]
DB_URL = "sqlite://:memory:"
EVIDENCE_DIR = Path(__file__).resolve().parent / "evidence"

AUTHOR_TABLE = ReportAuthor._meta.db_table
BOOK_TABLE = ReportBook._meta.db_table
REVOKED_FIELD = "sensitive_note"
REVOKED_REF = ColumnRef(AUTHOR_TABLE, ReportAuthor._meta.fields_db_projection[REVOKED_FIELD])


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class ScenarioReport:
    checks: list[CheckResult] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    data: dict[str, Any] = field(default_factory=dict)
    revoked_ref: str = str(REVOKED_REF)
    error: str | None = None

    def check(self, name: str, condition: bool, detail: str = "") -> bool:
        self.checks.append(CheckResult(name=name, passed=bool(condition), detail=detail))
        marker = "PASS" if condition else "FAIL"
        print(f"[{marker}] {name}")
        if detail and not condition:
            print(f"        detail: {detail}")
        return bool(condition)

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(check.passed for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "revoked_ref": self.revoked_ref,
            "error": self.error,
            "checks": [asdict(check) for check in self.checks],
            "data": self.data,
            "evidence": self.evidence,
        }


def _author_snapshot(author: ReportAuthor, *, with_books: bool = False) -> dict[str, Any]:
    snapshot: dict[str, Any] = {
        "id": author.id,
        "name": author.name,
        "email": author.email,
    }
    if REVOKED_FIELD in author.__dict__:
        snapshot[REVOKED_FIELD] = getattr(author, REVOKED_FIELD)
    if "total_pages" in author.__dict__:
        snapshot["total_pages"] = author.total_pages
    if with_books:
        snapshot["books"] = sorted(
            (book.title, book.pages)
            for book in author.books  # type: ignore[attr-defined]
        )
    return snapshot


def _print_statement_log(recorder: StatementRecorder) -> None:
    print("\n=== Statements actually received by SQLite (chronological) ===")
    marker_index = 0
    markers = recorder.markers
    for record in recorder.records:
        while marker_index < len(markers) and markers[marker_index].seq < record.seq:
            marker = markers[marker_index]
            print(f"  -- marker after seq {marker.seq}: {marker.name}")
            marker_index += 1
        flag = " [BARRIER-PAUSED AFTER RECEIPT]" if record.barrier_hit else ""
        print(
            f"  #{record.seq:02d} label={record.label or '<none>'} "
            f"kind={record.kind} rows={record.row_count} cols={record.columns}{flag}"
        )
        print(f"       SQL: {record.sql}")
        if record.params:
            print(f"       params: {record.params}")
    while marker_index < len(markers):
        marker = markers[marker_index]
        print(f"  -- marker after seq {marker.seq}: {marker.name}")
        marker_index += 1


def _write_artifacts(report: ScenarioReport) -> None:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    json_path = EVIDENCE_DIR / "verification_result.json"
    json_path.write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines: list[str] = []
    lines.append("# 延迟 QuerySet 字段授权 — 验收证据")
    lines.append("")
    lines.append(f"- 结果: **{'ALL CHECKS PASSED' if report.passed else 'FAILED'}**")
    lines.append(f"- 撤下列: `{report.revoked_ref}`")
    if report.error:
        lines.append(f"- 运行异常: `{report.error}`")
    lines.append("")
    lines.append("## 验收检查")
    lines.append("")
    lines.append("| # | 检查 | 结果 | 细节 |")
    lines.append("| --- | --- | --- | --- |")
    for index, check in enumerate(report.checks, start=1):
        detail = (check.detail or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {index} | {check.name} | {'PASS' if check.passed else 'FAIL'} | {detail} |"
        )
    lines.append("")
    lines.append("## 数据库实际收到的语句（按时间顺序）")
    lines.append("")
    for record in report.evidence.get("records", []):
        lines.append(f"### #{record['seq']:02d} — `{record['label'] or '<none>'}`")
        lines.append("")
        lines.append(
            f"- kind: `{record['kind']}`; rows: {record['row_count']}; "
            f"returned columns: `{record['columns']}`; barrier: {record['barrier_hit']}"
        )
        if record["params"]:
            lines.append(f"- params: `{record['params']}`")
        lines.append("")
        lines.append("```sql")
        lines.append(record["sql"])
        lines.append("```")
        lines.append("")
    lines.append("## 时间线标记")
    lines.append("")
    for marker in report.evidence.get("markers", []):
        lines.append(f"- after statement #{marker['seq']:02d}: {marker['name']}")
    lines.append("")
    lines.append("## 返回数据快照")
    lines.append("")
    lines.append("```json")
    lines.append(json.dumps(report.data, ensure_ascii=False, indent=2))
    lines.append("```")
    (EVIDENCE_DIR / "VERIFICATION_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"\nEvidence written: {json_path}")
    print(f"Report written:   {EVIDENCE_DIR / 'VERIFICATION_REPORT.md'}")


async def run_scenario(*, write_artifacts: bool = True) -> ScenarioReport:
    report = ScenarioReport()

    async with tortoise_test_context(MODULES, app_label=APP_LABEL, db_url=DB_URL) as ctx:
        client = ctx.db("default")

        # ---- Seed two tables with deterministic rows --------------------
        ada = await ReportAuthor.create(
            name="Ada Lovelace",
            email="ada@example.com",
            sensitive_note="ADA-SECRET-1",
        )
        grace = await ReportAuthor.create(
            name="Grace Hopper",
            email="grace@example.com",
            sensitive_note="GRACE-SECRET-2",
        )
        await ReportBook.create(title="Analytical Engine Notes", pages=120, author=ada)
        await ReportBook.create(title="QuerySet Patterns", pages=200, author=ada)
        await ReportBook.create(title="Compiler Design", pages=80, author=grace)

        # ---- Observability + authorization boundary ---------------------
        recorder = StatementRecorder(client).install()
        policy = FieldPolicy()
        policy.allow_model(ReportAuthor)
        policy.allow_model(ReportBook)
        guard = FieldGuard(policy, recorder=recorder).register_models(ReportAuthor, ReportBook)
        guard.install_chokepoint()
        worker = await ReportWorker(guard).start()

        try:
            # ---- 1. One shared QuerySet, previewed before any revocation --
            base_qs = ReportAuthor.all().only("id", "name", "email", REVOKED_FIELD)
            preview_base = guard.preview(base_qs, label="preview-base")
            report.check(
                "预览基础 QuerySet 的 SQL 包含获准的敏感列",
                REVOKED_REF.column in preview_base.sql
                and AUTHOR_TABLE in preview_base.sql
                and REVOKED_REF in preview_base.refs,
                f"sql={preview_base.sql}",
            )

            # Clone the same QuerySet: add relation + aggregate annotation.
            derived_qs = base_qs.prefetch_related("books").annotate(total_pages=Sum("books__pages"))
            preview_derived = guard.preview(derived_qs, label="preview-derived")
            report.check(
                "clone 派生查询预览包含关联 JOIN、聚合注解与敏感列",
                "SUM(" in preview_derived.sql.upper()
                and BOOK_TABLE in preview_derived.sql
                and REVOKED_REF in preview_derived.refs
                and ColumnRef(BOOK_TABLE, "pages") in preview_derived.refs
                and ColumnRef(BOOK_TABLE, "author_id") in preview_derived.refs,
                f"refs={sorted(map(str, preview_derived.refs))}; sql={preview_derived.sql}",
            )
            report.check(
                "预览只构建 SQL，未向 SQLite 发送任何语句",
                recorder.seq == 0 and len(recorder.records) == 0,
                f"records={len(recorder.records)}",
            )

            # Allowed-after-revocation variants (the three read categories).
            plain_qs = ReportAuthor.all().only("id", "name", "email")
            prefetch_ok_qs = (
                ReportAuthor.all().only("id", "name", "email").prefetch_related("books")
            )
            # Same derived shape as the unauthorized queued clone, but started
            # BEFORE the revocation and parked mid-flight.
            inflight_qs = base_qs.prefetch_related("books").annotate(
                total_pages=Sum("books__pages")
            )

            # ---- 2. Start the permitted read and park it after the main
            #        statement has actually reached SQLite ------------------
            def inflight_main_matcher(record: Any) -> bool:
                return (
                    record.label == "inflight-frozen"
                    and AUTHOR_TABLE in record.sql
                    and REVOKED_FIELD in record.sql
                    and "total_pages" in record.sql
                )

            barrier = recorder.arm_barrier(inflight_main_matcher)
            inflight_future = worker.submit("inflight-frozen", inflight_qs)
            await barrier.wait_reached(timeout=10.0)
            assert barrier.matched_seq is not None
            parked_record = recorder.records[barrier.matched_seq - 1]
            report.check(
                "已开始的获准查询主语句已被 SQLite 实际接收并在边界暂停",
                parked_record.barrier_hit
                and parked_record.row_count == 2
                and REVOKED_FIELD in parked_record.columns
                and "total_pages" in parked_record.columns,
                f"record=#{parked_record.seq} cols={parked_record.columns}",
            )

            # ---- 3. Revoke the column between preview and submission -----
            revoke_marker = recorder.mark(f"revoke permission for {REVOKED_REF}")
            revoked_ref = policy.revoke_model_field(ReportAuthor, REVOKED_FIELD)
            report.check(
                "撤权后实时策略不再允许该列",
                revoked_ref == REVOKED_REF
                and not policy.allows(revoked_ref)
                and policy.version >= 2,
                f"policy_version={policy.version}",
            )

            # Queue post-revocation jobs behind the parked in-flight job.
            plain_future = worker.submit("plain-readonly", plain_qs)
            prefetch_future = worker.submit("prefetch-ok", prefetch_ok_qs)
            bad_future = worker.submit("derived-unauthorized", derived_qs)

            # ---- 4. Let the started read finish under its frozen permit ---
            await barrier.release()
            inflight_authors = await inflight_future
            inflight_by_name = {author.name: author for author in inflight_authors}
            ada_inflight = inflight_by_name["Ada Lovelace"]
            grace_inflight = inflight_by_name["Grace Hopper"]

            report.check(
                "已开始查询在撤权后仍按冻结约定完成并返回两行",
                len(inflight_authors) == 2
                and ada_inflight.sensitive_note == "ADA-SECRET-1"
                and grace_inflight.sensitive_note == "GRACE-SECRET-2",
                f"rows={len(inflight_authors)}",
            )
            report.check(
                "冻结范围保留了注解结果（跨表 SUM）",
                ada_inflight.total_pages == 320 and grace_inflight.total_pages == 80,
                f"ada={getattr(ada_inflight, 'total_pages', None)} "
                f"grace={getattr(grace_inflight, 'total_pages', None)}",
            )
            inflight_books = {
                name: sorted((book.title, book.pages) for book in author.books)
                for name, author in inflight_by_name.items()
            }
            report.check(
                "已开始查询的延迟预取在撤权后仍返回正确关联结果",
                inflight_books
                == {
                    "Ada Lovelace": [
                        ("Analytical Engine Notes", 120),
                        ("QuerySet Patterns", 200),
                    ],
                    "Grace Hopper": [("Compiler Design", 80)],
                },
                f"books={inflight_books}",
            )

            inflight_main_records = recorder.records_for("inflight-frozen")
            inflight_main = next(r for r in inflight_main_records if r.seq == parked_record.seq)
            inflight_prefetch = [
                r
                for r in inflight_main_records
                if r.seq > revoke_marker.seq and BOOK_TABLE in r.sql
            ]
            report.check(
                "时间线：含撤下列的主语句先于撤权标记到达，预取语句在撤权之后发出",
                inflight_main.seq <= revoke_marker.seq
                and bool(inflight_prefetch)
                and all(r.seq > revoke_marker.seq for r in inflight_prefetch),
                f"main_seq={inflight_main.seq} marker_seq={revoke_marker.seq} "
                f"prefetch_seqs={[r.seq for r in inflight_prefetch]}",
            )
            report.check(
                "撤权后的预取语句查询的是仍获准的关联表字段并返回 3 行书",
                sum(r.row_count for r in inflight_prefetch) == 3
                and all("report_book" in r.sql for r in inflight_prefetch),
                f"prefetch={[ (r.seq, r.row_count, r.columns) for r in inflight_prefetch ]}",
            )

            # ---- 5. Ordinary read-only query after revocation -------------
            plain_authors = await plain_future
            plain_records = recorder.records_for("plain-readonly")
            plain_main = plain_records[0]
            plain_by_name = {author.name: author for author in plain_authors}
            report.check(
                "普通只读查询撤权后成功，且数据库返回字段恰好是获准子集",
                len(plain_authors) == 2
                and len(plain_records) == 1
                and set(plain_main.columns) == {"id", "name", "email"}
                and REVOKED_FIELD not in plain_main.sql
                and REVOKED_FIELD not in plain_by_name["Ada Lovelace"].__dict__
                and plain_by_name["Ada Lovelace"].email == "ada@example.com",
                f"columns={plain_main.columns}; sql={plain_main.sql}",
            )

            # ---- 6. Allowed delayed-prefetch query after revocation ------
            prefetch_authors = await prefetch_future
            prefetch_records = recorder.records_for("prefetch-ok")
            prefetch_main = next(r for r in prefetch_records if AUTHOR_TABLE in r.sql)
            prefetch_book_records = [r for r in prefetch_records if BOOK_TABLE in r.sql]
            prefetch_by_name = {author.name: author for author in prefetch_authors}
            prefetch_books = {
                name: sorted((book.title, book.pages) for book in author.books)
                for name, author in prefetch_by_name.items()
            }
            report.check(
                "包含延迟预取的获准查询撤权后成功：主查询无撤下列，预取返回关联数据",
                set(prefetch_main.columns) == {"id", "name", "email"}
                and REVOKED_FIELD not in prefetch_main.sql
                and len(prefetch_book_records) == 1
                and prefetch_book_records[0].row_count == 3
                and prefetch_books
                == {
                    "Ada Lovelace": [
                        ("Analytical Engine Notes", 120),
                        ("QuerySet Patterns", 200),
                    ],
                    "Grace Hopper": [("Compiler Design", 80)],
                },
                f"main_cols={prefetch_main.columns}; book_sql={[r.sql for r in prefetch_book_records]}; "
                f"books={prefetch_books}",
            )

            # ---- 7. The unauthorized derived clone must be stopped -------
            bad_error: FieldAccessDenied | None = None
            try:
                await bad_future
            except FieldAccessDenied as exc:
                bad_error = exc
            bad_records = recorder.records_for("derived-unauthorized")
            report.check(
                "预览派生的未授权查询在执行处被拒绝（最终字段集合含已撤列）",
                bad_error is not None
                and REVOKED_REF in bad_error.denied
                and bad_error.scope == "live-policy"
                and bad_error.policy_version == policy.version
                and bad_error.label == "derived-unauthorized",
                f"error={bad_error!r}",
            )
            report.check(
                "未经许可的派生查询没有向 SQLite 发送任何语句",
                bad_records == [],
                f"records={[ (r.seq, r.sql) for r in bad_records ]}",
            )

            # ---- 8. Chokepoint defense-in-depth: a direct await is also
            #        blocked at QuerySet._execute with zero statements ------
            direct_qs = base_qs.prefetch_related("books").annotate(total_pages=Sum("books__pages"))
            direct_label_token = active_label.set("direct-chokepoint")
            seq_before_direct = recorder.seq
            direct_error: FieldAccessDenied | None = None
            try:
                await direct_qs
            except FieldAccessDenied as exc:
                direct_error = exc
            finally:
                active_label.reset(direct_label_token)
            report.check(
                "执行 Chokepoint 对绕过 worker 的直接 await 同样拒绝",
                direct_error is not None and REVOKED_REF in direct_error.denied,
                f"error={direct_error!r}",
            )
            report.check(
                "Chokepoint 拒绝发生在数据库调用之前（语句序号不变）",
                recorder.seq == seq_before_direct,
                f"seq_before={seq_before_direct} seq_after={recorder.seq}",
            )

            # ---- Collect returned-data snapshot for the evidence report ----
            report.data = {
                "inflight_frozen": [
                    _author_snapshot(author, with_books=True)
                    for author in sorted(inflight_authors, key=lambda a: a.id)
                ],
                "plain_readonly": [
                    _author_snapshot(author) for author in sorted(plain_authors, key=lambda a: a.id)
                ],
                "prefetch_ok": [
                    _author_snapshot(author, with_books=True)
                    for author in sorted(prefetch_authors, key=lambda a: a.id)
                ],
                "revoked_ref": str(revoked_ref),
                "policy_version_after_revoke": policy.version,
                "statement_count_total": recorder.seq,
                "statement_count_by_label": {
                    label: len(recorder.records_for(label))
                    for label in (
                        "inflight-frozen",
                        "plain-readonly",
                        "prefetch-ok",
                        "derived-unauthorized",
                        "direct-chokepoint",
                    )
                },
            }
            report.evidence = recorder.snapshot()
            _print_statement_log(recorder)

        finally:
            await worker.aclose()
            guard.remove_chokepoint()

    if write_artifacts:
        _write_artifacts(report)
    return report


def main() -> int:
    try:
        report = asyncio.run(run_scenario())
    except Exception as exc:  # - top-level verification guard
        traceback.print_exc()
        error_report = ScenarioReport(error=f"{type(exc).__name__}: {exc}")
        EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        (EVIDENCE_DIR / "verification_result.json").write_text(
            json.dumps(error_report.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return 2

    print("\n=== Acceptance summary ===")
    passed = sum(1 for check in report.checks if check.passed)
    print(f"{passed}/{len(report.checks)} checks passed; overall={report.passed}")
    if not report.passed:
        for check in report.checks:
            if not check.passed:
                print(f"  FAILED: {check.name} — {check.detail}")
        return 1
    print("ALL ACCEPTANCE CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
