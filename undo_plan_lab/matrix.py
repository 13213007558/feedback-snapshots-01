"""End-to-end acceptance matrix for the approved undo-plan workflow.

Acts
----
01-unrelated-commit
    Single-step plan undoing ``alpha-bad``.  Between planning and
    execution connection 2 commits an independent change to ``beta``.
    The plan must succeed; the unrelated commit must survive.
02-conflicting-commit
    Same plan, but connection 2 commits a new version of the related
    object ``alpha``.  The whole plan must be rejected with no undo
    written.
03-batch-success
    Two-step batch ``[alpha-bad, beta-bad]`` with no intervening commit.
    Both transactions are undone in ONE undo transaction.
04-batch-reject-second-half
    Two-step batch; connection 2 advances the second half's object
    ``beta``.  Preflight rejects the entire batch; the first half must
    not be undone.
05-storage-midbatch-rollback
    Directly drives ``DB.undoMultiple`` with a clean first id and a
    conflicting second id to prove the ZODB TPC layer rolls the first
    undo back when the second fails.

Run: ``.venv/bin/python -m undo_plan_lab.matrix``
Evidence: ``undo-plan-evidence/<act>/`` and ``undo-plan-evidence/report.json``.
"""

from __future__ import annotations

import json
import os
import platform
import sys
import traceback
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any

import transaction
import ZODB

from ZODB import undoplan

from . import world as W


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "passed": self.passed, "detail": self.detail}


@dataclass
class ActReport:
    act_id: str
    title: str
    scenario: str
    checks: list[Check] = field(default_factory=list)
    phases: dict[str, Any] = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    error: str | None = None

    def check(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append(Check(name=name, passed=bool(passed), detail=detail))
        marker = "PASS" if passed else "FAIL"
        print(f"    [{marker}] {name}" + (f" -- {detail}" if detail else ""))
        return bool(passed)

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(check.passed for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "act_id": self.act_id,
            "title": self.title,
            "scenario": self.scenario,
            "passed": self.passed,
            "checks": [check.to_dict() for check in self.checks],
            "phases": self.phases,
            "artifacts": self.artifacts,
            "error": self.error,
        }


class MatrixRunner:
    def __init__(self, evidence_root: Path | str = W.EVIDENCE_ROOT) -> None:
        self.evidence_root = Path(evidence_root)
        self.acts: list[ActReport] = []

    def log(self, message: str = "") -> None:
        print(message, flush=True)

    def run(self) -> int:
        if self.evidence_root.exists():
            for child in self.evidence_root.iterdir():
                if child.is_dir():
                    import shutil

                    shutil.rmtree(child)
                else:
                    child.unlink()
        self.evidence_root.mkdir(parents=True, exist_ok=True)

        self.log("=" * 78)
        self.log("ZODB approved undo-plan acceptance matrix (FB-57368)")
        self.log(f"time      : {datetime.now(timezone.utc).isoformat()}")
        self.log(f"python    : {sys.version.split()[0]} ({platform.platform()})")
        self.log(f"ZODB      : {ZODB.__file__}")
        self.log(f"evidence  : {self.evidence_root}")
        self.log("=" * 78)

        for act_method in (
            self.act_01_unrelated,
            self.act_02_conflict,
            self.act_03_batch_success,
            self.act_04_batch_reject,
            self.act_05_storage_rollback,
        ):
            try:
                report = act_method()
            except Exception as exc:  # noqa: BLE001 - report harness boundary
                report = ActReport(
                    act_id=act_method.__name__,
                    title=act_method.__name__,
                    scenario="harness error",
                    error=f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}",
                )
                self.log(f"[ERROR] {act_method.__name__}: {exc}")
            self.acts.append(report)
            act_dir = self.evidence_root / report.act_id
            act_dir.mkdir(parents=True, exist_ok=True)
            (act_dir / "act-report.json").write_text(
                json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )

        total = sum(len(act.checks) for act in self.acts)
        passed = sum(sum(check.passed for check in act.checks) for act in self.acts)
        all_passed = all(act.passed for act in self.acts)

        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "question_id": "FB-20261207-WORK-57368",
            "python": sys.version.split()[0],
            "zodb_file": ZODB.__file__,
            "evidence_root": str(self.evidence_root),
            "total_checks": total,
            "passed_checks": passed,
            "failed_checks": total - passed,
            "all_passed": all_passed,
            "acts": [act.to_dict() for act in self.acts],
        }
        (self.evidence_root / "report.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (self.evidence_root / "report.txt").write_text(
            self._render_text_report(summary), encoding="utf-8"
        )
        self._write_evidence_readme(summary)

        self.log("")
        self.log("=" * 78)
        self.log(
            f"SUMMARY: {passed}/{total} checks passed; "
            f"acts passed={sum(act.passed for act in self.acts)}/{len(self.acts)}"
        )
        self.log(f"report: {self.evidence_root / 'report.json'}")
        self.log("=" * 78)
        return 0 if all_passed else 1

    @staticmethod
    def _render_text_report(summary: dict[str, Any]) -> str:
        lines = ["ZODB undo-plan acceptance matrix", "=" * 78]
        for act in summary["acts"]:
            lines.append("")
            lines.append(
                f"[{ 'PASS' if act['passed'] else 'FAIL' }] {act['act_id']} "
                f"- {act['title']}"
            )
            lines.append(f"    scenario: {act['scenario']}")
            if act.get("error"):
                lines.append(f"    ERROR: {act['error']}")
            for check in act["checks"]:
                marker = "PASS" if check["passed"] else "FAIL"
                detail = f" -- {check['detail']}" if check["detail"] else ""
                lines.append(f"    [{marker}] {check['name']}{detail}")
        lines.append("")
        lines.append(
            f"TOTAL: {summary['passed_checks']}/{summary['total_checks']} "
            f"checks passed; all_passed={summary['all_passed']}"
        )
        return "\n".join(lines) + "\n"

    def _write_evidence_readme(self, summary: dict[str, Any]) -> None:
        act_lines = []
        for act in summary["acts"]:
            act_lines.append(
                f"- `{act['act_id']}/` — {'PASS' if act['passed'] else 'FAIL'} "
                f"{act['title']}"
            )
        text = f"""# Undo-plan acceptance evidence (FB-20261207-WORK-57368)

Generated by `.venv/bin/python -m undo_plan_lab.matrix` at
{summary['generated_at']}.

Summary: **{summary['passed_checks']}/{summary['total_checks']} checks
passed**, all acts passed = `{summary['all_passed']}`.

- `report.json` / `report.txt` — machine- and human-readable check results.
- `<act>/Data.fs` (+ `.lock`, `.tmp`, `.index`) — the actual FileStorage
  database after the scenario; original transactions and object versions
  are preserved (append-only).
- `<act>/plan.json` — the portable, connection-independent undo plan.
- `<act>/result.json` — background executor result (committed/rejected).
- `<act>/executor.stdout.log` / `executor.stderr.log` — worker process logs.
- `<act>/verification.json` — reopened objects, undo history and all
  transaction/record details after execution.
- `<act>/fsdump.txt` — raw `fsdump` listing of every transaction record.
- `<act>/act-report.json` — per-act check list.

Acts:
{chr(10).join(act_lines)}

See `UNDO_PLAN.md` at the repository root for the design and reproduction
commands.
"""
        (self.evidence_root / "README.md").write_text(text, encoding="utf-8")

    # -- shared flow -------------------------------------------------------

    def _plan_and_execute(
        self,
        act_id: str,
        title: str,
        scenario: str,
        selectors: list[str],
        injection: dict[str, Any] | None,
    ) -> tuple[ActReport, dict[str, Any]]:
        report = ActReport(act_id=act_id, title=title, scenario=scenario)
        act_dir = self.evidence_root / act_id
        act_dir.mkdir(parents=True, exist_ok=True)

        self.log("")
        self.log(f"--- {act_id}: {title} ---")
        meta = W.create_world(act_dir)
        self.log(f"[seed] {meta['path']} alpha={meta['alpha_oid']} beta={meta['beta_oid']}")
        report.phases["world"] = meta
        report.artifacts.append(str(act_dir / "Data.fs"))

        # Connection A: the maintainer's planning connection.
        storage, db, conn_a = W.open_session(meta["path"])
        before = {
            "alpha": conn_a.root().alpha.value,
            "beta": conn_a.root().beta.value,
        }
        plan = undoplan.build_plan(
            storage,
            selectors,
            created_by="maintainer@local",
            note=f"matrix {act_id}",
        )
        plan_path = act_dir / "plan.json"
        plan.write(plan_path)
        self.log(
            f"[plan] {plan.plan_id} steps="
            f"{[step.description for step in plan.steps]} "
            f"related={plan.related_oids}"
        )
        report.phases["plan"] = {
            "plan_id": plan.plan_id,
            "plan_path": str(plan_path),
            "selectors": selectors,
            "before_values": before,
            "baseline_heads": {
                oid: binding.to_dict()
                for oid, binding in plan.baseline_heads.items()
            },
        }
        report.artifacts.append(str(plan_path))

        injection_record = None
        conn_b = None
        if injection is not None:
            # Connection B: a second, independent connection commits in the
            # window between plan selection and background execution.
            conn_b = db.open()
            injection_record = W.inject_commit(
                conn_b,
                object_attr=injection["object"],
                value=injection["value"],
                description=injection["description"],
                user=injection.get("user", "connection-2"),
            )
            injection_record["committed_tid"] = storage.lastTransaction().hex()
            self.log(
                f"[inject] connection-2 {injection_record['description']}: "
                f"{injection_record['object']}={injection_record['value']} "
                f"tid={injection_record['committed_tid']}"
            )
            report.phases["injection"] = injection_record

        # Release connections and then the FileStorage lock so the
        # background worker can open the same database.
        if conn_b is not None:
            conn_b.close()
        conn_a.close()
        db.close()

        worker = W.run_worker_subprocess(plan_path, act_dir)
        self.log(
            f"[execute] worker rc={worker['returncode']} "
            f"status={worker['result']['status'] if worker['result'] else 'MISSING'}"
            f" pid={worker['result']['pid'] if worker['result'] else '?'}"
        )
        report.phases["worker"] = {
            "returncode": worker["returncode"],
            "pid": worker["result"]["pid"] if worker["result"] else None,
            "result_path": worker["result_path"],
            "stderr_tail": worker["stderr"][-500:],
        }
        report.artifacts.extend(
            [
                str(act_dir / "result.json"),
                str(act_dir / "executor.stdout.log"),
                str(act_dir / "executor.stderr.log"),
            ]
        )

        verification = W.verify_world(meta["path"])
        (act_dir / "verification.json").write_text(
            json.dumps(verification, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        fsdump_rc = W.dump_fsdump(meta["path"], act_dir / "fsdump.txt")
        report.artifacts.append(str(act_dir / "verification.json"))
        report.artifacts.append(str(act_dir / "fsdump.txt"))
        self.log(f"[verify] reopened objects={verification['objects_reopened']}")
        self.log(f"[verify] fsdump rc={fsdump_rc}; evidence in {act_dir}")

        ctx = {
            "meta": meta,
            "plan": plan,
            "plan_path": plan_path,
            "before": before,
            "injection": injection_record,
            "worker": worker,
            "verification": verification,
            "fsdump_rc": fsdump_rc,
            "act_dir": act_dir,
        }
        return report, ctx

    def _check_plan_portability(self, report: ActReport, ctx: dict[str, Any]) -> None:
        plan = ctx["plan"]
        worker = ctx["worker"]
        result = worker["result"]
        report.check(
            "plan uses schema zodb-undo-plan/1",
            plan.schema == undoplan.PLAN_SCHEMA,
            plan.schema,
        )
        report.check(
            "plan document is JSON and travels via file",
            ctx["plan_path"].exists() and json.loads(ctx["plan_path"].read_text()),
            str(ctx["plan_path"]),
        )
        report.check(
            "executor is a separate background process (new connection)",
            result is not None and result.get("pid") not in (None, os.getpid()),
            f"worker_pid={result and result.get('pid')} runner_pid={os.getpid()}",
        )
        report.check(
            "worker wrote a result document",
            result is not None and Path(worker["result_path"]).exists(),
            worker["result_path"],
        )

    # -- acts --------------------------------------------------------------

    def act_01_unrelated(self) -> ActReport:
        report, ctx = self._plan_and_execute(
            act_id="01-unrelated-commit",
            title="Unrelated commit on the other object is tolerated",
            scenario=(
                "Two history-bearing objects alpha/beta and two connections; "
                "after the alpha-only plan is selected, connection 2 commits "
                "an independent change to beta before background execution."
            ),
            selectors=[W.DESC_ALPHA_BAD],
            injection={
                "object": "beta",
                "value": W.BETA_UNRELATED,
                "description": W.DESC_UNRELATED,
            },
        )
        self._check_plan_portability(report, ctx)

        meta = ctx["meta"]
        worker = ctx["worker"]
        result = worker["result"] or {}
        history = ctx["verification"]["history"]
        objects = ctx["verification"]["objects_reopened"]
        undo_txns = W.undo_transactions(history)
        desc_index = W.txn_by_description(history)

        report.check("executor exit code is 0", worker["returncode"] == 0,
                     f"rc={worker['returncode']}")
        report.check("plan result status is committed",
                     result.get("status") == "committed", str(result.get("status")))
        report.check("preflight recorded the unrelated new transaction",
                     any(t["description"] == W.DESC_UNRELATED
                         for t in result.get("preflight", {}).get(
                             "new_transactions_since_plan", [])),
                     str([t["description"] for t in result.get("preflight", {}).get(
                         "new_transactions_since_plan", [])]))
        report.check("preflight has no rejections", result.get("rejections") == [])

        report.check("exactly one undo transaction was written",
                     len(undo_txns) == 1, f"count={len(undo_txns)}")
        undo_txn = undo_txns[0] if undo_txns else None
        report.check(
            "result undo_tid matches the newest undo-history entry",
            undo_txn is not None
            and result.get("undo_tid") == undo_txn["tid"]
            and history["undo_info"][0]["tid"] == undo_txn["tid"]
            and history["undo_info"][0]["description"].startswith("undo-plan "),
            f"result={result.get('undo_tid')} history_top="
            f"{history['undo_info'][0]['tid'] if history['undo_info'] else None}",
        )
        report.check(
            "reopened alpha is restored to A-v1",
            objects["alpha"]["value"] == W.ALPHA_V1,
            objects["alpha"]["value"],
        )
        report.check(
            "reopened beta keeps the independent unrelated commit",
            objects["beta"]["value"] == W.BETA_UNRELATED,
            objects["beta"]["value"],
        )
        if undo_txn is not None:
            rec_oids = sorted(record["oid"] for record in undo_txn["records"])
            report.check(
                "undo transaction records touch only the related alpha oid",
                rec_oids == [meta["alpha_oid"]],
                str(rec_oids),
            )
            alpha_v1_tid = desc_index.get(W.DESC_ALPHA_V1, {}).get("tid")
            alpha_record = next(
                (r for r in undo_txn["records"] if r["oid"] == meta["alpha_oid"]),
                None,
            )
            report.check(
                "undo record points back to the preserved alpha-v1 version",
                alpha_record is not None
                and alpha_record["previous_tid"] == alpha_v1_tid,
                f"previous_tid={alpha_record and alpha_record['previous_tid']} "
                f"alpha-v1-tid={alpha_v1_tid}",
            )
        retained = {txn["description"] for txn in history["transactions"]}
        for description in (
            "initial database creation",
            W.DESC_INIT,
            W.DESC_ALPHA_V1,
            W.DESC_BETA_V1,
            W.DESC_ALPHA_BAD,
            W.DESC_BETA_BAD,
            W.DESC_UNRELATED,
        ):
            report.check(f"actual transaction retained in history: {description}",
                         description in retained)
        report.check(
            "raw fsdump evidence captured",
            ctx["fsdump_rc"] == 0 and (ctx["act_dir"] / "fsdump.txt").stat().st_size > 0,
        )
        return report

    def act_02_conflict(self) -> ActReport:
        report, ctx = self._plan_and_execute(
            act_id="02-conflicting-commit",
            title="New commit on a related object rejects the whole plan",
            scenario=(
                "Alpha-only plan selected from history; connection 2 then "
                "commits a new alpha version. Execution must reject the plan "
                "and write no undo transaction."
            ),
            selectors=[W.DESC_ALPHA_BAD],
            injection={
                "object": "alpha",
                "value": W.ALPHA_RIVAL,
                "description": W.DESC_CONFLICT_ALPHA,
            },
        )
        self._check_plan_portability(report, ctx)

        meta = ctx["meta"]
        worker = ctx["worker"]
        result = worker["result"] or {}
        history = ctx["verification"]["history"]
        objects = ctx["verification"]["objects_reopened"]
        undo_txns = W.undo_transactions(history)
        injection = ctx["injection"] or {}

        report.check("executor exit code is 2 (plan rejected)",
                     worker["returncode"] == undoplan.EXIT_REJECTED,
                     f"rc={worker['returncode']}")
        report.check("result status is rejected",
                     result.get("status") == "rejected", str(result.get("status")))
        rejections = result.get("rejections", [])
        related = [
            item for item in rejections
            if item.get("code") == undoplan.REASON_RELATED_ADVANCED
        ]
        report.check("one related-object-advanced rejection is reported",
                     len(related) == 1, json.dumps(rejections, ensure_ascii=False)[:400])
        if related:
            details = related[0]["details"]
            baseline = ctx["plan"].baseline_heads[meta["alpha_oid"]]
            report.check(
                "rejection binds alpha oid with expected baseline TID",
                details.get("oid") == meta["alpha_oid"]
                and details.get("expected_tid") == baseline.tid
                == meta["alpha_bad_tid"],
                f"details={details.get('oid')} {details.get('expected_tid')} "
                f"baseline={baseline.tid}",
            )
            report.check(
                "rejection reports the rival commit as the actual head TID",
                details.get("actual_tid") == injection.get("committed_tid"),
                f"actual={details.get('actual_tid')} "
                f"injection={injection.get('committed_tid')}",
            )
            report.check(
                "rejection details list the new alpha version",
                any(v.get("tid") == injection.get("committed_tid")
                    for v in details.get("new_versions", [])),
                json.dumps(details.get("new_versions"), ensure_ascii=False)[:300],
            )

        report.check("no undo transaction exists after rejection",
                     undo_txns == [], f"undo_count={len(undo_txns)}")
        report.check(
            "last transaction is the conflicting commit",
            history["transactions"][-1]["tid"] == injection.get("committed_tid")
            and history["transactions"][-1]["description"] == W.DESC_CONFLICT_ALPHA,
            history["transactions"][-1]["description"],
        )
        report.check(
            "transaction count unchanged by executor (7: creation+5 seed+rival)",
            len(history["transactions"]) == 7,
            f"count={len(history['transactions'])}",
        )
        report.check(
            "reopened alpha keeps the conflicting commit",
            objects["alpha"]["value"] == W.ALPHA_RIVAL,
            objects["alpha"]["value"],
        )
        report.check(
            "reopened beta is untouched at B-BAD",
            objects["beta"]["value"] == W.BETA_BAD,
            objects["beta"]["value"],
        )
        report.check(
            "storage last TID equals the rival commit TID (nothing appended)",
            history["last_tid"] == injection.get("committed_tid"),
            f"last={history['last_tid']} rival={injection.get('committed_tid')}",
        )
        return report

    def act_03_batch_success(self) -> ActReport:
        report, ctx = self._plan_and_execute(
            act_id="03-batch-success",
            title="Two-step batch undoes both transactions in one undo txn",
            scenario=(
                "Batch plan selects alpha-bad then beta-bad with no "
                "intervening commit; the single DB.undoMultiple call must "
                "commit one undo transaction covering both objects."
            ),
            selectors=[W.DESC_ALPHA_BAD, W.DESC_BETA_BAD],
            injection=None,
        )
        self._check_plan_portability(report, ctx)

        meta = ctx["meta"]
        worker = ctx["worker"]
        result = worker["result"] or {}
        history = ctx["verification"]["history"]
        objects = ctx["verification"]["objects_reopened"]
        undo_txns = W.undo_transactions(history)
        desc_index = W.txn_by_description(history)

        report.check("executor exit code is 0", worker["returncode"] == 0,
                     f"rc={worker['returncode']}")
        report.check("result status committed with 2 applied steps",
                     result.get("status") == "committed"
                     and len(result.get("applied", [])) == 2,
                     f"status={result.get('status')} applied={len(result.get('applied', []))}")
        report.check("exactly one undo transaction for the whole batch",
                     len(undo_txns) == 1, f"count={len(undo_txns)}")
        undo_txn = undo_txns[0] if undo_txns else None
        if undo_txn is not None:
            rec_oids = sorted(r["oid"] for r in undo_txn["records"])
            report.check(
                "single undo transaction covers both related objects",
                rec_oids == sorted([meta["alpha_oid"], meta["beta_oid"]]),
                str(rec_oids),
            )
            alpha_v1_tid = desc_index[W.DESC_ALPHA_V1]["tid"]
            beta_v1_tid = desc_index[W.DESC_BETA_V1]["tid"]
            prev_map = {r["oid"]: r["previous_tid"] for r in undo_txn["records"]}
            report.check(
                "alpha undo record references alpha-v1",
                prev_map.get(meta["alpha_oid"]) == alpha_v1_tid,
                f"prev={prev_map.get(meta['alpha_oid'])} expected={alpha_v1_tid}",
            )
            report.check(
                "beta undo record references beta-v1",
                prev_map.get(meta["beta_oid"]) == beta_v1_tid,
                f"prev={prev_map.get(meta['beta_oid'])} expected={beta_v1_tid}",
            )
            report.check(
                "result undo_tid is the batch undo transaction",
                result.get("undo_tid") == undo_txn["tid"],
                f"{result.get('undo_tid')} vs {undo_txn['tid']}",
            )
        report.check("reopened alpha restored to A-v1",
                     objects["alpha"]["value"] == W.ALPHA_V1, objects["alpha"]["value"])
        report.check("reopened beta restored to B-v1",
                     objects["beta"]["value"] == W.BETA_V1, objects["beta"]["value"])
        retained = {txn["description"] for txn in history["transactions"]}
        for description in (W.DESC_ALPHA_BAD, W.DESC_BETA_BAD,
                           W.DESC_ALPHA_V1, W.DESC_BETA_V1):
            report.check(f"selected original transaction retained: {description}",
                         description in retained)
        report.check(
            "total transactions = 7 (6 seed + 1 batch undo)",
            len(history["transactions"]) == 7,
            f"count={len(history['transactions'])}",
        )
        return report

    def act_04_batch_reject(self) -> ActReport:
        report, ctx = self._plan_and_execute(
            act_id="04-batch-reject-second-half",
            title="Second-half conflict rejects batch; first undo never lands",
            scenario=(
                "Batch [alpha-bad, beta-bad] is planned; connection 2 advances "
                "beta (the second step's object) before execution. Preflight "
                "must reject all steps atomically."
            ),
            selectors=[W.DESC_ALPHA_BAD, W.DESC_BETA_BAD],
            injection={
                "object": "beta",
                "value": W.BETA_BATCH_CONFLICT,
                "description": W.DESC_BATCH_CONFLICT_BETA,
            },
        )
        self._check_plan_portability(report, ctx)

        meta = ctx["meta"]
        worker = ctx["worker"]
        result = worker["result"] or {}
        history = ctx["verification"]["history"]
        objects = ctx["verification"]["objects_reopened"]
        undo_txns = W.undo_transactions(history)
        injection = ctx["injection"] or {}

        report.check("executor exit code is 2 (plan rejected)",
                     worker["returncode"] == undoplan.EXIT_REJECTED,
                     f"rc={worker['returncode']}")
        report.check("result status rejected",
                     result.get("status") == "rejected", str(result.get("status")))
        related = [
            item for item in result.get("rejections", [])
            if item.get("code") == undoplan.REASON_RELATED_ADVANCED
        ]
        report.check("rejection targets the second-half beta oid",
                     len(related) == 1
                     and related[0]["details"].get("oid") == meta["beta_oid"]
                     and related[0]["details"].get("expected_tid")
                     == meta["beta_bad_tid"]
                     and related[0]["details"].get("actual_tid")
                     == injection.get("committed_tid"),
                     json.dumps(result.get("rejections"), ensure_ascii=False)[:400])
        report.check("no undo transaction for either batch half",
                     undo_txns == [], f"undo_count={len(undo_txns)}")
        report.check(
            "alpha (first half) remains A-BAD: its undo was not persisted",
            objects["alpha"]["value"] == W.ALPHA_BAD,
            objects["alpha"]["value"],
        )
        report.check(
            "beta keeps the second-half conflicting commit",
            objects["beta"]["value"] == W.BETA_BATCH_CONFLICT,
            objects["beta"]["value"],
        )
        report.check(
            "last transaction is the beta conflict; storage not appended",
            history["last_tid"] == injection.get("committed_tid")
            and history["transactions"][-1]["description"]
            == W.DESC_BATCH_CONFLICT_BETA,
            f"last={history['last_tid']}",
        )
        report.check(
            "transaction count = 7 (6 seed + conflict, no undo)",
            len(history["transactions"]) == 7,
            f"count={len(history['transactions'])}",
        )
        return report

    def act_05_storage_rollback(self) -> ActReport:
        act_id = "05-storage-midbatch-rollback"
        report = ActReport(
            act_id=act_id,
            title="ZODB TPC rollback when the second undo step fails",
            scenario=(
                "Raw DB.undoMultiple([alpha-bad, beta-bad]) after a conflicting "
                "beta commit; the first undo stages successfully but the second "
                "raises MultipleUndoErrors inside one TPC transaction."
            ),
        )
        act_dir = self.evidence_root / act_id
        act_dir.mkdir(parents=True, exist_ok=True)
        self.log("")
        self.log(f"--- {act_id}: {report.title} ---")

        meta = W.create_world(act_dir)
        storage, db, conn_a = W.open_session(meta["path"])
        info = undoplan.undo_info_entries(storage)
        undo_id_by_desc = {entry["description"]: entry["undo_id"] for entry in info}

        conn_b = db.open()
        injection = W.inject_commit(
            conn_b,
            object_attr="beta",
            value=W.BETA_STORAGE_CONFLICT,
            description=W.DESC_STORAGE_CONFLICT,
        )
        injection["committed_tid"] = storage.lastTransaction().hex()
        self.log(f"[inject] {injection['description']} tid={injection['committed_tid']}")

        failure: str | None = None
        try:
            txn = transaction.get()
            txn.setUser("undo-worker", "/maint")
            txn.note("batch-attempt-rollback-proof")
            db.undoMultiple(
                [
                    undo_id_by_desc[W.DESC_ALPHA_BAD].encode("ascii"),
                    undo_id_by_desc[W.DESC_BETA_BAD].encode("ascii"),
                ],
                txn,
            )
            transaction.commit()
        except BaseException as exc:  # noqa: BLE001 - we assert on the failure
            failure = f"{type(exc).__module__}.{type(exc).__name__}: {exc}"
            self.log(f"[expected failure] {failure}")
            try:
                transaction.abort()
            except Exception:  # noqa: BLE001
                pass

        conn_b.close()
        conn_a.close()
        db.close()

        verification = W.verify_world(meta["path"])
        (act_dir / "verification.json").write_text(
            json.dumps(verification, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        W.dump_fsdump(meta["path"], act_dir / "fsdump.txt")
        history = verification["history"]
        objects = verification["objects_reopened"]

        report.phases["injection"] = injection
        report.phases["failure"] = failure
        report.artifacts = [
            str(act_dir / "Data.fs"),
            str(act_dir / "verification.json"),
            str(act_dir / "fsdump.txt"),
        ]

        report.check(
            "second undo step fails with UndoError/MultipleUndoErrors",
            failure is not None
            and ("MultipleUndoErrors" in failure or "UndoError" in failure),
            (failure or "no failure")[:300],
        )
        report.check(
            "failure names the conflicting beta oid 0x02 (alpha 0x01 passed)",
            failure is not None and "0x02" in failure,
            (failure or "")[:300],
        )
        report.check(
            "storage last TID unchanged after aborted batch",
            history["last_tid"] == injection["committed_tid"],
            f"last={history['last_tid']} rival={injection['committed_tid']}",
        )
        rollback_txns = [
            txn for txn in history["transactions"]
            if txn["description"] == "batch-attempt-rollback-proof"
        ]
        report.check(
            "no undo transaction for the aborted batch was appended",
            rollback_txns == [],
            f"matching={len(rollback_txns)}",
        )
        report.check(
            "reopened alpha still A-BAD (first-half undo rolled back)",
            objects["alpha"]["value"] == W.ALPHA_BAD,
            objects["alpha"]["value"],
        )
        report.check(
            "reopened beta keeps the storage conflict commit",
            objects["beta"]["value"] == W.BETA_STORAGE_CONFLICT,
            objects["beta"]["value"],
        )
        report.check(
            "transaction count = 7 (6 seed + conflict only)",
            len(history["transactions"]) == 7,
            f"count={len(history['transactions'])}",
        )
        return report


def main(argv: list[str] | None = None) -> int:
    evidence_root = W.EVIDENCE_ROOT
    if argv and "--evidence-dir" in argv:
        index = argv.index("--evidence-dir")
        evidence_root = Path(argv[index + 1])
    runner = MatrixRunner(evidence_root)
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
