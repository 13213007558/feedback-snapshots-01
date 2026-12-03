"""自动对账报表流水线：构建、封包、确认发布三阶段。

设计要点：

* 只有封包成功且最终输出确认通过，才会把新成品发布到固定位置；
  任何失败都不会触碰已发布的旧报表。
* 流式行临时文件、待封包文件、已发布报表各有独立清理时机。
* 故障时按 ``PackagingPolicy`` 保留所选工作表状态与获准的诊断文件，
  并在回执中给出能否用同一批输入重跑的判断。
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import tempfile
import traceback
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

from . import sample_data, verifier
from .builder import build_workbook
from .instrumented import ReconcileWorkbook, list_tmp_files
from .model import (
    DIAGNOSTIC_ENVIRONMENT,
    DIAGNOSTIC_PACKAGE_FILE,
    DIAGNOSTIC_ROW_TMP,
    DIAGNOSTIC_SHEET_STATE,
    DIAGNOSTIC_STAGED_WORKBOOK,
    DIAGNOSTIC_TRACEBACK,
    FaultKind,
    PackagingFailure,
    PackagingPolicy,
    Phase,
)

STAGED_NAME = "staged.xlsx"
RECEIPT_NAME = "receipt.json"


@dataclass
class RunReceipt:
    """一次运行的结构化回执，同时落盘为 JSON。"""

    run_id: str
    started_at: str
    finished_at: str
    input_fingerprint: str
    status: str
    phase: str
    fault: Optional[str]
    error_message: Optional[str]
    can_rerun_same_input: bool
    rerun_reason: str
    published_path: Optional[str]
    published_changed: bool
    sheet_states: list[dict]
    tmp_files_at_failure: list[str]
    diagnostics_written: list[dict]
    verify: Optional[dict] = None
    tmp_files_remaining: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


class ReportPipeline:
    """对账报表生成流水线。

    Args:
        work_root: 运行根目录，内含 tmp/、staged/、published/、receipts/、diagnostics/。
        published_name: 固定位置上的成品文件名。
    """

    def __init__(
        self, work_root: str, published_name: str = "reconciliation.xlsx"
    ) -> None:
        self.work_root = os.path.abspath(work_root)
        self.tmp_dir = os.path.join(self.work_root, "tmp")
        self.staged_dir = os.path.join(self.work_root, "staged")
        self.published_dir = os.path.join(self.work_root, "published")
        self.receipts_dir = os.path.join(self.work_root, "receipts")
        self.diagnostics_dir = os.path.join(self.work_root, "diagnostics")
        for directory in (
            self.tmp_dir,
            self.staged_dir,
            self.published_dir,
            self.receipts_dir,
            self.diagnostics_dir,
        ):
            os.makedirs(directory, exist_ok=True)
        self.published_path = os.path.join(self.published_dir, published_name)

    def run(self, policy: Optional[PackagingPolicy] = None) -> RunReceipt:
        policy = policy or PackagingPolicy()
        run_id = (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            + "-"
            + uuid.uuid4().hex[:8]
        )
        context = _RunContext(run_id, policy)

        try:
            self._build_and_package(context)
            self._confirm_and_publish(context)
            context.phase = Phase.DONE
            context.status = "success"
            context.can_rerun_same_input = False
            context.rerun_reason = "本次已成功发布，无需重跑"
        except PackagingFailure as exc:
            context.phase = (
                Phase.CONFIRM if exc.kind == FaultKind.FINAL_CONFIRM else Phase.PACKAGE
            )
            self._handle_failure(context, exc)
        except Exception as exc:  # noqa: BLE001 - 回执需覆盖任何未预期故障
            context.phase = context.phase or Phase.BUILD
            self._handle_failure(context, exc)

        context.finished_at = datetime.now(timezone.utc).isoformat()
        self._cleanup_tmp(context)
        receipt = self._build_receipt(context)
        self._write_receipt(receipt)
        return receipt

    # ------------------------------------------------------------------ build
    def _build_and_package(self, context: "_RunContext") -> None:
        context.phase = Phase.BUILD
        context.run_tmp = tempfile.mkdtemp(
            prefix=f"run-{context.run_id}-", dir=self.tmp_dir
        )
        staged_path = os.path.join(self.staged_dir, STAGED_NAME)
        if os.path.exists(staged_path):
            os.remove(staged_path)

        workbook = ReconcileWorkbook(staged_path, context.run_tmp, context.policy)
        context.workbook = workbook
        context.staged_path = staged_path

        build_workbook(workbook)
        context.phase = Phase.PACKAGE
        context.snapshot_before_close = workbook.current_tmp_files()
        workbook.close()
        context.workbook = None
        context.sheet_states = list(workbook.sheet_states.values())
        context.tmp_files_at_failure = sorted(workbook.current_tmp_files())

        if not os.path.exists(staged_path) or os.path.getsize(staged_path) == 0:
            raise PackagingFailure(
                FaultKind.PACKAGE_MIDWAY, "封包结束但暂存工作簿缺失或为空"
            )

    # ---------------------------------------------------------------- confirm
    def _confirm_and_publish(self, context: "_RunContext") -> None:
        context.phase = Phase.CONFIRM
        if context.policy.fault == FaultKind.FINAL_CONFIRM:
            # 校验已可执行；在替换固定位置前制造最终确认故障，
            # 保证旧成品完全不被触碰。
            verifier.verify_openable(context.staged_path)
            raise PackagingFailure(
                FaultKind.FINAL_CONFIRM,
                "最终输出确认受控故障：暂存工作簿已就绪但拒绝发布",
            )

        verifier.verify_openable(context.staged_path)
        context.verify_info = self._verify_data(context.staged_path)

        published_existed = os.path.exists(self.published_path)
        if published_existed:
            context.previous_published_size = os.path.getsize(self.published_path)
        os.replace(context.staged_path, self.published_path)
        context.published_changed = True
        verifier.verify_openable(self.published_path)

    @staticmethod
    def _verify_data(path: str) -> dict:
        summary = verifier.read_sheet_rows(path, "汇总")
        detail = verifier.read_sheet_rows(path, "明细")
        return {
            "summary_rows": summary,
            "detail_rows": detail,
            "summary_data_rows": len(summary) - 1,
            "detail_data_rows": len(detail) - 1,
        }

    # ---------------------------------------------------------------- failure
    def _handle_failure(self, context: "_RunContext", exc: Exception) -> None:
        context.status = "failed"
        context.error_message = str(exc)
        context.traceback_text = "".join(
            traceback.format_exception(type(exc), exc, exc.__traceback__)
        )
        if context.workbook is not None:
            context.sheet_states = list(context.workbook.sheet_states.values())
            context.tmp_files_at_failure = sorted(context.workbook.current_tmp_files())
            # 关闭仍打开的行临时文件句柄，但不删除任何文件，
            # 保留与否交给策略决定。
            for state in context.sheet_states:
                self._safe_close_row_fh(context.workbook, state.name)
            context.workbook = None
        else:
            context.tmp_files_at_failure = sorted(
                list_tmp_files(context.run_tmp or self.tmp_dir)
            )

        self._write_diagnostics(context, exc)
        context.can_rerun_same_input, context.rerun_reason = self._assess_rerun(context)

    @staticmethod
    def _safe_close_row_fh(workbook: ReconcileWorkbook, sheet_name: str) -> None:
        worksheet = next(
            (w for w in workbook.worksheets_objs if w.name == sheet_name), None
        )
        if worksheet is not None and not getattr(worksheet, "row_data_fh_closed", True):
            worksheet._opt_close()

    def _assess_rerun(self, context: "_RunContext") -> tuple[bool, str]:
        published_intact = os.path.exists(self.published_path)
        try:
            if published_intact:
                verifier.verify_openable(self.published_path)
                published_ok = True
            else:
                published_ok = False
        except verifier.WorkbookVerifyError:
            published_ok = False

        staged_ready = bool(context.staged_path and os.path.exists(context.staged_path))
        if context.phase == Phase.PACKAGE:
            reason = (
                "封包未完成，固定位置旧成品仍完整可读；"
                "清理本运行残留后可用同一批输入整体重跑"
            )
            return True, reason
        if context.phase == Phase.CONFIRM and staged_ready and published_ok:
            return True, "暂存工作簿已通过校验且旧成品完好，可用同一批输入重跑发布"
        if context.phase == Phase.CONFIRM and not published_ok:
            return False, "固定位置成品不可读，重跑前需先恢复成品"
        return True, "可清理残留后用同一批输入重跑"

    # ------------------------------------------------------------ diagnostics
    def _write_diagnostics(self, context: "_RunContext", exc: Exception) -> None:
        diag_root = os.path.join(self.diagnostics_dir, context.run_id)
        os.makedirs(diag_root, exist_ok=True)
        policy = context.policy

        if policy.allows(DIAGNOSTIC_TRACEBACK):
            self._write_text(
                os.path.join(diag_root, "traceback.txt"), context.traceback_text
            )
            context.diagnostics_written.append(
                {
                    "kind": DIAGNOSTIC_TRACEBACK,
                    "path": os.path.join(diag_root, "traceback.txt"),
                }
            )

        if policy.allows(DIAGNOSTIC_ENVIRONMENT):
            env_path = os.path.join(diag_root, "environment.json")
            self._write_text(
                env_path,
                json.dumps(
                    self._environment_snapshot(context), ensure_ascii=False, indent=2
                ),
            )
            context.diagnostics_written.append(
                {"kind": DIAGNOSTIC_ENVIRONMENT, "path": env_path}
            )

        if policy.allows(DIAGNOSTIC_SHEET_STATE):
            state_path = os.path.join(diag_root, "sheet_state.json")
            payload = {
                "retain_sheets": sorted(policy.retain_sheets),
                "sheets": [state.as_dict() for state in context.sheet_states],
            }
            self._write_text(
                state_path, json.dumps(payload, ensure_ascii=False, indent=2)
            )
            context.diagnostics_written.append(
                {"kind": DIAGNOSTIC_SHEET_STATE, "path": state_path}
            )

        self._retain_sheet_files(context, diag_root)
        self._retain_staged_workbook(context, diag_root)

    def _retain_sheet_files(self, context: "_RunContext", diag_root: str) -> None:
        policy = context.policy
        for state in context.sheet_states:
            if not policy.retains_sheet(state.name):
                continue
            if (
                policy.allows(DIAGNOSTIC_ROW_TMP)
                and state.row_tmp_path
                and os.path.exists(state.row_tmp_path)
            ):
                target = os.path.join(
                    diag_root,
                    f"row_tmp_{state.name}_{os.path.basename(state.row_tmp_path)}",
                )
                shutil.copy2(state.row_tmp_path, target)
                context.diagnostics_written.append(
                    {"kind": DIAGNOSTIC_ROW_TMP, "sheet": state.name, "path": target}
                )
            if (
                policy.allows(DIAGNOSTIC_PACKAGE_FILE)
                and state.package_xml_path
                and os.path.exists(state.package_xml_path)
            ):
                target = os.path.join(
                    diag_root,
                    f"package_{state.name}_{os.path.basename(state.package_xml_path)}",
                )
                shutil.copy2(state.package_xml_path, target)
                context.diagnostics_written.append(
                    {
                        "kind": DIAGNOSTIC_PACKAGE_FILE,
                        "sheet": state.name,
                        "path": target,
                    }
                )

    def _retain_staged_workbook(self, context: "_RunContext", diag_root: str) -> None:
        policy = context.policy
        if not policy.allows(DIAGNOSTIC_STAGED_WORKBOOK):
            return
        if context.staged_path and os.path.exists(context.staged_path):
            target = os.path.join(diag_root, STAGED_NAME)
            shutil.copy2(context.staged_path, target)
            context.diagnostics_written.append(
                {"kind": DIAGNOSTIC_STAGED_WORKBOOK, "path": target}
            )

    def _environment_snapshot(self, context: "_RunContext") -> dict:
        return {
            "run_id": context.run_id,
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cwd": os.getcwd(),
            "run_tmp": context.run_tmp,
            "staged_path": context.staged_path,
            "published_path": self.published_path,
            "published_exists": os.path.exists(self.published_path),
            "disk_free_bytes": shutil.disk_usage(self.work_root).free,
            "tmp_files_at_failure": context.tmp_files_at_failure,
        }

    # ---------------------------------------------------------------- cleanup
    def _cleanup_tmp(self, context: "_RunContext") -> None:
        """按文件种类的各自时机清理本运行的临时文件。

        * 行临时文件与待封包文件：运行收尾时统一清理；成功路径下库在
          封包装配/写入 zip 时已自行删除，这里只兜底失败残留。
        * 暂存工作簿：成功发布后已被 ``os.replace`` 移走；失败时若未获准
          作为诊断保留，则在此删除。
        已发布报表永不被本方法删除。
        """
        if context.run_tmp and os.path.isdir(context.run_tmp):
            shutil.rmtree(context.run_tmp, ignore_errors=True)

        if context.status == "failed":
            # 获准保留时，暂存簿已复制进诊断目录；无论是否获准，
            # staged/ 下的原件都要在运行收尾时清掉。
            if context.staged_path and os.path.exists(context.staged_path):
                os.remove(context.staged_path)

        context.tmp_files_remaining = sorted(
            list_tmp_files(context.run_tmp) if context.run_tmp else []
        )
        if os.path.isdir(self.tmp_dir):
            for name in os.listdir(self.tmp_dir):
                path = os.path.join(self.tmp_dir, name)
                if os.path.isfile(path):
                    context.tmp_files_remaining.append(path)
        context.tmp_files_remaining = sorted(set(context.tmp_files_remaining))

    # ---------------------------------------------------------------- receipt
    def _build_receipt(self, context: "_RunContext") -> RunReceipt:
        published_changed = context.published_changed
        return RunReceipt(
            run_id=context.run_id,
            started_at=context.started_at,
            finished_at=context.finished_at,
            input_fingerprint=sample_data.input_fingerprint(),
            status=context.status,
            phase=context.phase.value
            if isinstance(context.phase, Phase)
            else str(context.phase),
            fault=context.policy.fault.value if context.policy.fault else None,
            error_message=context.error_message,
            can_rerun_same_input=context.can_rerun_same_input,
            rerun_reason=context.rerun_reason,
            published_path=self.published_path
            if os.path.exists(self.published_path)
            else None,
            published_changed=published_changed,
            sheet_states=[state.as_dict() for state in context.sheet_states],
            tmp_files_at_failure=context.tmp_files_at_failure,
            diagnostics_written=context.diagnostics_written,
            verify=context.verify_info,
            tmp_files_remaining=context.tmp_files_remaining,
        )

    def _write_receipt(self, receipt: RunReceipt) -> None:
        path = os.path.join(self.receipts_dir, f"{receipt.run_id}.json")
        self._write_text(
            path, json.dumps(receipt.as_dict(), ensure_ascii=False, indent=2)
        )
        latest = os.path.join(self.receipts_dir, RECEIPT_NAME)
        self._write_text(
            latest, json.dumps(receipt.as_dict(), ensure_ascii=False, indent=2)
        )

    @staticmethod
    def _write_text(path: str, text: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)


class _RunContext:
    """单次运行的可变上下文（内部使用）。"""

    def __init__(self, run_id: str, policy: PackagingPolicy) -> None:
        self.run_id = run_id
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.finished_at = ""
        self.policy = policy
        self.phase: Phase | str = Phase.BUILD
        self.status = "running"
        self.run_tmp: Optional[str] = None
        self.staged_path: Optional[str] = None
        self.workbook: Optional[ReconcileWorkbook] = None
        self.sheet_states = []
        self.tmp_files_at_failure: list[str] = []
        self.tmp_files_remaining: list[str] = []
        self.error_message: Optional[str] = None
        self.traceback_text = ""
        self.diagnostics_written: list[dict] = []
        self.can_rerun_same_input = False
        self.rerun_reason = ""
        self.published_changed = False
        self.previous_published_size: Optional[int] = None
        self.verify_info: Optional[dict] = None
