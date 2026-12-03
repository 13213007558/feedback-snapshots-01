"""流水线封包与诊断策略的单元/集成测试（仅依赖标准库）。"""

from __future__ import annotations

import glob
import json
import os
import tempfile
import unittest
import zipfile

from reconcile_report import FaultKind, PackagingPolicy, ReportPipeline
from reconcile_report import sample_data, verifier
from reconcile_report.model import (
    ALL_DIAGNOSTICS,
    DIAGNOSTIC_PACKAGE_FILE,
    DIAGNOSTIC_ROW_TMP,
    DIAGNOSTIC_SHEET_STATE,
    DIAGNOSTIC_STAGED_WORKBOOK,
    DIAGNOSTIC_TRACEBACK,
    SheetStatus,
)


class PipelineTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="reconcile-test-")
        self.pipe = ReportPipeline(self.root)

    def published(self) -> str:
        return self.pipe.published_path

    def diag_files(self, run_id: str) -> list[str]:
        return sorted(
            os.path.basename(path)
            for path in glob.glob(os.path.join(self.pipe.diagnostics_dir, run_id, "*"))
        )


class SuccessPathTests(PipelineTestBase):
    def test_publishes_complete_workbook_and_cleans_tmp(self) -> None:
        receipt = self.pipe.run().as_dict()

        self.assertEqual(receipt["status"], "success")
        self.assertEqual(receipt["phase"], "done")
        self.assertTrue(os.path.exists(self.published()))
        verifier.verify_openable(self.published())
        self.assertEqual(receipt["tmp_files_remaining"], [])
        self.assertFalse(
            os.path.exists(os.path.join(self.pipe.staged_dir, "staged.xlsx"))
        )
        self.assertTrue(glob.glob(os.path.join(self.pipe.tmp_dir, "run-*")) == [])

    def test_published_data_matches_sample_input(self) -> None:
        self.pipe.run()
        summary = verifier.read_sheet_rows(self.published(), "汇总")
        detail = verifier.read_sheet_rows(self.published(), "明细")

        self.assertEqual(summary[0], list(sample_data.SUMMARY_HEADER))
        self.assertEqual(
            summary[1:], [list(row) for row in sample_data.build_summary_rows()]
        )
        self.assertEqual(len(detail) - 1, len(sample_data.DETAIL_ROWS))
        self.assertEqual(detail[1][0], "华东一部")
        # 汇总借贷平衡按部门核对。
        for dept, debit, credit, count in sample_data.build_summary_rows():
            row = next(r for r in summary[1:] if r[0] == dept)
            self.assertEqual((row[1], row[2], row[3]), (debit, credit, count))

    def test_workbook_zip_parts_complete(self) -> None:
        self.pipe.run()
        with zipfile.ZipFile(self.published()) as archive:
            names = archive.namelist()
            self.assertIn("xl/worksheets/sheet1.xml", names)
            self.assertIn("xl/worksheets/sheet2.xml", names)
            # constant_memory 下字符串以 inlineStr 内联存储。
            sheet2 = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
            self.assertIn('t="inlineStr"', sheet2)


class PackageMidwayFailureTests(PipelineTestBase):
    def setUp(self) -> None:
        super().setUp()
        self.baseline = self.pipe.run().as_dict()
        self.old_size = os.path.getsize(self.published())
        policy = PackagingPolicy(
            retain_sheets=frozenset({"汇总", "明细"}),
            diagnostics=ALL_DIAGNOSTICS,
            fault=FaultKind.PACKAGE_MIDWAY,
        )
        self.receipt = self.pipe.run(policy).as_dict()

    def test_failure_receipt_and_old_report_untouched(self) -> None:
        self.assertEqual(self.receipt["status"], "failed")
        self.assertEqual(self.receipt["phase"], "package")
        self.assertEqual(os.path.getsize(self.published()), self.old_size)
        verifier.verify_openable(self.published())
        self.assertTrue(self.receipt["can_rerun_same_input"])
        self.assertFalse(self.receipt["published_changed"])

    def test_sheet_states_reflect_midway_scene(self) -> None:
        states = {item["name"]: item for item in self.receipt["sheet_states"]}
        self.assertEqual(states["汇总"]["status"], SheetStatus.ROW_TMP_GONE.value)
        self.assertTrue(states["汇总"]["package_xml_path"])
        self.assertEqual(states["明细"]["status"], SheetStatus.ROWS_CLOSED.value)
        self.assertIsNone(states["明细"]["package_xml_path"])
        # 故障时刻明细的流式行临时文件确实还在磁盘上。
        detail_row_tmp = states["明细"]["row_tmp_path"]
        self.assertIn(detail_row_tmp, self.receipt["tmp_files_at_failure"])

    def test_approved_diagnostics_preserved_by_sheet(self) -> None:
        run_id = self.receipt["run_id"]
        files = self.diag_files(run_id)
        self.assertTrue(any(name.startswith("package_汇总_") for name in files))
        self.assertTrue(any(name.startswith("row_tmp_明细_") for name in files))
        self.assertIn("traceback.txt", files)
        self.assertIn("environment.json", files)
        self.assertIn("sheet_state.json", files)
        self.assertIn("staged.xlsx", files)
        with open(
            os.path.join(self.pipe.diagnostics_dir, run_id, "sheet_state.json"),
            encoding="utf-8",
        ) as handle:
            payload = json.load(handle)
        self.assertEqual(payload["retain_sheets"], sorted(["汇总", "明细"]))

    def test_tmp_cleanup_after_failure_keeps_only_diagnostics(self) -> None:
        self.assertEqual(self.receipt["tmp_files_remaining"], [])
        # 全诊断策略获准保留暂存工作簿：诊断目录留一份，staged/ 原件清掉。
        self.assertFalse(
            os.path.exists(os.path.join(self.pipe.staged_dir, "staged.xlsx"))
        )
        self.assertTrue(
            os.path.exists(
                os.path.join(
                    self.pipe.diagnostics_dir, self.receipt["run_id"], "staged.xlsx"
                )
            )
        )


class FinalConfirmFailureTests(PipelineTestBase):
    def test_confirm_failure_keeps_old_report_and_allowed_diagnostics(self) -> None:
        self.pipe.run()
        old_size = os.path.getsize(self.published())
        policy = PackagingPolicy(
            retain_sheets=frozenset({"汇总"}),
            diagnostics=frozenset(
                {
                    DIAGNOSTIC_TRACEBACK,
                    DIAGNOSTIC_SHEET_STATE,
                    DIAGNOSTIC_STAGED_WORKBOOK,
                }
            ),
            fault=FaultKind.FINAL_CONFIRM,
        )
        receipt = self.pipe.run(policy).as_dict()

        self.assertEqual(receipt["phase"], "confirm")
        self.assertEqual(receipt["status"], "failed")
        self.assertEqual(os.path.getsize(self.published()), old_size)
        verifier.verify_openable(self.published())
        self.assertTrue(receipt["can_rerun_same_input"])

        files = self.diag_files(receipt["run_id"])
        self.assertIn("staged.xlsx", files)
        self.assertIn("sheet_state.json", files)
        self.assertNotIn("environment.json", files)
        # 行临时文件未获准保留，且封包成功后已按阶段清理。
        self.assertFalse(any(name.startswith("row_tmp_") for name in files))
        self.assertEqual(receipt["tmp_files_remaining"], [])

    def test_disallowed_diagnostics_never_written(self) -> None:
        self.pipe.run()
        policy = PackagingPolicy(
            retain_sheets=frozenset({"汇总", "明细"}),
            diagnostics=frozenset({DIAGNOSTIC_TRACEBACK}),
            fault=FaultKind.PACKAGE_MIDWAY,
        )
        receipt = self.pipe.run(policy).as_dict()
        files = self.diag_files(receipt["run_id"])
        self.assertEqual(files, ["traceback.txt"])
        # 未获准保留暂存工作簿，失败后按清理时机删除。
        self.assertFalse(
            os.path.exists(os.path.join(self.pipe.staged_dir, "staged.xlsx"))
        )


class RerunTests(PipelineTestBase):
    def test_rerun_after_both_faults_republishes_same_data(self) -> None:
        first = self.pipe.run().as_dict()
        old_summary = verifier.read_sheet_rows(self.published(), "汇总")

        self.pipe.run(
            PackagingPolicy(
                retain_sheets=frozenset({"汇总", "明细"}),
                diagnostics=ALL_DIAGNOSTICS,
                fault=FaultKind.PACKAGE_MIDWAY,
            )
        )
        self.pipe.run(
            PackagingPolicy(
                retain_sheets=frozenset({"汇总"}),
                diagnostics=frozenset({DIAGNOSTIC_TRACEBACK, DIAGNOSTIC_SHEET_STATE}),
                fault=FaultKind.FINAL_CONFIRM,
            )
        )
        rerun = self.pipe.run().as_dict()

        self.assertEqual(rerun["status"], "success")
        self.assertEqual(rerun["input_fingerprint"], first["input_fingerprint"])
        verifier.verify_openable(self.published())
        self.assertEqual(
            verifier.read_sheet_rows(self.published(), "汇总"), old_summary
        )
        detail = verifier.read_sheet_rows(self.published(), "明细")
        self.assertEqual(len(detail) - 1, len(sample_data.DETAIL_ROWS))
        self.assertEqual(rerun["tmp_files_remaining"], [])

    def test_each_run_uses_isolated_tmp_dir(self) -> None:
        r1 = self.pipe.run().as_dict()
        r2 = self.pipe.run().as_dict()
        self.assertNotEqual(r1["run_id"], r2["run_id"])
        self.assertEqual(os.listdir(self.pipe.tmp_dir), [])


class PolicyValidationTests(unittest.TestCase):
    def test_unknown_diagnostic_rejected(self) -> None:
        with self.assertRaises(ValueError):
            PackagingPolicy(diagnostics=frozenset({"not_a_diag"}))

    def test_policy_defaults_to_text_diagnostics_only(self) -> None:
        policy = PackagingPolicy()
        self.assertTrue(policy.allows(DIAGNOSTIC_TRACEBACK))
        self.assertFalse(policy.allows(DIAGNOSTIC_ROW_TMP))
        self.assertFalse(policy.allows(DIAGNOSTIC_PACKAGE_FILE))
        self.assertFalse(policy.allows(DIAGNOSTIC_STAGED_WORKBOOK))
        self.assertTrue(policy.allows(DIAGNOSTIC_SHEET_STATE) is False)


if __name__ == "__main__":
    unittest.main()
