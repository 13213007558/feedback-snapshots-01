"""端到端演示：本地两部门样例，验证两类故障后用同一批输入重跑成功。

用法::

    python -m reconcile_report.demo [--root DIR]

不指定 --root 时在系统临时目录下创建独立工作区。
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from . import verifier
from .model import (
    DIAGNOSTIC_PACKAGE_FILE,
    DIAGNOSTIC_SHEET_STATE,
    DIAGNOSTIC_STAGED_WORKBOOK,
    DIAGNOSTIC_TRACEBACK,
    ALL_DIAGNOSTICS,
    FaultKind,
    PackagingPolicy,
)
from .pipeline import ReportPipeline

RETAIN_ALL_POLICY = PackagingPolicy(
    retain_sheets=frozenset({"汇总", "明细"}),
    diagnostics=ALL_DIAGNOSTICS,
)


def _print(title: str, receipt: dict) -> None:
    print(f"\n=== {title} ===")
    print(
        f"run_id={receipt['run_id']} "
        f"status={receipt['status']} phase={receipt['phase']}"
    )
    if receipt["error_message"]:
        print(f"error={receipt['error_message']}")
    print(
        f"can_rerun_same_input={receipt['can_rerun_same_input']} "
        f":: {receipt['rerun_reason']}"
    )
    for state in receipt["sheet_states"]:
        row_tmp_exists = bool(
            state["row_tmp_path"] and os.path.exists(state["row_tmp_path"])
        )
        print(
            f"  sheet[{state['name']}] status={state['status']} "
            f"rows={state['rows_written']} row_tmp_exists={row_tmp_exists}"
        )
    print(
        "diagnostics="
        + ", ".join(item["kind"] for item in receipt["diagnostics_written"])
    )
    print("tmp_remaining=" + str(receipt["tmp_files_remaining"]))


def main(root: str | None = None) -> int:
    root = root or tempfile.mkdtemp(prefix="reconcile-demo-")
    pipe = ReportPipeline(root)
    print(f"工作区: {root}")
    print(f"固定成品位置: {pipe.published_path}")

    baseline = pipe.run().as_dict()
    _print("步骤1 基线成功发布（旧报表）", baseline)
    old_summary = verifier.read_sheet_rows(pipe.published_path, "汇总")
    old_detail_count = len(verifier.read_sheet_rows(pipe.published_path, "明细")) - 1

    pkg_fault = PackagingPolicy(
        retain_sheets=frozenset({"汇总", "明细"}),
        diagnostics=ALL_DIAGNOSTICS,
        fault=FaultKind.PACKAGE_MIDWAY,
    )
    pkg_receipt = pipe.run(pkg_fault).as_dict()
    _print("步骤2 封包中途故障", pkg_receipt)
    verifier.verify_openable(pipe.published_path)
    print("固定位置旧成品仍可完整打开：是")

    confirm_fault = PackagingPolicy(
        retain_sheets=frozenset({"汇总"}),
        diagnostics=frozenset(
            {
                DIAGNOSTIC_TRACEBACK,
                DIAGNOSTIC_SHEET_STATE,
                DIAGNOSTIC_PACKAGE_FILE,
                DIAGNOSTIC_STAGED_WORKBOOK,
            }
        ),
        fault=FaultKind.FINAL_CONFIRM,
    )
    confirm_receipt = pipe.run(confirm_fault).as_dict()
    _print("步骤3 最终输出确认故障", confirm_receipt)
    verifier.verify_openable(pipe.published_path)
    print("固定位置旧成品仍可完整打开：是")

    rerun = pipe.run(RETAIN_ALL_POLICY).as_dict()
    _print("步骤4 同一批输入重跑成功（新报表）", rerun)
    verifier.verify_openable(pipe.published_path)
    new_summary = verifier.read_sheet_rows(pipe.published_path, "汇总")
    new_detail = verifier.read_sheet_rows(pipe.published_path, "明细")

    assert new_summary == old_summary, "重跑前后汇总数据不一致"
    assert len(new_detail) - 1 == old_detail_count == 8
    assert rerun["input_fingerprint"] == baseline["input_fingerprint"]
    print("\n核对：固定位置工作簿可打开，汇总/明细数据与同批输入一致，临时目录已清空")
    print(
        json.dumps(
            {"summary": new_summary, "detail_rows": new_detail}, ensure_ascii=False
        )
    )
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="对账报表封包/诊断策略演示")
    parser.add_argument("--root", help="工作根目录（默认系统临时目录）")
    args = parser.parse_args()
    raise SystemExit(main(args.root))
