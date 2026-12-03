"""用 constant_memory 模式按“先汇总、后明细”流式写工作簿。"""

from __future__ import annotations

from . import sample_data
from .instrumented import ReconcileWorkbook


def build_workbook(workbook: ReconcileWorkbook) -> None:
    """创建并填充汇总、明细两个工作表。

    顺序固定：先写“汇总”，再写“明细”。每个工作表写完后立即关闭其
    行临时文件句柄（XlsxWriter 在封包装配时才读取并删除该文件）。
    """
    _write_summary(workbook)
    _write_detail(workbook)


def _write_summary(workbook: ReconcileWorkbook) -> None:
    state, before = workbook.register_sheet("汇总")
    worksheet = workbook.add_worksheet("汇总")
    workbook.bind_row_tmp(state, before)

    bold = workbook.add_format({"bold": True})
    for col, value in enumerate(sample_data.SUMMARY_HEADER):
        worksheet.write(0, col, value, bold)

    rows = sample_data.build_summary_rows()
    for row_idx, row in enumerate(rows, start=1):
        for col, value in enumerate(row):
            worksheet.write(row_idx, col, value)
    state.rows_written = len(rows)

    workbook.mark_rows_closed(state)


def _write_detail(workbook: ReconcileWorkbook) -> None:
    state, before = workbook.register_sheet("明细")
    worksheet = workbook.add_worksheet("明细")
    workbook.bind_row_tmp(state, before)

    bold = workbook.add_format({"bold": True})
    for col, value in enumerate(sample_data.DETAIL_HEADER):
        worksheet.write(0, col, value, bold)

    rows = sample_data.build_detail_rows()
    for row_idx, row in enumerate(rows, start=1):
        for col, value in enumerate(row):
            worksheet.write(row_idx, col, value)
    state.rows_written = len(rows)

    workbook.mark_rows_closed(state)
