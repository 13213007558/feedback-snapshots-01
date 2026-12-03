"""带处理状态遥测与受控故障注入的 XlsxWriter 子类。

只通过公开的 ``_get_packager`` 扩展点协作，不修改 XlsxWriter 源码。
临时文件名通过对工作目录前后快照获得，避免依赖库内部实现细节。
"""

from __future__ import annotations

import os
from typing import Callable, Optional

import xlsxwriter
from xlsxwriter.packager import Packager

from .model import FaultKind, PackagingFailure, SheetState, SheetStatus


def list_tmp_files(tmpdir: str) -> set[str]:
    """列出工作目录内的全部临时文件（绝对路径）。"""
    if not tmpdir or not os.path.isdir(tmpdir):
        return set()
    return {
        os.path.join(tmpdir, name)
        for name in os.listdir(tmpdir)
        if os.path.isfile(os.path.join(tmpdir, name))
    }


class TrackingPackager(Packager):
    """记录待封包文件创建过程，并可在两个工作表之间中断封包。"""

    def __init__(
        self,
        on_progress: Optional[Callable[[list[tuple[str, str]], bool], None]] = None,
        fail_between_sheets: bool = False,
    ) -> None:
        super().__init__()
        self._on_progress = on_progress
        self._fail_between_sheets = fail_between_sheets

    def _write_worksheet_files(self) -> None:
        if not self._fail_between_sheets:
            super()._write_worksheet_files()
            if self._on_progress is not None:
                self._on_progress(list(self.filenames), False)
            return

        # 故障模式：逐个装配工作表，汇总封包后、明细封包前中断，
        # 复现“汇总已进入归档、明细封包失败”的现场。
        index = 1
        worksheets = [
            sheet for sheet in self.workbook.worksheets() if not sheet.is_chartsheet
        ]
        for position, worksheet in enumerate(worksheets):
            worksheet._opt_reopen()
            worksheet._write_single_row()
            worksheet._set_xml_writer(
                self._filename("xl/worksheets/sheet" + str(index) + ".xml")
            )
            worksheet._assemble_xml_file()
            index += 1
            if self._on_progress is not None:
                self._on_progress(list(self.filenames), position == 0)
            if worksheet.name == "汇总":
                raise PackagingFailure(
                    FaultKind.PACKAGE_MIDWAY,
                    "封包中途受控故障：汇总已封包，明细尚未封包",
                )


class ReconcileWorkbook(xlsxwriter.Workbook):
    """记录两个工作表处理状态、支持封包中途故障的工作簿。"""

    def __init__(self, filename: str, tmpdir: str, policy, options=None) -> None:
        options = dict(options or {})
        options["constant_memory"] = True
        options["tmpdir"] = tmpdir
        super().__init__(filename, options)
        self._policy = policy
        self._tmpdir = tmpdir
        self.sheet_states: dict[str, SheetState] = {}
        self._fail_packaging = policy.fault == FaultKind.PACKAGE_MIDWAY

    def _get_packager(self):
        return TrackingPackager(
            on_progress=self._record_packager_progress,
            fail_between_sheets=self._fail_packaging,
        )

    def register_sheet(self, name: str) -> tuple[SheetState, set[str]]:
        """登记工作表并捕获其行临时文件路径。"""
        before = list_tmp_files(self._tmpdir)
        state = SheetState(name=name, status=SheetStatus.STREAMING)
        self.sheet_states[name] = state
        return state, before

    def bind_row_tmp(self, state: SheetState, before: set[str]) -> None:
        """工作表创建后，比对目录快照绑定行临时文件。"""
        created = list_tmp_files(self._tmpdir) - before
        if created:
            state.row_tmp_path = next(iter(created))

    def mark_rows_closed(self, state: SheetState) -> None:
        if state.status == SheetStatus.STREAMING:
            state.status = SheetStatus.ROWS_CLOSED

    def _record_packager_progress(
        self, filenames: list[tuple[str, str]], mid_fault: bool
    ) -> None:
        sheet_order = {name: idx for idx, name in enumerate(("汇总", "明细"))}
        xml_by_sheet: dict[str, str] = {}
        for os_filename, xml_filename, _is_binary in filenames:
            for sheet_name, order in sheet_order.items():
                if xml_filename == f"xl/worksheets/sheet{order + 1}.xml":
                    xml_by_sheet[sheet_name] = os_filename

        for name, state in self.sheet_states.items():
            state.package_xml_path = xml_by_sheet.get(name)
            row_gone = not state.row_tmp_path or not os.path.exists(state.row_tmp_path)
            if state.package_xml_path and row_gone:
                state.status = SheetStatus.ROW_TMP_GONE
            elif state.package_xml_path:
                state.status = SheetStatus.PACKAGED
            elif not row_gone:
                state.status = SheetStatus.ROWS_CLOSED

    def current_tmp_files(self) -> set[str]:
        return list_tmp_files(self._tmpdir)
