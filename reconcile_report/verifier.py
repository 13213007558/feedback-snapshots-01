"""校验已发布/暂存工作簿可完整打开，并读回汇总与明细数据。"""

from __future__ import annotations

import zipfile
from xml.etree import ElementTree as ET

NS = {"main": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
REL_NS = {"rel": "http://schemas.openxmlformats.org/package/2006/relationships"}
R_ID_ATTR = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"

REQUIRED_PARTS = (
    "[Content_Types].xml",
    "_rels/.rels",
    "xl/workbook.xml",
    "xl/worksheets/sheet1.xml",
    "xl/worksheets/sheet2.xml",
)


class WorkbookVerifyError(RuntimeError):
    """工作簿无法作为完整 xlsx 打开或部件缺失。"""


def verify_openable(path: str) -> None:
    """确认文件是结构完整、CRC 校验通过的 zip 包且部件齐全。"""
    if not zipfile.is_zipfile(path):
        raise WorkbookVerifyError(f"不是有效的 xlsx(zip) 文件: {path}")
    with zipfile.ZipFile(path) as archive:
        bad = archive.testzip()
        if bad is not None:
            raise WorkbookVerifyError(f"zip 部件 CRC 校验失败: {bad}")
        names = set(archive.namelist())
        missing = [part for part in REQUIRED_PARTS if part not in names]
        if missing:
            raise WorkbookVerifyError(f"工作簿缺少必需部件: {missing}")
        sheet_names = read_sheet_names(archive)
        if sheet_names != ["汇总", "明细"]:
            raise WorkbookVerifyError(f"工作表名称/顺序异常: {sheet_names}")


def read_sheet_names(archive: zipfile.ZipFile) -> list[str]:
    root = ET.fromstring(archive.read("xl/workbook.xml"))
    return [sheet.attrib["name"] for sheet in root.findall(".//main:sheet", NS)]


def _load_shared_strings(archive: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in archive.namelist():
        return []
    root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
    strings = []
    for si in root.findall("main:si", NS):
        strings.append("".join(t.text or "" for t in si.findall(".//main:t", NS)))
    return strings


def _cell_value(cell: ET.Element, shared: list[str]) -> object:
    cell_type = cell.attrib.get("t")
    if cell_type == "inlineStr":
        node = cell.find("main:is/main:t", NS)
        return node.text if node is not None else ""
    value_node = cell.find("main:v", NS)
    if value_node is None:
        return ""
    raw = value_node.text
    if cell_type == "s":
        return shared[int(raw)]
    number = float(raw)
    return int(number) if number.is_integer() else number


def _sheet_targets_by_name(archive: zipfile.ZipFile) -> dict[str, str]:
    """按 workbook.xml 的 r:id 与 rels 映射，返回 工作表名 -> zip 内路径。"""
    workbook_root = ET.fromstring(archive.read("xl/workbook.xml"))
    rels_root = ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
    target_by_rid = {
        rel.attrib["Id"]: rel.attrib["Target"]
        for rel in rels_root.findall("rel:Relationship", REL_NS)
        if rel.attrib.get("Type", "").endswith("/worksheet")
    }
    result = {}
    for sheet in workbook_root.findall(".//main:sheet", NS):
        target = target_by_rid.get(sheet.attrib[R_ID_ATTR])
        if target:
            result[sheet.attrib["name"]] = "xl/" + target.lstrip("/")
    return result


def read_sheet_rows(path: str, sheet_name: str) -> list[list[object]]:
    """读回指定工作表的全部行列数据（含表头）。"""
    with zipfile.ZipFile(path) as archive:
        shared = _load_shared_strings(archive)
        targets = _sheet_targets_by_name(archive)
        if sheet_name not in targets:
            raise WorkbookVerifyError(f"找不到工作表: {sheet_name}")

        sheet_root = ET.fromstring(archive.read(targets[sheet_name]))
        rows: list[list[object]] = []
        for row in sheet_root.findall(".//main:sheetData/main:row", NS):
            values = [_cell_value(cell, shared) for cell in row.findall("main:c", NS)]
            rows.append(values)
        return rows
