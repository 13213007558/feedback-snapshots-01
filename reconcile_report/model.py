"""自动对账报表的领域模型：阶段、工作表状态与可选策略。

策略对象控制两件事：

* 封包故障时保留哪些工作表的处理状态（行临时文件/待封包 XML）；
* 哪些诊断文件获准落盘。未明确获准的诊断一律不写出。
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Optional


class Phase(str, enum.Enum):
    """报表生成流水线的阶段，按日常“先汇总、后明细”的顺序排列。"""

    BUILD = "build"  # constant_memory 流式写入两个工作表
    PACKAGE = "package"  # 收集待封包文件并关闭工作簿
    CONFIRM = "confirm"  # 校验最终输出并发布到固定位置
    DONE = "done"


class SheetStatus(str, enum.Enum):
    """单个工作表在故障时刻可观察到的处理状态。"""

    STREAMING = "streaming"  # 行临时文件仍在写入
    ROWS_CLOSED = "rows_closed"  # 行临时文件已关闭，等待封包
    PACKAGED = "packaged"  # 已生成待封包工作表 XML
    ROW_TMP_GONE = "row_tmp_gone"  # 行临时文件已按阶段清理
    FAILED = "failed"  # 该表处理过程中出错


class FaultKind(str, enum.Enum):
    """验证用的两类受控故障。"""

    PACKAGE_MIDWAY = "package_midway"  # 封包中途失败
    FINAL_CONFIRM = "final_confirm"  # 最终输出确认时失败


#: 可被策略保留的诊断种类。
DIAGNOSTIC_TRACEBACK = "traceback"  # 异常堆栈文本
DIAGNOSTIC_ENVIRONMENT = "environment"  # 运行环境与磁盘快照 JSON
DIAGNOSTIC_SHEET_STATE = "sheet_state"  # 所选工作表的处理状态 JSON
DIAGNOSTIC_ROW_TMP = "row_tmp"  # 流式行临时文件
DIAGNOSTIC_PACKAGE_FILE = "package_file"  # 待封包 XML 临时文件
DIAGNOSTIC_STAGED_WORKBOOK = "staged_workbook"  # 未发布的暂存工作簿

ALL_DIAGNOSTICS = frozenset(
    {
        DIAGNOSTIC_TRACEBACK,
        DIAGNOSTIC_ENVIRONMENT,
        DIAGNOSTIC_SHEET_STATE,
        DIAGNOSTIC_ROW_TMP,
        DIAGNOSTIC_PACKAGE_FILE,
        DIAGNOSTIC_STAGED_WORKBOOK,
    }
)

#: 默认可写出的诊断：只含文本类回执信息，不含业务数据文件。
DEFAULT_DIAGNOSTICS = frozenset({DIAGNOSTIC_TRACEBACK, DIAGNOSTIC_ENVIRONMENT})


@dataclass(frozen=True)
class PackagingPolicy:
    """可选的封包与诊断策略。

    Args:
        retain_sheets: 故障时保留处理状态的工作表名称（“汇总”/“明细”）。
        diagnostics: 获准落盘的诊断种类；未列出的种类一律不写出。
        fault: 验证用受控故障，日常运行为 ``None``。
    """

    retain_sheets: frozenset[str] = frozenset()
    diagnostics: frozenset[str] = field(default_factory=lambda: DEFAULT_DIAGNOSTICS)
    fault: Optional[FaultKind] = None

    def __post_init__(self) -> None:
        unknown = set(self.diagnostics) - ALL_DIAGNOSTICS
        if unknown:
            raise ValueError(f"未知诊断种类: {sorted(unknown)}")
        if self.fault is not None and not isinstance(self.fault, FaultKind):
            raise ValueError("fault 必须是 FaultKind 或 None")

    def allows(self, diagnostic: str) -> bool:
        return diagnostic in self.diagnostics

    def retains_sheet(self, sheet_name: str) -> bool:
        return sheet_name in self.retain_sheets


@dataclass
class SheetState:
    """单个工作表在某个时刻的可观察处理状态。"""

    name: str
    status: SheetStatus
    row_tmp_path: Optional[str] = None
    package_xml_path: Optional[str] = None
    rows_written: int = 0

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status.value,
            "rows_written": self.rows_written,
            "row_tmp_path": self.row_tmp_path,
            "package_xml_path": self.package_xml_path,
        }


class PackagingFailure(RuntimeError):
    """封包中途或最终确认阶段的受控/真实故障。"""

    def __init__(self, kind: FaultKind, message: str) -> None:
        super().__init__(message)
        self.kind = kind
