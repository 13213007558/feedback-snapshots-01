"""本地两部门样例输入，数据固定，便于用同一批输入重跑并逐格核对。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class DetailRow:
    department: str
    voucher_no: str
    account: str
    debit: float
    credit: float


#: 两个部门的凭证明细，金额刻意取整，方便断言汇总。
DETAIL_ROWS = (
    DetailRow("华东一部", "HZ-1001", "应收账款", 1200.0, 0.0),
    DetailRow("华东一部", "HZ-1002", "主营业务收入", 0.0, 1200.0),
    DetailRow("华东一部", "HZ-1003", "银行存款", 800.5, 0.0),
    DetailRow("华东一部", "HZ-1004", "管理费用", 199.5, 0.0),
    DetailRow("华东二部", "HE-2001", "应收账款", 640.0, 0.0),
    DetailRow("华东二部", "HE-2002", "主营业务收入", 0.0, 640.0),
    DetailRow("华东二部", "HE-2003", "银行存款", 320.25, 0.0),
    DetailRow("华东二部", "HE-2004", "销售费用", 79.75, 0.0),
)

SUMMARY_HEADER = ("部门", "借方合计", "贷方合计", "凭证笔数")
DETAIL_HEADER = ("部门", "凭证号", "科目", "借方金额", "贷方金额")


def build_summary_rows() -> list[tuple[str, float, float, int]]:
    """按部门汇总明细，返回汇总表数据行（不含表头）。"""
    agg: dict[str, list[float]] = {}
    counts: dict[str, int] = {}
    for row in DETAIL_ROWS:
        bucket = agg.setdefault(row.department, [0.0, 0.0])
        bucket[0] += row.debit
        bucket[1] += row.credit
        counts[row.department] = counts.get(row.department, 0) + 1
    return [
        (dept, round(agg[dept][0], 2), round(agg[dept][1], 2), counts[dept])
        for dept in sorted(agg)
    ]


def build_detail_rows() -> list[tuple[str, str, str, float, float]]:
    return [
        (row.department, row.voucher_no, row.account, row.debit, row.credit)
        for row in DETAIL_ROWS
    ]


def input_fingerprint() -> str:
    """同一批输入的稳定指纹，写入回执用于判断是否同批重跑。"""
    payload = json.dumps(
        {
            "details": [row.__dict__ for row in DETAIL_ROWS],
            "summary": build_summary_rows(),
        },
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
