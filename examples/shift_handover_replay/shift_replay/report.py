"""把三路本地回调、回执台账与剧本状态对账成中文复核报告。

报告的核心是把历史补发的每个 ``(记录, 订阅, 会话)`` 观测归入三类必须可区分
的情形之一，并给出回调序号与回执键作为证据：

1. ``按当前范围不补发``      —— 结果代码 ``skip_out_of_scope_current``；
2. ``因上次中断仍待处理``    —— 结果代码 ``deliver_pending_after_interruption``；
3. ``另一订阅已处理``        —— 结果代码
   ``deliver_first_with_other_receipt``（跨订阅回执只标记、不去重）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .domain import CATEGORY_OTHER_HANDLED
from .domain import CATEGORY_OUT_OF_SCOPE
from .domain import CATEGORY_PENDING
from .domain import Disposition
from .recorder import LocalCallbackRecorder
from .recorder import outcomes_of


def md_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in rows:
        cells = []
        for cell in row:
            text = "" if cell is None else str(cell)
            text = text.replace("|", "\\|").replace("\n", " ")
            cells.append(text)
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


@dataclass
class Check:
    name: str
    ok: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail}


def _historical_outcomes(recorder: LocalCallbackRecorder) -> list[dict[str, Any]]:
    return [o for o in outcomes_of(recorder) if o["event_kind"] == "historical"]


def build_checks(
    recorder: LocalCallbackRecorder,
    ledger: Any,
    *,
    expected: dict[str, Any],
) -> list[Check]:
    """根据回调流水与回执台账核对任务要求的全部不变量。"""

    checks: list[Check] = []
    outcomes = outcomes_of(recorder)
    hist = _historical_outcomes(recorder)

    def outcomes_for(code: str, sub: str | None = None) -> list[dict[str, Any]]:
        return [
            o
            for o in hist
            if o["code"] == code and (sub is None or o["subscription_id"] == sub)
        ]

    # 1) 旧值班初次会话在 H-04 发生且仅发生一次普通故障。
    failed = [
        p
        for p in recorder.processing
        if p["subscription_id"] == expected["alpha_id"]
        and p["event_id"] == "H-04"
        and p["status"] == "failed"
    ]
    fault_life = [
        life for life in recorder.lifecycle if life["phase"] == "old_duty_fault"
    ]
    checks.append(
        Check(
            "旧值班处理完公共事件后发生一次普通故障",
            len(failed) == 1 and len(fault_life) == 1,
            f"processing 失败尝试 {len(failed)} 条，生命周期故障节点 "
            f"{len(fault_life)} 个：{[f['error'] for f in failed]}",
        )
    )

    # 2) 初次会话已签收 H-01/H-02/H-03（含两条公共事件）。
    initial_signed = sorted(
        p["event_id"]
        for p in recorder.processing
        if p["session"] == "alpha-initial" and p["status"] == "signed"
    )
    checks.append(
        Check(
            "旧值班初次补发签收公共/平台记录 H-01/H-02/H-03",
            initial_signed == ["H-01", "H-02", "H-03"],
            f"alpha-initial 实际签收：{initial_signed}",
        )
    )

    # 3) 原身份重接不重复已签收项：A2 对 H-01..H-03 全部 skip_already_signed_self。
    reconnect_skips = {
        o["event_id"]
        for o in hist
        if o["session"] == "alpha-reconnect"
        and o["code"] == Disposition.SKIP_ALREADY_SIGNED_SELF.value
    }
    checks.append(
        Check(
            "原身份重接对已签收项不重复处理",
            reconnect_skips == {"H-01", "H-02", "H-03"},
            f"alpha-reconnect 幂等跳过：{sorted(reconnect_skips)}",
        )
    )

    # 4) 中断遗留项 H-04/H-07 在重接后按“待处理”补发成功。
    pending = sorted(
        o["event_id"] for o in outcomes_for(Disposition.DELIVER_PENDING_RESUME.value)
    )
    pending_receipts = all(
        ledger.has(eid, expected["alpha_id"]) for eid in ("H-04", "H-07")
    )
    checks.append(
        Check(
            "因上次中断仍待处理的 H-04/H-07 重接后补签收",
            pending == ["H-04", "H-07"] and pending_receipts,
            f"待处理补发结果：{pending}；回执齐备：{pending_receipts}",
        )
    )

    # 5) 空档撤回的 H-08 从未被实际处理或签收。
    h08_processed = [p for p in recorder.processing if p["event_id"] == "H-08"]
    h08_receipt = ledger.get("H-08", expected["alpha_id"]) or ledger.get(
        "H-08", expected["bravo_id"]
    )
    h08_skips = [
        o
        for o in hist
        if o["event_id"] == "H-08" and o["code"] == Disposition.SKIP_WITHDRAWN.value
    ]
    checks.append(
        Check(
            "空档撤回的未签收记录 H-08 不再发送",
            not h08_processed and h08_receipt is None and len(h08_skips) >= 1,
            f"H-08 实际处理 {len(h08_processed)} 次，回执 {h08_receipt}，"
            f"撤回跳过结果 {len(h08_skips)} 条",
        )
    )

    # 6) 另一部门订阅 B 对 A 已处理的同范围 H-03/H-07 仍首次送达。
    cross = sorted(
        o["event_id"]
        for o in outcomes_for(
            Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT.value,
            expected["bravo_id"],
        )
    )
    cross_receipts = all(
        ledger.has(eid, expected["alpha_id"]) and ledger.has(eid, expected["bravo_id"])
        for eid in ("H-03", "H-07")
    )
    checks.append(
        Check(
            "新订阅对另一订阅已处理的同范围事件仍首次送达",
            cross == ["H-03", "H-07"] and cross_receipts,
            f"带跨订阅回执标记的首投：{cross}；H-03/H-07 均有 "
            f"alpha 与 bravo 双回执：{cross_receipts}",
        )
    )

    # 7) 回执严格绑定 (事件,订阅)，每条回执对应一次 signed 实际处理回调。
    receipt_keys = [r.key for r in ledger.all()]
    unique_keys = len(receipt_keys) == len(set(receipt_keys))
    signed_keys = {
        p["receipt_key"]
        for p in recorder.processing
        if p["status"] == "signed" and p.get("receipt_key")
    }
    ledger_key_strs = {f"{e}#{s}" for e, s in receipt_keys}
    ledger_consistent = (
        unique_keys
        and signed_keys == ledger_key_strs
        and len(ledger) == expected["receipt_count"]
    )
    checks.append(
        Check(
            "回执绑定事件与订阅且与签收回调一一对应",
            ledger_consistent,
            f"回执 {len(ledger)} 条，唯一键 {len(set(receipt_keys))} 个；"
            f"签收回调键集合与台账一致：{signed_keys == ledger_key_strs}",
        )
    )

    # 8) 新事件通知按各自当前范围到达两个订阅。
    def notified(sub: str) -> list[str]:
        return [
            n["event_id"] for n in recorder.notifications if n["subscription_id"] == sub
        ]

    alpha_notes = notified(expected["alpha_id"])
    bravo_notes = notified(expected["bravo_id"])
    checks.append(
        Check(
            "普通新事件按当前范围分发到前后两个订阅",
            alpha_notes == ["N-01", "N-03"] and bravo_notes == ["N-02", "N-03"],
            f"旧订阅 {expected['alpha_id']} 新通知：{alpha_notes}；"
            f"新订阅 {expected['bravo_id']} 新通知：{bravo_notes}",
        )
    )

    # 9) 三类情形在结果回调中都有可区分的观测行。
    bucket_oos = outcomes_for(Disposition.SKIP_OUT_OF_SCOPE_CURRENT.value)
    bucket_pending = outcomes_for(Disposition.DELIVER_PENDING_RESUME.value)
    bucket_other = outcomes_for(Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT.value)
    checks.append(
        Check(
            "报告可区分三种情形（当前范围不补发/中断待处理/另一订阅已处理）",
            bool(bucket_oos) and bool(bucket_pending) and bool(bucket_other),
            f"当前范围不补发 {len(bucket_oos)} 行；"
            f"中断待处理 {len(bucket_pending)} 行；"
            f"另一订阅已处理 {len(bucket_other)} 行",
        )
    )

    # 10) 结果回调覆盖所有成功返回的 hook 结果（含注册重放与实时分发）。
    checks.append(
        Check(
            "pluggy 历史结果回调逐条记录且可按事件/订阅归因",
            len(outcomes) == expected["result_callback_count"]
            and all(o["subscription_id"] and o["event_id"] for o in outcomes),
            f"结果回调 {len(outcomes)} 条（预期 {expected['result_callback_count']}）",
        )
    )

    return checks


def render_markdown(
    *,
    meta: dict[str, Any],
    subscriptions: list[Any],
    events: list[Any],
    recorder: LocalCallbackRecorder,
    ledger: Any,
    checks: list[Check],
) -> str:
    hist = _historical_outcomes(recorder)
    lines: list[str] = []
    lines.append(f"# {meta['title']}")
    lines.append("")
    lines.append(f"- 任务编号：`{meta['question_id']}`")
    lines.append(
        f"- 框架：Python 3.12 + pluggy {meta['pluggy_version']}"
        "（历史 hook `historic=True`）"
    )
    lines.append(f"- 报告生成时间（场景逻辑时钟）：{meta['generated_at']}")
    lines.append(
        f"- 回调流水：实际处理 {len(recorder.processing)} 条、结果回调 "
        f"{len(recorder.results)} 条、新通知 {len(recorder.notifications)} 条、"
        f"生命周期 {len(recorder.lifecycle)} 条；回执台账 {len(ledger)} 条"
    )
    lines.append(
        f"- pluggy 历史调用记录数（`_call_history`）：{meta['historic_calls']}"
    )
    lines.append("")

    # 1. 订阅
    lines.append("## 1. 两个合法订阅：可读部门与接任时间不同")
    lines.append("")
    lines.append(
        md_table(
            ["订阅 ID（=pluggy 注册名/原身份）", "身份", "可读部门", "接任时间"],
            [
                [
                    s.subscription_id,
                    s.display_name,
                    "、".join(sorted(s.departments)),
                    s.takeover_at.strftime("%Y-%m-%d %H:%M %z"),
                ]
                for s in subscriptions
            ],
        )
    )
    lines.append("")
    lines.append(
        "范围规则：`事件部门 ∈ 可读部门` 且 `事件发生时间 ≥ 接任时间` 才属于该订阅；"
        "补发前对每条记录按订阅**当前范围**复核，签收时的范围快照写入回执。"
    )
    lines.append("")

    # 2. 事件台账
    lines.append("## 2. 安装变更历史记录与范围命中")
    lines.append("")

    def hit(event: Any, sub: Any) -> str:
        ok, _ = sub.covers(event)
        if event.is_withdrawn:
            return "已撤回"
        return "命中" if ok else "不命中"

    sub_a, sub_b = subscriptions[0], subscriptions[1]
    lines.append(
        md_table(
            [
                "记录",
                "部门",
                "发生时间",
                "当前状态",
                f"{sub_a.subscription_id}",
                f"{sub_b.subscription_id}",
            ],
            [
                [
                    e.event_id,
                    e.department,
                    e.occurred_at.strftime("%H:%M"),
                    "已撤回" if e.is_withdrawn else "有效",
                    hit(e, sub_a),
                    hit(e, sub_b),
                ]
                for e in events
            ],
        )
    )
    lines.append("")

    # 3. 三类情形
    lines.append("## 3. 三种情形对账（验收核心）")
    lines.append("")

    def bucket(code: str) -> list[dict[str, Any]]:
        return [o for o in hist if o["code"] == code]

    lines.append(f"### 情形一：{CATEGORY_OUT_OF_SCOPE}")
    lines.append("")
    rows = [
        [
            o["event_id"],
            o["subscription_id"],
            o["session"],
            o["reason"],
        ]
        for o in bucket(Disposition.SKIP_OUT_OF_SCOPE_CURRENT.value)
    ]
    lines.append(
        md_table(["记录", "订阅", "回放会话", "当前范围复核依据"], rows)
        if rows
        else "（无）"
    )
    lines.append("")
    lines.append(
        "说明：这些记录对该订阅的当前合法范围不可读（部门不符或发生早于接任时间），"
        "结果回调返回 `skip_out_of_scope_current`，不签收、不补发；"
        "它们可能在另一个订阅的范围内并被正常送达。"
    )
    lines.append("")

    lines.append(f"### 情形二：{CATEGORY_PENDING}")
    lines.append("")
    rows = [
        [
            o["event_id"],
            o["subscription_id"],
            o["session"],
            o["receipt_key"],
            o["reason"],
        ]
        for o in bucket(Disposition.DELIVER_PENDING_RESUME.value)
    ]
    lines.append(
        md_table(["记录", "订阅", "重接会话", "新回执键", "续补依据"], rows)
        if rows
        else "（无）"
    )
    lines.append("")
    fault_evidence = [p for p in recorder.processing if p["status"] == "failed"]
    lines.append("故障证据（实际处理回调）：")
    lines.append("")
    lines.append(
        md_table(
            ["记录", "订阅", "会话", "尝试", "失败错误"],
            [
                [
                    p["event_id"],
                    p["subscription_id"],
                    p["session"],
                    p["attempt"],
                    p["error"],
                ]
                for p in fault_evidence
            ],
        )
    )
    lines.append("")
    lines.append(
        "说明：旧值班 `duty-alpha` 初次接入重放时，"
        "已顺序签收 H-01/H-02/H-03（含公共事件），"
        "随后在 H-04 遇到一次普通故障、注册重放中断；"
        "H-04 与尚未轮到的 H-07 均无 `(事件,订阅)` 回执。"
        "空档撤回 H-08 后，A 以原身份新建实例重连，"
        "凭共享回执台账跳过已签收项，"
        "把 H-04/H-07 作为中断遗留项续补签收。"
    )
    lines.append("")

    lines.append(f"### 情形三：{CATEGORY_OTHER_HANDLED}")
    lines.append("")
    rows = [
        [
            o["event_id"],
            o["subscription_id"],
            o["session"],
            "、".join(o["cross_subscriptions"]),
            o["receipt_key"],
            o["reason"],
        ]
        for o in bucket(Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT.value)
    ]
    lines.append(
        md_table(
            [
                "记录",
                "新订阅",
                "接入会话",
                "已有回执的另一订阅",
                "本订阅回执键",
                "判定",
            ],
            rows,
        )
        if rows
        else "（无）"
    )
    lines.append("")
    lines.append(
        "说明：H-03/H-07 属两个订阅共同可读的 `common` 部门且发生在 B 接任时间之后，"
        "旧订阅 A 已先签收。回执键含订阅维度（`H-03#duty-alpha` 与 "
        "`H-03#duty-bravo` 是两条独立回执），因此 B 接入时不会被全局事件去重漏掉，"
        "同范围事件仍对 B 首次送达；报告同时用“另一订阅已处理”标记这一交叉事实。"
    )
    lines.append("")

    # 4. 完整矩阵
    lines.append("## 4. 历史补发复核矩阵（按结果回调到达顺序）")
    lines.append("")
    matrix_rows = []
    for idx, entry in enumerate(
        [e for e in recorder.results if e["outcome"]["event_kind"] == "historical"],
        start=1,
    ):
        o = entry["outcome"]
        matrix_rows.append(
            [
                idx,
                o["event_id"],
                o["subscription_id"],
                o["session"],
                o["code"],
                o["category"],
                o["receipt_key"] or "—",
            ]
        )
    lines.append(
        md_table(
            ["#", "记录", "订阅", "会话", "处置代码", "报告情形", "回执键"],
            matrix_rows,
        )
    )
    lines.append("")

    # 5. 回执台账
    lines.append("## 5. 历史处理回执台账（绑定事件与订阅，含签收时范围快照）")
    lines.append("")
    lines.append(
        md_table(
            [
                "回执键",
                "签收时间",
                "该订阅处理序号",
                "签收时可读部门",
                "签收时接任时间",
            ],
            [
                [
                    r.to_dict()["receipt_key"],
                    r.signed_at.strftime("%H:%M:%S"),
                    r.attempt,
                    "、".join(r.scope_departments),
                    r.scope_takeover_at.strftime("%H:%M"),
                ]
                for r in ledger.all()
            ],
        )
    )
    lines.append("")

    # 6. 回调明细
    lines.append("## 6. 本地回调记录明细")
    lines.append("")
    lines.append("### 6.1 实际处理回调（插件实收与故障尝试）")
    lines.append("")
    lines.append(
        md_table(
            ["seq", "时间", "订阅", "会话", "记录", "尝试", "状态", "错误/回执"],
            [
                [
                    p["seq"],
                    p["at"][11:19],
                    p["subscription_id"],
                    p["session"],
                    p["event_id"],
                    p["attempt"],
                    p["status"],
                    p["error"] or p["receipt_key"] or "",
                ]
                for p in recorder.processing
            ],
        )
    )
    lines.append("")
    lines.append("### 6.2 新通知回调（前后两个订阅各自收到的普通新事件）")
    lines.append("")
    lines.append(
        md_table(
            ["seq", "订阅", "会话", "新事件", "部门", "标题", "范围依据"],
            [
                [
                    n["seq"],
                    n["subscription_id"],
                    n["session"],
                    n["event_id"],
                    n["department"],
                    n["title"],
                    n["scope_basis"],
                ]
                for n in recorder.notifications
            ],
        )
    )
    lines.append("")
    lines.append("### 6.3 生命周期节点（接入 / 故障 / 撤回 / 重连 / 新订阅）")
    lines.append("")
    lines.append(
        md_table(
            ["seq", "时间", "阶段", "细节"],
            [
                [
                    life["seq"],
                    life["at"][11:19],
                    life["phase"],
                    "; ".join(
                        f"{k}={v}"
                        for k, v in life.items()
                        if k not in ("seq", "stream", "at", "phase")
                    ),
                ]
                for life in recorder.lifecycle
            ],
        )
    )
    lines.append("")

    # 7. 核对
    lines.append("## 7. 不变量核对")
    lines.append("")
    for check in checks:
        mark = "✅" if check.ok else "❌"
        lines.append(f"- {mark} **{check.name}**：{check.detail}")
    lines.append("")
    lines.append("## 8. 结论")
    lines.append("")
    passed = sum(1 for c in checks if c.ok)
    lines.append(
        f"全部 {len(checks)} 项核对中 {passed} 项通过。补发决策以"
        "“每条记录被签收/复核时的订阅范围 + 绑定 (事件,订阅) 的回执”为准："
        "当前范围外的记录不补发，中断遗留项重连续补且不重复签收，"
        "另一订阅已处理的同范围事件对新订阅仍首次送达；"
        "换班后的普通新事件按两个订阅各自的当前范围独立分发。"
    )
    lines.append("")
    return "\n".join(lines)


def build_report(
    *,
    meta: dict[str, Any],
    subscriptions: list[Any],
    events: list[Any],
    recorder: LocalCallbackRecorder,
    ledger: Any,
) -> dict[str, Any]:
    expected = meta["expected"]
    checks = build_checks(recorder, ledger, expected=expected)
    markdown = render_markdown(
        meta=meta,
        subscriptions=subscriptions,
        events=events,
        recorder=recorder,
        ledger=ledger,
        checks=checks,
    )
    data = {
        "meta": {k: v for k, v in meta.items() if k != "expected"},
        "expected": expected,
        "subscriptions": [
            {
                "subscription_id": s.subscription_id,
                "display_name": s.display_name,
                "departments": sorted(s.departments),
                "takeover_at": s.takeover_at.isoformat(),
                "role": s.role,
            }
            for s in subscriptions
        ],
        "events": [e.to_dict() for e in events],
        "receipts": [r.to_dict() for r in ledger.all()],
        "callback_counts": recorder.summary(),
        "categories": {
            CATEGORY_OUT_OF_SCOPE: [
                o
                for o in _historical_outcomes(recorder)
                if o["code"] == Disposition.SKIP_OUT_OF_SCOPE_CURRENT.value
            ],
            CATEGORY_PENDING: [
                o
                for o in _historical_outcomes(recorder)
                if o["code"] == Disposition.DELIVER_PENDING_RESUME.value
            ],
            CATEGORY_OTHER_HANDLED: [
                o
                for o in _historical_outcomes(recorder)
                if o["code"] == Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT.value
            ],
        },
        "checks": [c.to_dict() for c in checks],
        "processing": recorder.processing,
        "notifications": recorder.notifications,
        "lifecycle": recorder.lifecycle,
        "results": recorder.results,
        "markdown": markdown,
    }
    return data
