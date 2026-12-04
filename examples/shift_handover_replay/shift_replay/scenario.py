"""任务剧本编排：把三段机制（pluggy 历史补发、授权/回执层、回调对账）演完整。

时间线（2026-12-04，Asia/Shanghai；逻辑时钟仅用于回调/回执时间戳）：

1. 应用把 8 条已发生的安装变更通过 historic hook ``call_historic`` 写入
   pluggy 历史（此时尚无支持订阅注册）；
2. 旧值班订阅 ``duty-alpha``（可读 platform+common，08:00 接任）以原身份
   注册，register 触发历史顺序重放：签收 H-01/H-02/H-03（含公共事件），
   在 H-04 遇到一次普通故障，注册重放中断；清理半注册状态，插件离线；
3. 空档中撤回尚未签收的 H-08（原地改写事件状态）；
4. ``duty-alpha`` 用新插件实例以**同一身份**重连：已签收项幂等跳过，
   H-04/H-07 作为中断遗留项续补签收，H-08 因撤回跳过；
5. 另一部门订阅 ``duty-bravo``（可读 billing+common，12:00 接任）接入：
   按自身范围首次送达 H-03/H-05/H-06/H-07，其中 H-03/H-07 已有 A 的
   回执（另一订阅已处理），但回执绑定订阅，B 仍首次送达；
6. 补发完成后发布 4 条普通新事件，两个在线订阅按各自当前范围独立收通知。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from pathlib import Path
from typing import Any

from .bus import build_plugin_manager
from .bus import OrdinaryFault
from .bus import SubscriptionPlugin
from .domain import EventKind
from .domain import InstallEvent
from .domain import ReceiptLedger
from .domain import Subscription
from .recorder import dump_json
from .recorder import LocalCallbackRecorder
from .recorder import LogicalClock
from .report import build_report
import pluggy


QUESTION_ID = "FB-20261205-WORK-57236"
ALPHA_ID = "duty-alpha"
BRAVO_ID = "duty-bravo"

TZ_CN = timezone(timedelta(hours=8))
SCENE_START = datetime(2026, 12, 4, 14, 30, 0, tzinfo=TZ_CN)
TAKEOVER_ALPHA = datetime(2026, 12, 4, 8, 0, 0, tzinfo=TZ_CN)
TAKEOVER_BRAVO = datetime(2026, 12, 4, 12, 0, 0, tzinfo=TZ_CN)


def _dt(hour: int, minute: int) -> datetime:
    return datetime(2026, 12, 4, hour, minute, tzinfo=TZ_CN)


def seed_historical_events() -> list[InstallEvent]:
    return [
        InstallEvent("H-01", "common", _dt(9, 5), "公共安装变更：根证书包轮转"),
        InstallEvent("H-02", "platform", _dt(9, 20), "平台安装：调度器升级 2.1"),
        InstallEvent("H-03", "common", _dt(12, 5), "公共安装变更：网关镜像补丁"),
        InstallEvent("H-04", "platform", _dt(12, 30), "平台安装：节点代理 2.4"),
        InstallEvent("H-05", "billing", _dt(12, 45), "计费安装：账单服务迁移"),
        InstallEvent("H-06", "billing", _dt(13, 0), "计费安装：对账任务扩容"),
        InstallEvent("H-07", "common", _dt(13, 15), "公共安装变更：日志采集代理"),
        InstallEvent("H-08", "platform", _dt(13, 30), "平台安装：旧版插件下架"),
    ]


def seed_new_events() -> list[InstallEvent]:
    return [
        InstallEvent(
            "N-01", "platform", _dt(14, 5), "新事件：平台灰度发布", kind=EventKind.NEW
        ),
        InstallEvent(
            "N-02",
            "billing",
            _dt(14, 10),
            "新事件：计费费率配置更新",
            kind=EventKind.NEW,
        ),
        InstallEvent(
            "N-03",
            "common",
            _dt(14, 15),
            "新事件：公共告警通道切换",
            kind=EventKind.NEW,
        ),
        InstallEvent(
            "N-04", "security", _dt(14, 20), "新事件：安全基线扫描", kind=EventKind.NEW
        ),
    ]


def alpha_subscription() -> Subscription:
    return Subscription(
        subscription_id=ALPHA_ID,
        display_name="旧值班插件 Alpha（平台支持组）",
        departments=frozenset({"platform", "common"}),
        takeover_at=TAKEOVER_ALPHA,
        role="old-duty",
    )


def bravo_subscription() -> Subscription:
    return Subscription(
        subscription_id=BRAVO_ID,
        display_name="计费部门订阅 Bravo（计费支持组）",
        departments=frozenset({"billing", "common"}),
        takeover_at=TAKEOVER_BRAVO,
        role="other-department",
    )


@dataclass
class ScenarioResult:
    report_data: dict[str, Any]
    recorder: LocalCallbackRecorder
    ledger: ReceiptLedger
    manager: pluggy.PluginManager
    subscriptions: list[Subscription]
    events: list[InstallEvent]
    artifact_paths: dict[str, Path] | None


def _dispatch_historic(
    manager: pluggy.PluginManager,
    event: InstallEvent,
    recorder: LocalCallbackRecorder,
) -> None:
    """通过 pluggy 历史钩子投递一条记录（memorize + 立即分发）。"""

    manager.hook.on_install_change.call_historic(
        kwargs={"event": event},
        result_callback=recorder.record_result,
    )


def run_scenario(
    artifacts_dir: str | Path | None = None,
    *,
    question_id: str = QUESTION_ID,
) -> ScenarioResult:
    clock = LogicalClock(SCENE_START)
    recorder = LocalCallbackRecorder(clock=clock)
    ledger = ReceiptLedger()
    manager = build_plugin_manager()

    historical = seed_historical_events()
    new_events = seed_new_events()
    all_events = historical + new_events
    event_by_id: dict[str, InstallEvent] = {e.event_id: e for e in all_events}

    sub_alpha = alpha_subscription()
    sub_bravo = bravo_subscription()
    subscriptions = [sub_alpha, sub_bravo]

    recorder.record_lifecycle(
        "scenario_start",
        question_id=question_id,
        pluggy_version=pluggy.__version__,
        historical_records=[e.event_id for e in historical],
    )

    # 阶段 0：已发生的安装变更写入 pluggy 历史 hook（订阅尚未接入）。
    for event in historical:
        _dispatch_historic(manager, event, recorder)
    recorder.record_lifecycle(
        "history_ingested",
        count=len(historical),
        hook="on_install_change(historic=True)",
    )

    # 阶段 1：旧值班 A 原身份首次接入，注册即重放历史；H-04 触发一次普通故障。
    plugin_alpha_initial = SubscriptionPlugin(
        sub_alpha,
        ledger,
        recorder,
        session="alpha-initial",
        fault_event_ids={"H-04"},
    )
    fault_error: str | None = None
    try:
        registered_name = manager.register(plugin_alpha_initial, name=ALPHA_ID)
    except OrdinaryFault as exc:
        fault_error = str(exc)
        recorder.record_lifecycle(
            "old_duty_fault",
            subscription_id=ALPHA_ID,
            event_id="H-04",
            error=fault_error,
            note="普通故障中断注册期历史重放；H-04 未签收，后续记录未轮到",
        )
        # 失败的 register 在重放阶段抛出，hookimpl 尚未加入 caller；
        # 按断连清理半注册状态，模拟旧值班插件离线。
        manager.unregister(name=ALPHA_ID)
        recorder.record_lifecycle(
            "old_duty_detached",
            subscription_id=ALPHA_ID,
            note="清理半注册状态，等待以原身份重新接入",
        )
    else:  # pragma: no cover - 剧本要求必须故障
        recorder.record_lifecycle("old_duty_registered_ok", name=registered_name)

    assert fault_error is not None, "剧本要求旧值班在 H-04 发生一次普通故障"

    # 阶段 2：空档中撤回一条还没签收的历史记录 H-08（原地改写共享事件对象）。
    h08 = event_by_id["H-08"]
    withdraw_at = clock.stamp()
    h08.withdraw(
        at=withdraw_at,
        reason="安装变更已回滚，空档期间撤回该未签收历史记录",
    )
    recorder.record_lifecycle(
        "gap_record_withdrawn",
        event_id="H-08",
        withdrawn_at=withdraw_at.isoformat(),
        unsigned=True,
        reason=h08.withdraw_reason,
    )

    # 阶段 3：A 以原身份（同一 subscription_id / 注册名）新建实例重连。
    plugin_alpha_reconnect = SubscriptionPlugin(
        sub_alpha,
        ledger,
        recorder,
        session="alpha-reconnect",
    )
    manager.register(plugin_alpha_reconnect, name=ALPHA_ID)
    recorder.record_lifecycle(
        "old_duty_reconnected",
        subscription_id=ALPHA_ID,
        session="alpha-reconnect",
        identity_preserved=True,
        ledger_size=len(ledger),
    )

    # 阶段 4：另一个部门的订阅 B 接入，注册触发面向 B 的全量历史重放。
    plugin_bravo = SubscriptionPlugin(
        sub_bravo,
        ledger,
        recorder,
        session="bravo-join",
    )
    manager.register(plugin_bravo, name=BRAVO_ID)
    recorder.record_lifecycle(
        "other_department_subscribed",
        subscription_id=BRAVO_ID,
        departments=sorted(sub_bravo.departments),
        takeover_at=sub_bravo.takeover_at.isoformat(),
    )

    # 阶段 5：之后收到的普通新事件，按两个订阅各自当前范围即时分发。
    for event in new_events:
        _dispatch_historic(manager, event, recorder)
    recorder.record_lifecycle(
        "live_new_events_dispatched",
        event_ids=[e.event_id for e in new_events],
        channels=["call_historic immediate dispatch to alpha-reconnect + bravo-join"],
    )

    call_history = getattr(manager.hook.on_install_change, "_call_history", [])
    historic_calls = len(call_history)

    meta: dict[str, Any] = {
        "title": "历史 Hook 补发前的授权复核报告（换班双订阅）",
        "question_id": question_id,
        "pluggy_version": pluggy.__version__,
        "generated_at": SCENE_START.isoformat(),
        "historic_calls": historic_calls,
        "expected": {
            "alpha_id": ALPHA_ID,
            "bravo_id": BRAVO_ID,
            "receipt_count": 13,
            "result_callback_count": 27,
            "historic_calls": 12,
        },
    }
    report_data = build_report(
        meta=meta,
        subscriptions=subscriptions,
        events=all_events,
        recorder=recorder,
        ledger=ledger,
    )

    artifact_paths: dict[str, Path] | None = None
    if artifacts_dir is not None:
        artifact_dir = Path(artifacts_dir)
        artifact_dir.mkdir(parents=True, exist_ok=True)
        jsonl_paths = recorder.write_jsonl(artifact_dir)
        report_md = artifact_dir / "shift_handover_report.md"
        report_md.write_text(report_data["markdown"], encoding="utf-8")
        report_json = dump_json(
            artifact_dir / "shift_handover_report.json", report_data
        )
        artifact_paths = {
            **jsonl_paths,
            "report_markdown": report_md,
            "report_json": report_json,
        }

    return ScenarioResult(
        report_data=report_data,
        recorder=recorder,
        ledger=ledger,
        manager=manager,
        subscriptions=subscriptions,
        events=all_events,
        artifact_paths=artifact_paths,
    )
