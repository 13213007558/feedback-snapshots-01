"""换班历史补发授权复核场景的验收测试。

运行：

    .venv/bin/python -m pytest -q examples/shift_handover_replay/test_scenario.py

这些测试同时被仓库套件中的 ``testing/test_shift_handover_replay.py`` 间接覆盖。
"""

from __future__ import annotations

from pathlib import Path
import sys

import pytest


EXAMPLE_DIR = Path(__file__).resolve().parent
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

from shift_replay.domain import CATEGORY_OTHER_HANDLED  # noqa: E402
from shift_replay.domain import CATEGORY_OUT_OF_SCOPE  # noqa: E402
from shift_replay.domain import CATEGORY_PENDING  # noqa: E402
from shift_replay.domain import Disposition  # noqa: E402
from shift_replay.domain import evaluate  # noqa: E402
from shift_replay.domain import EventStatus  # noqa: E402
from shift_replay.domain import InstallEvent  # noqa: E402
from shift_replay.domain import Receipt  # noqa: E402
from shift_replay.domain import ReceiptLedger  # noqa: E402
from shift_replay.domain import Subscription  # noqa: E402
from shift_replay.recorder import LocalCallbackRecorder  # noqa: E402
from shift_replay.scenario import ALPHA_ID  # noqa: E402
from shift_replay.scenario import BRAVO_ID  # noqa: E402
from shift_replay.scenario import run_scenario  # noqa: E402
from shift_replay.scenario import ScenarioResult  # noqa: E402


@pytest.fixture(scope="module")
def result() -> ScenarioResult:
    return run_scenario()


def test_all_invariant_checks_pass(result: ScenarioResult) -> None:
    failed = [c for c in result.report_data["checks"] if not c["ok"]]
    assert failed == [], [(c["name"], c["detail"]) for c in failed]


def test_three_required_categories_are_distinguishable(result: ScenarioResult) -> None:
    categories = result.report_data["categories"]

    def pairs(rows: list[dict[str, object]]) -> set[tuple[object, object]]:
        return {(row["event_id"], row["subscription_id"]) for row in rows}

    oos = pairs(categories[CATEGORY_OUT_OF_SCOPE])
    pending = pairs(categories[CATEGORY_PENDING])
    other = pairs(categories[CATEGORY_OTHER_HANDLED])

    assert oos == {
        ("H-05", ALPHA_ID),
        ("H-06", ALPHA_ID),
        ("H-01", BRAVO_ID),
        ("H-02", BRAVO_ID),
        ("H-04", BRAVO_ID),
    }
    assert pending == {("H-04", ALPHA_ID), ("H-07", ALPHA_ID)}
    assert other == {("H-03", BRAVO_ID), ("H-07", BRAVO_ID)}


def test_receipts_are_bound_to_event_and_subscription(result: ScenarioResult) -> None:
    ledger: ReceiptLedger = result.ledger
    assert len(ledger) == 13
    # 同一事件在两个订阅下是两条独立回执，互不替代。
    assert ledger.has("H-03", ALPHA_ID)
    assert ledger.has("H-03", BRAVO_ID)
    assert ledger.has("H-07", ALPHA_ID)
    assert ledger.has("H-07", BRAVO_ID)
    alpha_h03 = ledger.get("H-03", ALPHA_ID)
    bravo_h03 = ledger.get("H-03", BRAVO_ID)
    assert alpha_h03 is not None and bravo_h03 is not None
    assert alpha_h03.key != bravo_h03.key
    # 回执快照了签收时的订阅范围。
    assert set(alpha_h03.scope_departments) == {"platform", "common"}
    assert set(bravo_h03.scope_departments) == {"billing", "common"}


def test_reconnect_does_not_reprocess_signed_items(result: ScenarioResult) -> None:
    outcomes = result.report_data["results"]
    hist = [
        entry["outcome"]
        for entry in outcomes
        if entry["outcome"]["event_kind"] == "historical"
    ]
    reconnect_skips = [
        o
        for o in hist
        if o["session"] == "alpha-reconnect"
        and o["code"] == Disposition.SKIP_ALREADY_SIGNED_SELF.value
    ]
    assert sorted(o["event_id"] for o in reconnect_skips) == ["H-01", "H-02", "H-03"]

    signed_callbacks = [
        p for p in result.recorder.processing if p["status"] == "signed"
    ]
    # 每个回执键恰好对应一次 signed 实际处理回调。
    keys = [p["receipt_key"] for p in signed_callbacks]
    assert len(keys) == len(set(keys)) == 13
    # 旧订阅对 H-01/H-02/H-03 的实际处理只发生在初次会话。
    initial = {
        p["event_id"]
        for p in result.recorder.processing
        if p["session"] == "alpha-initial" and p["status"] == "signed"
    }
    assert initial == {"H-01", "H-02", "H-03"}


def test_single_ordinary_fault_then_resume(result: ScenarioResult) -> None:
    failed = [p for p in result.recorder.processing if p["status"] == "failed"]
    assert len(failed) == 1
    assert failed[0]["event_id"] == "H-04"
    assert failed[0]["subscription_id"] == ALPHA_ID
    assert failed[0]["session"] == "alpha-initial"
    fault_life = [
        entry
        for entry in result.recorder.lifecycle
        if entry["phase"] == "old_duty_fault"
    ]
    assert len(fault_life) == 1
    # 重连实例不带故障注入，H-04 成功续补。
    h04_resume = [
        p
        for p in result.recorder.processing
        if p["session"] == "alpha-reconnect"
        and p["event_id"] == "H-04"
        and p["status"] == "signed"
    ]
    assert len(h04_resume) == 1


def test_withdrawn_unsigned_record_is_never_delivered(result: ScenarioResult) -> None:
    assert result.events[7].event_id == "H-08"
    assert result.events[7].is_withdrawn
    assert not [p for p in result.recorder.processing if p["event_id"] == "H-08"]
    assert result.ledger.get("H-08", ALPHA_ID) is None
    assert result.ledger.get("H-08", BRAVO_ID) is None
    h08_skips = [
        e["outcome"]
        for e in result.report_data["results"]
        if e["outcome"]["event_id"] == "H-08"
        and e["outcome"]["code"] == Disposition.SKIP_WITHDRAWN.value
    ]
    assert {o["subscription_id"] for o in h08_skips} == {ALPHA_ID, BRAVO_ID}


def test_new_subscription_gets_first_delivery_for_shared_scope(
    result: ScenarioResult,
) -> None:
    cross = [
        e["outcome"]
        for e in result.report_data["results"]
        if e["outcome"]["code"] == Disposition.DELIVER_FIRST_WITH_OTHER_RECEIPT.value
    ]
    assert sorted(o["event_id"] for o in cross) == ["H-03", "H-07"]
    assert all(o["subscription_id"] == BRAVO_ID for o in cross)
    assert all(o["cross_subscriptions"] == [ALPHA_ID] for o in cross)


def test_live_new_events_follow_current_scope(result: ScenarioResult) -> None:
    notifications = result.recorder.notifications
    alpha = [n["event_id"] for n in notifications if n["subscription_id"] == ALPHA_ID]
    bravo = [n["event_id"] for n in notifications if n["subscription_id"] == BRAVO_ID]
    assert alpha == ["N-01", "N-03"]
    assert bravo == ["N-02", "N-03"]
    # N-04（security 部门）两个订阅都不可读，没有任何通知。
    assert not [n for n in notifications if n["event_id"] == "N-04"]

    live_outcomes = [
        entry["outcome"]
        for entry in result.report_data["results"]
        if entry["outcome"]["event_kind"] == "new"
    ]
    by_event_sub = {
        (o["event_id"], o["subscription_id"]): o["code"] for o in live_outcomes
    }
    live_code = Disposition.LIVE_DELIVERED.value
    oos_code = Disposition.SKIP_OUT_OF_SCOPE_CURRENT.value

    def code_for(event_id: str, subscription_id: str) -> str:
        return by_event_sub[(event_id, subscription_id)]

    assert code_for("N-01", ALPHA_ID) == live_code
    assert code_for("N-01", BRAVO_ID) == oos_code
    assert code_for("N-02", ALPHA_ID) == oos_code
    assert code_for("N-02", BRAVO_ID) == live_code
    assert code_for("N-03", ALPHA_ID) == live_code
    assert code_for("N-03", BRAVO_ID) == live_code
    assert all(
        code == oos_code
        for (event_id, _), code in by_event_sub.items()
        if event_id == "N-04"
    )


def test_pluggy_historic_mechanism_is_the_transport(result: ScenarioResult) -> None:
    caller = result.manager.hook.on_install_change
    assert caller.is_historic()
    assert len(caller._call_history) == 12  # 8 历史 + 4 新事件
    registered = set(result.manager.get_plugins())
    # 两个身份的在线实例（A 的初次故障实例已随断连清理）。
    sessions = {p.session for p in registered if hasattr(p, "session")}
    assert sessions == {"alpha-reconnect", "bravo-join"}


def test_result_callback_stream_has_attributed_outcomes(result: ScenarioResult) -> None:
    assert result.recorder.summary()["results"] == 27
    for entry in result.recorder.results:
        outcome = entry["outcome"]
        assert outcome["event_id"]
        assert outcome["subscription_id"]
        assert outcome["code"]


def test_artifacts_are_written(tmp_path: Path) -> None:
    result = run_scenario(artifacts_dir=tmp_path)
    assert (tmp_path / "shift_handover_report.md").exists()
    assert (tmp_path / "shift_handover_report.json").exists()
    for name in (
        "callback_processing.jsonl",
        "callback_results.jsonl",
        "callback_notifications.jsonl",
        "callback_lifecycle.jsonl",
    ):
        assert (tmp_path / name).exists()
    markdown = (tmp_path / "shift_handover_report.md").read_text(encoding="utf-8")
    for label in (CATEGORY_OUT_OF_SCOPE, CATEGORY_PENDING, CATEGORY_OTHER_HANDLED):
        assert label in markdown
    assert all(c["ok"] for c in result.report_data["checks"])


def test_pure_policy_scope_and_receipt_rules() -> None:
    from datetime import datetime
    from datetime import timedelta
    from datetime import timezone

    tz = timezone(timedelta(hours=8))
    sub = Subscription(
        "s1",
        "测试订阅",
        frozenset({"ops"}),
        datetime(2026, 12, 4, 8, 0, tzinfo=tz),
        "test",
    )
    ledger = ReceiptLedger()
    in_scope = InstallEvent("E1", "ops", datetime(2026, 12, 4, 9, 0, tzinfo=tz), "x")
    early = InstallEvent("E2", "ops", datetime(2026, 12, 4, 7, 0, tzinfo=tz), "x")
    other_dept = InstallEvent(
        "E3", "billing", datetime(2026, 12, 4, 9, 0, tzinfo=tz), "x"
    )

    assert evaluate(in_scope, sub, ledger).action.value == "deliver"
    assert evaluate(early, sub, ledger).code == (Disposition.SKIP_OUT_OF_SCOPE_CURRENT)
    assert evaluate(other_dept, sub, ledger).code == (
        Disposition.SKIP_OUT_OF_SCOPE_CURRENT
    )

    in_scope.withdraw(datetime(2026, 12, 4, 10, 0, tzinfo=tz), "撤回")
    assert evaluate(in_scope, sub, ledger).code == Disposition.SKIP_WITHDRAWN

    in_scope.status = EventStatus.ACTIVE
    ledger.sign(
        Receipt(
            event_id="E1",
            subscription_id="s1",
            signed_at=datetime(2026, 12, 4, 9, 1, tzinfo=tz),
            attempt=1,
            scope_departments=("ops",),
            scope_takeover_at=sub.takeover_at,
        )
    )
    assert evaluate(in_scope, sub, ledger).code == Disposition.SKIP_ALREADY_SIGNED_SELF
    # 另一订阅没有 E1 回执时，本订阅仍可交付；跨订阅回执只做标记。
    other_sub = Subscription(
        "s2",
        "第二订阅",
        frozenset({"ops"}),
        datetime(2026, 12, 4, 8, 0, tzinfo=tz),
        "test",
    )
    decision = evaluate(in_scope, other_sub, ledger)
    assert decision.action.value == "deliver"
    assert decision.cross_subscriptions == ("s1",)


def test_recorder_callback_sinks_collect_streams() -> None:
    recorder = LocalCallbackRecorder()
    assert recorder.summary() == {
        "processing": 0,
        "results": 0,
        "notifications": 0,
        "lifecycle": 0,
    }
    recorder.record_lifecycle("ping", ok=True)
    assert recorder.lifecycle[0]["phase"] == "ping"
