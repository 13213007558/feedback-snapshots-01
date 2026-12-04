"""仓库测试套件对 ``examples/shift_handover_replay`` 场景的验收入口。

场景本体与完整断言位于 ``examples/shift_handover_replay/``（自带
``test_scenario.py``，可单独运行）。这里把示例包加入 ``sys.path`` 后运行
同一条剧本，并核对任务要求的三类情形与关键不变量，使默认的
``pytest``（``testpaths = testing``）也能覆盖该交付。
"""

from __future__ import annotations

from pathlib import Path
import sys


EXAMPLE_DIR = Path(__file__).resolve().parents[1] / "examples" / "shift_handover_replay"
if str(EXAMPLE_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLE_DIR))

from shift_replay.domain import CATEGORY_OTHER_HANDLED  # noqa: E402
from shift_replay.domain import CATEGORY_OUT_OF_SCOPE  # noqa: E402
from shift_replay.domain import CATEGORY_PENDING  # noqa: E402
from shift_replay.scenario import ALPHA_ID  # noqa: E402
from shift_replay.scenario import BRAVO_ID  # noqa: E402
from shift_replay.scenario import run_scenario  # noqa: E402


def test_shift_handover_history_replay_acceptance() -> None:
    result = run_scenario()
    report = result.report_data

    failed = [check for check in report["checks"] if not check["ok"]]
    assert failed == [], [(check["name"], check["detail"]) for check in failed]

    categories = report["categories"]
    assert {
        (row["event_id"], row["subscription_id"])
        for row in categories[CATEGORY_OUT_OF_SCOPE]
    } == {
        ("H-05", ALPHA_ID),
        ("H-06", ALPHA_ID),
        ("H-01", BRAVO_ID),
        ("H-02", BRAVO_ID),
        ("H-04", BRAVO_ID),
    }
    assert {
        (row["event_id"], row["subscription_id"])
        for row in categories[CATEGORY_PENDING]
    } == {("H-04", ALPHA_ID), ("H-07", ALPHA_ID)}
    assert {
        (row["event_id"], row["subscription_id"])
        for row in categories[CATEGORY_OTHER_HANDLED]
    } == {("H-03", BRAVO_ID), ("H-07", BRAVO_ID)}

    notifications = result.recorder.notifications

    def note_ids(subscription_id: str) -> list[str]:
        return [
            note["event_id"]
            for note in notifications
            if note["subscription_id"] == subscription_id
        ]

    assert note_ids(ALPHA_ID) == ["N-01", "N-03"]
    assert note_ids(BRAVO_ID) == ["N-02", "N-03"]

    assert result.ledger.has("H-03", ALPHA_ID)
    assert result.ledger.has("H-03", BRAVO_ID)
    assert result.manager.hook.on_install_change.is_historic()
    assert len(result.manager.hook.on_install_change._call_history) == 12
