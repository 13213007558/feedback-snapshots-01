"""本地回调记录器：把三类可观测回调全部落到本地内存流水并可导出 JSONL。

三条回调流对应任务的验收证据：

- ``processing``    ：插件 hook 实现“实际处理”一条记录（含失败尝试）；
- ``results``       ：传给 ``HookCaller.call_historic(result_callback=...)``
                      的结果回调，逐条记录每个 impl 返回的 ``DeliveryOutcome``；
- ``notifications``  ：换班后普通新事件真正送达某个订阅的通知记录；
- ``lifecycle``     ：接入、故障、中断、撤回等剧本节点（辅助对账）。
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from datetime import timedelta
import json
from pathlib import Path
from typing import Any

from .domain import DeliveryOutcome


class LogicalClock:
    """确定性逻辑时钟：每次取戳前进 1 秒，保证报告/产物可复现。"""

    def __init__(self, start: datetime) -> None:
        self._now = start.replace(microsecond=0)

    def stamp(self) -> datetime:
        value = self._now
        self._now = value + timedelta(seconds=1)
        return value


class LocalCallbackRecorder:
    def __init__(self, clock: LogicalClock | None = None) -> None:
        self.clock = clock or LogicalClock(datetime(2026, 12, 4, 14, 30, 0))
        self.processing: list[dict[str, Any]] = []
        self.results: list[dict[str, Any]] = []
        self.notifications: list[dict[str, Any]] = []
        self.lifecycle: list[dict[str, Any]] = []
        self._seq = 0

    def _entry(self, stream: str, payload: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        return {
            "seq": self._seq,
            "stream": stream,
            "at": self.clock.stamp().isoformat(),
            **payload,
        }

    # -- 回调槽 1：实际处理 -------------------------------------------------

    def record_processing(
        self,
        *,
        subscription_id: str,
        session: str,
        event_id: str,
        department: str,
        event_kind: str,
        attempt: int,
        status: str,
        error: str | None = None,
        receipt_key: str | None = None,
    ) -> dict[str, Any]:
        entry = self._entry(
            "processing",
            {
                "subscription_id": subscription_id,
                "session": session,
                "event_id": event_id,
                "department": department,
                "event_kind": event_kind,
                "attempt": attempt,
                "status": status,
                "error": error,
                "receipt_key": receipt_key,
            },
        )
        self.processing.append(entry)
        return entry

    # -- 回调槽 2：pluggy 历史结果回调 -------------------------------------

    def record_result(self, outcome: DeliveryOutcome) -> None:
        """作为 ``call_historic`` 的 ``result_callback`` 被 pluggy 调用。"""

        data = (
            outcome.to_dict() if isinstance(outcome, DeliveryOutcome) else dict(outcome)
        )
        self.results.append(self._entry("results", {"outcome": data}))

    # -- 回调槽 3：普通新事件通知 ------------------------------------------

    def record_notification(
        self,
        *,
        subscription_id: str,
        session: str,
        event_id: str,
        department: str,
        title: str,
        delivered_at: str,
        scope_basis: str,
    ) -> dict[str, Any]:
        entry = self._entry(
            "notifications",
            {
                "subscription_id": subscription_id,
                "session": session,
                "event_id": event_id,
                "department": department,
                "title": title,
                "delivered_at": delivered_at,
                "scope_basis": scope_basis,
            },
        )
        self.notifications.append(entry)
        return entry

    # -- 生命周期 -----------------------------------------------------------

    def record_lifecycle(self, phase: str, **payload: Any) -> dict[str, Any]:
        entry = self._entry("lifecycle", {"phase": phase, **payload})
        self.lifecycle.append(entry)
        return entry

    # -- 导出 ---------------------------------------------------------------

    def streams(self) -> dict[str, list[dict[str, Any]]]:
        return {
            "processing": self.processing,
            "results": self.results,
            "notifications": self.notifications,
            "lifecycle": self.lifecycle,
        }

    def write_jsonl(self, directory: str | Path) -> dict[str, Path]:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        paths: dict[str, Path] = {}
        for name, rows in self.streams().items():
            path = directory / f"callback_{name}.jsonl"
            with path.open("w", encoding="utf-8") as handle:
                for row in rows:
                    line = json.dumps(row, ensure_ascii=False, default=str)
                    handle.write(line + "\n")
            paths[name] = path
        return paths

    def summary(self) -> dict[str, int]:
        return {name: len(rows) for name, rows in self.streams().items()}


def outcomes_of(recorder: LocalCallbackRecorder) -> list[dict[str, Any]]:
    """从结果回调流中取出扁平的 outcome 字典列表。"""

    return [entry["outcome"] for entry in recorder.results]


def dump_json(path: str | Path, payload: Any) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n",
        encoding="utf-8",
    )
    return path


def jsonl_lines(rows: Iterable[dict[str, Any]]) -> list[str]:
    return [json.dumps(row, ensure_ascii=False, default=str) for row in rows]
