"""网关运行时状态：批准版本配置、切换日志、调用方凭证与请求审计。

这里的“配置切换”是题目要求的关键扰动：请求准备（第一段中间件）完成后，
全局批准版本可以从 v1 切到 v2；第二段校验必须仍使用请求内冻结的快照。
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from gateway_demo.contracts import ContractRegistry


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class SwitchEvent:
    seq: int
    at: str
    line: str
    from_version: str
    to_version: str
    reason: str
    phase: str  # "after_prepare"（请求准备后切换）或 "manual"（控制端点）

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "at": self.at,
            "line": self.line,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "reason": self.reason,
            "phase": self.phase,
        }


@dataclass
class GatewayConfig:
    """当前批准版本（会被运行中的请求“看到”的全局配置）。"""

    initial: Optional[dict[str, str]] = None
    _approved: dict[str, str] = field(default_factory=dict)
    switches: list[SwitchEvent] = field(default_factory=list)
    _seq: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def __post_init__(self) -> None:
        if not self._approved:
            self._approved = dict(self.initial or {"widgets": "v1"})

    def approved_version(self, line: str) -> str:
        with self._lock:
            return self._approved[line]

    def switch(
        self,
        line: str,
        version: str,
        reason: str = "config switch",
        phase: str = "manual",
    ) -> SwitchEvent:
        with self._lock:
            previous = self._approved.get(line)
            self._seq += 1
            event = SwitchEvent(
                seq=self._seq,
                at=_now_iso(),
                line=line,
                from_version=previous or "",
                to_version=version,
                reason=reason,
                phase=phase,
            )
            self._approved[line] = version
            self.switches.append(event)
            return event

    def reset(self) -> None:
        with self._lock:
            self._approved = {"widgets": "v1"}
            self.switches.clear()
            self._seq = 0

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "approved": dict(self._approved),
                "switches": [event.to_dict() for event in self.switches],
            }


# 演示用令牌 -> 调用方身份与作用域（真实网关里这一步来自鉴权中间件/IdP）
TOKENS: dict[str, dict[str, Any]] = {
    "demo-viewer": {
        "principal": "viewer-001",
        "display_name": "只读演示用户",
        "scopes": ["widgets:read"],
    },
    "demo-editor": {
        "principal": "editor-001",
        "display_name": "编辑演示用户",
        "scopes": ["widgets:read", "widgets:write"],
    },
}

# 操作 -> 所需作用域；操作由第一段从契约中选定，鉴权按选定操作核对
OPERATION_SCOPES: dict[str, str] = {
    "getWidget": "widgets:read",
    "updateWidget": "widgets:write",
}

API_PREFIX = "/api/"
CONTROL_PREFIX = "/__demo/"


class GatewayRuntime:
    def __init__(self) -> None:
        self.registry = ContractRegistry()
        self.config = GatewayConfig()
        self.audit: list[dict[str, Any]] = []
        self._audit_seq = 0
        self._audit_lock = threading.Lock()

    def next_audit_seq(self) -> int:
        with self._audit_lock:
            self._audit_seq += 1
            return self._audit_seq

    def add_audit(self, record: dict[str, Any]) -> dict[str, Any]:
        record["seq"] = self.next_audit_seq()
        record["at"] = _now_iso()
        with self._audit_lock:
            self.audit.append(record)
            # 演示进程内只保留最近 50 条
            if len(self.audit) > 50:
                self.audit.pop(0)
        return record

    def reset(self) -> None:
        self.config.reset()
        with self._audit_lock:
            self.audit.clear()
            self._audit_seq = 0
