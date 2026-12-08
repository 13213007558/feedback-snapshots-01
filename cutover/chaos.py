"""Deterministic receipt-loss injection around authority transitions.

The fault simulates the real failure described by the exercise: a message was
sent before the cutover confirmation but its acknowledgement never reached
the producer, so the same business event is retried after the switch.  The
broker still persists every injected attempt; only the client-side receipt is
discarded.  Rules are shared through ``chaos.json`` so the controller and the
three independent writer containers agree on the same windows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from .model import read_json


@dataclass(slots=True)
class ChaosWindow:
    name: str
    center_ms: int
    radius_ms: int
    drops_per_writer: int = 2
    target_side: Optional[str] = None

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "ChaosWindow":
        return cls(
            name=value["name"],
            center_ms=int(value["center_ms"]),
            radius_ms=int(value.get("radius_ms", 1500)),
            drops_per_writer=int(value.get("drops_per_writer", 2)),
            target_side=value.get("target_side"),
        )

    def matches(self, event_created_ms: int, target_side: str) -> bool:
        if self.target_side is not None and target_side != self.target_side:
            return False
        return abs(event_created_ms - self.center_ms) <= self.radius_ms


@dataclass
class ChaosPlan:
    enabled: bool = True
    windows: List[ChaosWindow] = field(default_factory=list)

    @classmethod
    def load(cls, path: Path, enabled: bool = True) -> "ChaosPlan":
        value = read_json(path, default=None)
        if not value:
            return cls(enabled=enabled, windows=[])
        return cls(
            enabled=bool(value.get("enabled", enabled)),
            windows=[ChaosWindow.from_dict(item) for item in value.get("windows", [])],
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "enabled": self.enabled,
            "windows": [
                {
                    "name": w.name,
                    "center_ms": w.center_ms,
                    "radius_ms": w.radius_ms,
                    "drops_per_writer": w.drops_per_writer,
                    "target_side": w.target_side,
                }
                for w in self.windows
            ],
        }

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


class ReceiptDropInjector:
    """Per-writer stateful drop counter evaluated against shared windows."""

    def __init__(self, plan: ChaosPlan, writer_id: str):
        self.plan = plan
        self.writer_id = writer_id
        self._dropped: Dict[str, int] = {window.name: 0 for window in plan.windows}

    def should_drop(self, event_created_ms: int, target_side: str) -> Optional[ChaosWindow]:
        if not self.plan.enabled:
            return None
        for window in self.plan.windows:
            if self._dropped.get(window.name, 0) >= window.drops_per_writer:
                continue
            if window.matches(event_created_ms, target_side):
                self._dropped[window.name] += 1
                return window
        return None
