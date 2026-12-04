"""Append-only JSONL audit trail for sign-off, discovery and enablement."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class AuditLog:
    """Small JSONL event sink shared by the orchestrator and worker processes.

    Every event is one JSON object per line. Each emit opens, appends and
    closes the file so separate processes (the sign-off driver and the later
    enablement worker) can contribute to the same trail without a shared
    in-memory handle.
    """

    def __init__(self, path: str | os.PathLike[str]):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.touch()

    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        record = {"ts": utc_now_iso(), "seq": self._next_seq(), "event": kind, **fields}
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        return record

    def _next_seq(self) -> int:
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                return sum(1 for _ in handle) + 1
        except OSError:
            return 1

    def read_events(self) -> list[dict[str, Any]]:
        events: list[dict[str, Any]] = []
        if not self.path.exists():
            return events
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
        return events
