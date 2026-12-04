"""Structured recording of paths, contents and filesystem state."""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import tempfile
import time
from typing import Any


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Recorder:
    """Collects ordered events and invariant checks for one backend run."""

    def __init__(self, backend: str) -> None:
        self.backend = backend
        self.started_at = time.time()
        self.events: list[dict[str, Any]] = []
        self.checks: list[dict[str, Any]] = []
        self._seq = 0

    def event(self, kind: str, **fields: Any) -> dict[str, Any]:
        self._seq += 1
        event = {"seq": self._seq, "kind": kind, **fields}
        self.events.append(event)
        return event

    def check(self, name: str, ok: bool, detail: str = "", scenario: str = "") -> dict[str, Any]:
        record = {
            "name": name,
            "ok": bool(ok),
            "detail": detail,
            "scenario": scenario,
        }
        self.checks.append(record)
        return record

    def snapshot_path(self, path: str | pathlib.Path | None) -> dict[str, Any]:
        if path is None:
            return {"path": None, "exists": False}
        target = pathlib.Path(path)
        try:
            if target.is_file():
                data = target.read_bytes()
                return {
                    "path": str(target),
                    "exists": True,
                    "is_file": True,
                    "size": target.stat().st_size,
                    "sha256": sha256_bytes(data),
                }
            if target.exists():
                return {
                    "path": str(target),
                    "exists": True,
                    "is_file": False,
                    "is_dir": target.is_dir(),
                }
            return {"path": str(target), "exists": False, "is_file": False}
        except OSError as exc:
            return {"path": str(target), "exists": target.exists(), "error": f"{type(exc).__name__}: {exc}"}

    def temp_entries(self) -> list[str]:
        root = pathlib.Path(tempfile.tempdir or tempfile.gettempdir())
        try:
            return sorted(entry.name for entry in root.iterdir())
        except OSError:
            return []

    def exit_order(self, scenario: str) -> list[str]:
        return [
            event["call_id"]
            for event in self.events
            if event.get("scenario") == scenario and event["kind"] == "holder_exited"
        ]

    def acquisition_order(self, scenario: str) -> list[str]:
        return [
            event["call_id"]
            for event in self.events
            if event.get("scenario") == scenario and event["kind"] == "hold_acquired"
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "started_at_unix": self.started_at,
            "events": self.events,
            "checks": self.checks,
            "exit_orders": {
                scenario: self.exit_order(scenario)
                for scenario in {e.get("scenario") for e in self.events if e.get("scenario")}
            },
        }


@dataclasses.dataclass(frozen=True)
class ContentRecord:
    call_id: str
    label: str
    path_rel: str
    text: str
    sha256: str
    bytes_len: int
