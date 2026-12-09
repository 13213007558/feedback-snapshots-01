"""Thread-safe JSONL evidence recording for the drill."""
from __future__ import annotations

import contextlib
import json
import threading
import time
from pathlib import Path
from typing import Any


class Evidence:
    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._locks: dict[str, threading.Lock] = {}
        self._global = threading.Lock()
        self._files: dict[str, Any] = {}

    def _lock(self, name: str) -> threading.Lock:
        with self._global:
            lock = self._locks.get(name)
            if lock is None:
                lock = threading.Lock()
                self._locks[name] = lock
            return lock

    def record(self, name: str, row: dict[str, Any]) -> None:
        row = {"ts": time.time(), **row}
        path = self.run_dir / f"{name}.jsonl"
        with self._lock(name):
            fh = self._files.get(name)
            if fh is None:
                fh = open(path, "a", encoding="utf-8")
                self._files[name] = fh
            fh.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
            fh.flush()

    def write_json(self, name: str, payload: Any) -> Path:
        path = self.run_dir / name
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2,
                                  sort_keys=True), encoding="utf-8")
        tmp.replace(path)
        return path

    def read_jsonl(self, name: str) -> list[dict[str, Any]]:
        path = self.run_dir / f"{name}.jsonl"
        if not path.exists():
            return []
        rows = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                rows.append(json.loads(line))
        return rows

    def close(self) -> None:
        for fh in self._files.values():
            with contextlib.suppress(Exception):
                fh.close()
        self._files.clear()
