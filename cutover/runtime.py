"""Run identity, artifact paths, file coordination and JSONL recording."""
from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_id() -> str:
    return (
        os.environ.get("LAB_EXPERIMENT")
        or os.environ.get("CUTOVER_RUN_ID")
        or "local-" + uuid.uuid4().hex[:12]
    )


def output_root() -> Path:
    configured = os.environ.get("CUTOVER_OUT")
    if configured:
        return Path(configured)
    return REPO_ROOT / "cutover-out"


class RunPaths:
    def __init__(self, run: str | None = None) -> None:
        self.run_id = run or run_id()
        self.root = output_root() / self.run_id
        self.pressure_dir = self.root / "pressure"
        self.service_dir = self.root / "cutover"
        self.pressure_dir.mkdir(parents=True, exist_ok=True)
        self.service_dir.mkdir(parents=True, exist_ok=True)
        self.control = self.root / "run-control.json"
        self.pressure_ready = self.pressure_dir / "ready.json"
        self.pressure_summary = self.pressure_dir / "summary.json"
        self.send_log = self.pressure_dir / "send-log.jsonl"
        self.events_log = self.service_dir / "events.jsonl"
        self.consume_log = self.service_dir / "consumed.jsonl"
        self.metrics_log = self.service_dir / "broker-metrics.jsonl"
        self.verdict_path = self.service_dir / "verdict.json"
        self.report_path = self.service_dir / "report.md"
        self.topology_path = self.service_dir / "topology.json"
        self.messages_path = self.service_dir / "messages.jsonl"


class JsonlRecorder:
    def __init__(self, path: Path, flush_every: int = 128) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = path.open("a", encoding="utf-8")
        self._count = 0
        self._flush_every = flush_every

    def write(self, kind: str, **fields: Any) -> dict[str, Any]:
        record = {
            "kind": kind,
            "ts_wall": time.time(),
            "ts_mono": time.monotonic(),
            **fields,
        }
        self._fh.write(
            json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            + "\n"
        )
        self._count += 1
        if self._count % self._flush_every == 0:
            self._fh.flush()
        return record

    def flush(self) -> None:
        if not self._fh.closed:
            self._fh.flush()

    def close(self) -> None:
        if not self._fh.closed:
            self._fh.flush()
            self._fh.close()


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}")
    tmp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    tmp.replace(path)


def read_json(path: Path, retries: int = 20, delay: float = 0.25) -> Any:
    for _ in range(retries):
        try:
            if path.is_file():
                return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            pass
        time.sleep(delay)
    return None


def wait_for_file(path: Path, timeout: float, poll: float = 0.2) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        payload = read_json(path, retries=1, delay=0.0)
        if payload is not None:
            return payload
        time.sleep(poll)
    return None


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def hostname() -> str:
    import socket

    return socket.gethostname()
