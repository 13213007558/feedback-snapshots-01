"""Shared run identity, artifact paths and thread-safe JSONL recording."""
from __future__ import annotations

import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def run_id() -> str:
    return (os.environ.get('LAB_EXPERIMENT')
            or os.environ.get('CUTOVER_RUN_ID')
            or 'local-' + uuid.uuid4().hex[:12])


def output_root() -> Path:
    configured = os.environ.get('CUTOVER_OUT')
    if configured:
        return Path(configured)
    return REPO_ROOT / 'cutover-out'


class RunPaths:
    def __init__(self, run: str | None = None):
        self.run_id = run or run_id()
        self.root = output_root() / self.run_id
        self.pressure_dir = self.root / 'pressure'
        self.cutover_dir = self.root / 'cutover'
        self.pressure_dir.mkdir(parents=True, exist_ok=True)
        self.cutover_dir.mkdir(parents=True, exist_ok=True)
        self.control = self.root / 'run-control.json'
        self.topology_ready = self.root / 'topology-ready.json'
        self.pressure_ready = self.pressure_dir / 'ready.json'
        self.pressure_summary = self.pressure_dir / 'summary.json'
        self.burst_started = self.pressure_dir / 'burst-started.json'
        self.burst_done = self.pressure_dir / 'burst-done.json'
        self.send_log = self.pressure_dir / 'send-log.jsonl'
        self.events_log = self.cutover_dir / 'events.jsonl'
        self.exec_log = self.cutover_dir / 'executions.jsonl'
        self.skip_log = self.cutover_dir / 'skips.jsonl'
        self.metric_log = self.cutover_dir / 'broker-metrics.jsonl'
        self.verdict_path = self.cutover_dir / 'verdict.json'
        self.report_path = self.cutover_dir / 'report.md'
        self.order_path = self.cutover_dir / 'per-device-order.json'
        self.rate_curve_path = self.cutover_dir / 'rate-curve.csv'


class JsonlRecorder:
    """Append-only JSONL writer safe for use from several worker threads.

    Writes are buffered and flushed periodically and on close; the artifacts are
    read only after the recorder is closed (or an explicit flush), so per-record
    flush through the shared worktree mount would only add latency.
    """

    def __init__(self, path: Path, flush_every: int = 256):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._fh = path.open('a', encoding='utf-8')
        self._count = 0
        self._flush_every = flush_every

    def write(self, kind: str, **fields: Any) -> dict[str, Any]:
        record = {'kind': kind, 'ts_wall': time.time(), 'ts_mono': time.monotonic(), **fields}
        line = json.dumps(record, ensure_ascii=False, separators=(',', ':'), default=str)
        with self._lock:
            self._fh.write(line + '\n')
            self._count += 1
            if self._count % self._flush_every == 0:
                self._fh.flush()
        return record

    def flush(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.flush()
                self._fh.close()


def write_json_atomic(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f'.tmp-{os.getpid()}-{threading.get_ident()}')
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2, default=str),
                   encoding='utf-8')
    tmp.replace(path)


def read_json(path: Path, retries: int = 20, delay: float = 0.25) -> dict[str, Any] | None:
    for _ in range(retries):
        try:
            if path.is_file():
                return json.loads(path.read_text(encoding='utf-8'))
        except (json.JSONDecodeError, OSError):
            pass
        time.sleep(delay)
    return None


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records


def wait_for_file(path: Path, timeout: float, poll: float = 0.25) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        payload = read_json(path, retries=1, delay=0.0)
        if payload is not None:
            return payload
        time.sleep(poll)
    return None


def hostname() -> str:
    return os.environ.get('HOSTNAME') or socket_hostname()


def socket_hostname() -> str:
    import socket
    return socket.gethostname()
