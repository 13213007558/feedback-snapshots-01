"""Worker threads and the idempotent business handler for the T27 drill."""
from __future__ import annotations

import contextlib
import random
import threading
import time
from queue import Empty as QueueEmpty
from typing import Any

from kombu import Connection

from .ledger import JobLedger


class RetryableFailure(Exception):
    def __init__(self, attempt: int) -> None:
        super().__init__(f"transient business failure on attempt {attempt}")
        self.attempt = attempt


def make_connection(url: str, cfg) -> Connection:
    return Connection(url, transport_options=cfg.transport_options())


def handle_message(message, body: dict[str, Any], side: str, worker_id: str,
                   ledger: JobLedger, cfg, evidence) -> dict[str, Any]:
    """Apply the business effect with the job-table idempotency barrier.

    Returns an outcome dict. Raises RetryableFailure for failures that must be
    requeued through Kombu's restore path.
    """
    headers = message.headers or {}
    biz_id = headers.get("biz_id") or body.get("biz_id")
    kind = headers.get("kind") or body.get("kind", "normal")
    lease = headers.get("kombu_lease")
    attempt = ledger.next_attempt(biz_id, side)
    owner = f"{side}-{worker_id}-{threading.get_ident()}"

    if kind == "crosslease" and side == "old" and attempt == 1:
        # The original long task crosses the visibility lease; the transport
        # sweeps/restores it while this handler is still running.
        time.sleep(cfg.slow_seconds)
    elif kind == "retry" and attempt < 2:
        time.sleep(cfg.fast_seconds)
        raise RetryableFailure(attempt)
    elif kind == "poison" and attempt < 3:
        time.sleep(cfg.fast_seconds)
        raise RetryableFailure(attempt)
    elif kind == "poison":
        status = ledger.record_failure(
            biz_id, side, owner, kind, attempt, "persistent failure")
        return {"action": "dead", "outcome": f"ledger-{status}",
                "attempt": attempt, "lease": lease, "biz_id": biz_id,
                "kind": kind}
    else:
        time.sleep(cfg.fast_seconds * random.uniform(0.5, 1.5))

    commit = ledger.commit_effect(biz_id, side, owner, kind)
    return {"action": "ack", "outcome": f"commit-{commit}",
            "attempt": attempt, "lease": lease, "biz_id": biz_id,
            "kind": kind, "owner": owner}


class WorkerThread(threading.Thread):
    def __init__(self, cfg, side: str, worker_id: int, queue: str,
                 ledger: JobLedger, evidence, stop: threading.Event) -> None:
        super().__init__(name=f"t27-worker-{side}-{worker_id}", daemon=True)
        self.cfg = cfg
        self.side = side
        self.worker_id = worker_id
        self.queue = queue
        self.ledger = ledger
        self.evidence = evidence
        self.stop_event = stop
        self.processed = 0
        self.suppressed = 0
        self.retried = 0
        self.errors = 0
        self._conn: Connection | None = None
        self._sq = None

    def run(self) -> None:
        try:
            self._conn = make_connection(
                self.cfg.old_url if self.side == "old" else self.cfg.new_url,
                self.cfg)
            self._sq = self._conn.SimpleQueue(self.queue)
        except Exception as exc:  # pragma: no cover - infra failure
            self.evidence.record("worker-errors", {
                "side": self.side, "worker": self.worker_id,
                "phase": "connect", "error": repr(exc)})
            return

        while not self.stop_event.is_set():
            try:
                message = self._sq.get(block=True, timeout=0.2)
            except QueueEmpty:
                continue
            except Exception as exc:
                self.errors += 1
                self.evidence.record("worker-errors", {
                    "side": self.side, "worker": self.worker_id,
                    "phase": "get", "error": repr(exc)})
                time.sleep(0.2)
                continue

            self.processed += 1
            is_redelivered = bool(
                message.delivery_info.get("redelivered")
                or (message.headers or {}).get("redelivered"))
            row_base = {
                "side": self.side, "worker": self.worker_id,
                "delivery_tag": message.delivery_tag,
                "redelivered": is_redelivered,
            }
            try:
                body = message.payload
                result = handle_message(
                    message, body, self.side, str(self.worker_id),
                    self.ledger, self.cfg, self.evidence)
            except RetryableFailure as exc:
                self.retried += 1
                self.evidence.record("deliveries", {
                    **row_base, "biz_id": (message.headers or {}).get("biz_id"),
                    "kind": (message.headers or {}).get("kind"),
                    "attempt": exc.attempt, "outcome": "retry-requeue",
                    "lease": (message.headers or {}).get("kombu_lease")})
                self._reject(message)
                continue
            except Exception as exc:  # noqa: BLE001 - keep the worker alive
                self.errors += 1
                self.evidence.record("deliveries", {
                    **row_base, "outcome": "handler-error",
                    "error": repr(exc),
                    "lease": (message.headers or {}).get("kombu_lease")})
                self._reject(message)
                continue

            if result["outcome"] == "commit-already":
                self.suppressed += 1
            self.evidence.record("deliveries", {**row_base, **result})
            if result["action"] == "dead":
                self._ack(message)
            else:
                self._ack(message)

    def _ack(self, message) -> None:
        try:
            message.ack()
        except Exception as exc:  # noqa: BLE001
            self.errors += 1
            self.evidence.record("worker-errors", {
                "side": self.side, "worker": self.worker_id,
                "phase": "ack", "error": repr(exc)})

    def _reject(self, message) -> None:
        try:
            message.reject(requeue=True)
        except Exception as exc:  # noqa: BLE001
            self.errors += 1
            self.evidence.record("worker-errors", {
                "side": self.side, "worker": self.worker_id,
                "phase": "reject", "error": repr(exc)})

    def close(self) -> None:
        with contextlib.suppress(Exception):
            if self._sq is not None:
                self._sq.close()
        with contextlib.suppress(Exception):
            if self._conn is not None:
                self._conn.close()


class SweeperThread(threading.Thread):
    """Dedicated visibility-timeout sweep for one Redis side.

    The worker drain loops also sweep, but a handler blocked inside a long
    task must not delay lease recovery; this thread owns an independent
    connection and sweeps on a short period.
    """

    def __init__(self, cfg, side: str, evidence, stop: threading.Event) -> None:
        super().__init__(name=f"t27-sweeper-{side}", daemon=True)
        self.cfg = cfg
        self.side = side
        self.evidence = evidence
        self.stop_event = stop
        self.scans = 0
        self.restores = 0
        self.errors = 0
        self._conn: Connection | None = None

    def run(self) -> None:
        url = self.cfg.old_url if self.side == "old" else self.cfg.new_url
        try:
            self._conn = make_connection(url, self.cfg)
            channel = self._conn.default_channel
        except Exception as exc:  # pragma: no cover
            self.evidence.record("worker-errors", {
                "side": self.side, "phase": "sweeper-connect",
                "error": repr(exc)})
            return
        while not self.stop_event.is_set():
            try:
                qos = channel.qos
                before = getattr(qos, "_lease_generation", 0)
                qos.restore_visible(num=None, interval=1)
                after = getattr(qos, "_lease_generation", before)
                self.restores += max(0, after - before)
                self.scans += 1
            except Exception as exc:  # noqa: BLE001
                self.errors += 1
                self.evidence.record("worker-errors", {
                    "side": self.side, "phase": "sweep",
                    "error": repr(exc)})
            self.stop_event.wait(self.cfg.sweep_interval)

    def close(self) -> None:
        with contextlib.suppress(Exception):
            if self._conn is not None:
                self._conn.close()
