"""Destination sinks used by :class:`DeviceAuditService`.

Each destination is a Loguru-compatible file-like sink (``write`` / ``flush``
/ ``stop``).  The sink parses the JSON envelope produced by Loguru with
``serialize=True``, records the real delivery in the ledger and appends the raw
line to an optional JSONL file.  Latency and blocking can be injected at
runtime to exercise the slow-output isolation guarantees.
"""

from __future__ import annotations

import json
import os
import threading
import time
import itertools
from pathlib import Path
from typing import Optional

from .ledger import DeliveryEntry, DeliveryLedger


def parse_audit_line(line: str) -> dict:
    """Parse a Loguru serialized record into the audit fields we need."""
    envelope = json.loads(line)
    record = envelope["record"]
    extra = record.get("extra") or {}
    return {
        "destination_hint": extra.get("audit_destination"),
        "request_id": extra["audit_request_id"],
        "global_seq": int(extra["audit_global_seq"]),
        "group": extra["audit_group"],
        "group_seq": int(extra["audit_group_seq"]),
        "rule_version": int(extra["audit_rule_version"]),
        "record_time": float(record["time"]["timestamp"]),
        "caller_thread_id": int(record["thread"]["id"]),
        "pid": int(record["process"]["id"]),
        "text": envelope.get("text", ""),
        "raw_record": record,
    }


class OutputSink:
    """One audit destination backed by a ledger and an optional JSONL file."""

    def __init__(
        self,
        destination: str,
        ledger: DeliveryLedger,
        *,
        path: Optional[os.PathLike] = None,
        delay_seconds: float = 0.0,
        label: Optional[str] = None,
    ):
        self.destination = destination
        self.label = label or destination
        self._ledger = ledger
        self._path = Path(path) if path is not None else None
        self._file = None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            # Line-buffered text append; the JSON lines end with "\n".
            self._file = open(self._path, "a", encoding="utf-8", buffering=1)
        self._delay = float(delay_seconds)
        self._delay_lock = threading.Lock()
        # Gate: set means writes pass immediately; cleared means the writer
        # thread blocks inside write() until release() (simulates a stuck output).
        self._gate = threading.Event()
        self._gate.set()
        self._ordinal = itertools.count()
        self._write_count = 0
        self._lock = threading.Lock()
        self._closed = False

    @property
    def path(self) -> Optional[Path]:
        return self._path

    @property
    def write_count(self) -> int:
        return self._write_count

    def set_delay(self, seconds: float) -> None:
        with self._delay_lock:
            self._delay = max(0.0, float(seconds))

    def get_delay(self) -> float:
        with self._delay_lock:
            return self._delay

    def block(self) -> None:
        self._gate.clear()

    def release(self) -> None:
        self._gate.set()

    @property
    def blocked(self) -> bool:
        return not self._gate.is_set()

    def wait_until_writer_idle(self, timeout: Optional[float] = None) -> bool:
        """Best-effort wait used by tests before inspecting counts."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            if self._write_count >= 0 and self._gate.is_set():
                # The Loguru writer calls us sequentially; a short sleep lets a
                # trailing write finish its ledger update.
                time.sleep(0.002)
                return True
            if deadline is not None and time.monotonic() >= deadline:
                return False
            time.sleep(0.005)

    def write(self, message) -> None:  # Loguru sink protocol
        if self._closed:
            return
        line = message if isinstance(message, str) else str(message)
        if not line.endswith("\n"):
            line += "\n"

        delay = self.get_delay()
        if delay:
            time.sleep(delay)
        # A blocked output stalls the Loguru writer thread here; queries never
        # touch this sink or its gate.
        self._gate.wait()

        parsed = parse_audit_line(line)
        entry = DeliveryEntry(
            destination=self.destination,
            request_id=parsed["request_id"],
            global_seq=parsed["global_seq"],
            group=parsed["group"],
            group_seq=parsed["group_seq"],
            rule_version=parsed["rule_version"],
            delivered_wall=time.time(),
            writer_thread_id=threading.get_ident(),
            write_ordinal=next(self._ordinal),
            raw=line,
        )

        with self._lock:
            if self._file is not None:
                self._file.write(line)
            self._write_count += 1
        # Ledger update happens after the physical write so it reflects a real
        # delivery; the ledger lock is tiny and never held during I/O.
        self._ledger.record(entry)

    def flush(self) -> None:
        with self._lock:
            if self._file is not None and not self._closed:
                self._file.flush()

    def stop(self) -> None:
        """Loguru calls this after the writer thread has drained."""
        self.close()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._gate.set()
            if self._file is not None:
                try:
                    self._file.flush()
                finally:
                    self._file.close()
                    self._file = None

    def read_lines(self) -> list:
        if self._path is None or not self._path.exists():
            return []
        with open(self._path, "r", encoding="utf-8") as handle:
            return [line for line in handle.read().splitlines() if line.strip()]
