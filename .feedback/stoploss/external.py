"""
Readings taken through a connection that is genuinely external to the
service's own CancellableConnection.

Two independent means are provided so the test can attribute writes to the
shared database rather than to any in-process caching:

* an in-process ``sqlite3`` connection living on its own dedicated thread;
* a separate OS process using the system ``sqlite3`` CLI.
"""

from __future__ import annotations

import queue
import sqlite3
import subprocess
import threading
from typing import Any, Optional


class ThreadedExternalReader:
    """Blocking sqlite3 connection on a dedicated thread (separate from worker)."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._requests: "queue.Queue[tuple[str, Any]]" = queue.Queue()
        self._results: "queue.Queue[Any]" = queue.Queue()
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._loop, name="external-reader", daemon=True
        )
        self._thread.start()

    def _loop(self) -> None:
        # isolation_level=None and read-only-ish default; open fresh, no cache
        # sharing with the service connection.
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.execute("pragma busy_timeout=15000")
        while not self._stop.is_set():
            try:
                kind, payload = self._requests.get(timeout=0.05)
            except queue.Empty:
                continue
            try:
                if kind == "scalar":
                    value = conn.execute(payload).fetchone()[0]
                    self._results.put(("ok", value))
                elif kind == "close":
                    conn.close()
                    self._results.put(("ok", None))
                    return
            except BaseException as exc:  # surface real failures to the caller
                self._results.put(("err", repr(exc)))

    def _call(self, kind: str, payload: str, timeout: float = 20.0) -> Any:
        self._requests.put((kind, payload))
        status, value = self._results.get(timeout=timeout)
        if status == "err":
            raise RuntimeError(value)
        return value

    def ledger_count(self) -> int:
        return int(self._call("scalar", "select count(*) from ledger"))

    def ledger_note(self, row_id: int) -> str:
        return str(
            self._call(
                "scalar",
                f"select note from ledger where id={int(row_id)}",
            )
        )

    def close(self) -> None:
        self._call("close", "")
        self._stop.set()
        self._thread.join(timeout=5)


def cli_external_count(db_path: str) -> Optional[int]:
    """Read via a separate process with the sqlite3 CLI (None if unavailable)."""
    try:
        proc = subprocess.run(
            ["sqlite3", db_path, "select count(*) from ledger;"],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return int(proc.stdout.strip())
