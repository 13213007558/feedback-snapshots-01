"""Evidence collection for a parser hot-switch.

A cutover is only defensible if every claim it makes can be reconciled against
three independent ledgers:

1. **Socket reads** -- bytes actually pulled off each live file descriptor, so a
   connection that kept serving through the switch proves the socket was never
   closed and that post-switch replies really traversed the new parser.
2. **CPU stacks** -- the exact ``perf record`` (Linux staging) / ``sample`` or
   ``dtrace`` (macOS) invocation that attributes CPU time to the parser, so the
   "network wait vs. parse" question is answered from stacks rather than guesses.
3. **Client receipts** -- an append-only ledger of request id -> backend that
   parsed its reply, with a monotonic business id, so no reply is double-counted
   and every post-switch sample is attributable to the new backend.

This module owns only measurement and recording. It performs no switching.
"""

from __future__ import annotations

import json
import os
import resource
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

MiB = 1024 * 1024


def rss_mib() -> float:
    """Current resident set size of this process in MiB.

    A budget on *extra* RSS must measure the current footprint before and after
    the switch, not a monotonic peak. Linux exposes the current resident page
    count directly in ``/proc/self/statm``. On macOS (where the sandbox runs the
    verification) the current resident bytes are read from the Mach task info;
    only if that is unavailable do we fall back to the high-water mark, which is
    a conservative over-estimate rather than a zero.
    """
    proc_statm = "/proc/self/statm"
    if os.path.exists(proc_statm):
        page_size = resource.getpagesize()
        with open(proc_statm, "rb") as handle:
            resident_pages = int(handle.read().split()[1])
        return resident_pages * page_size / MiB
    current = _macos_current_rss_bytes()
    if current is not None:
        return current / MiB
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / MiB


def _macos_current_rss_bytes() -> Optional[int]:
    """Read current resident bytes from Mach ``task_vm_info`` (flavour 22).

    The struct's total size must be the kernel's ``TASK_VM_INFO_COUNT`` (42
    ints); an undersized buffer returns ``KERN_INVALID_ARGUMENT``. Only the
    leading fields are interpreted, with padding sized to match exactly.
    """
    try:
        import ctypes
        import ctypes.util

        libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
        port = ctypes.c_uint32.in_dll(libc, "mach_task_self_").value

        class TaskVmInfo(ctypes.Structure):
            _fields_ = [
                ("virtual_size", ctypes.c_uint64),
                ("region_count", ctypes.c_int32),
                ("page_size", ctypes.c_int32),
                ("resident_size", ctypes.c_uint64),
                ("phys_footprint", ctypes.c_uint64),
                ("mach_footprint", ctypes.c_uint64),
                ("inner_footprint", ctypes.c_uint64),
                ("compressed", ctypes.c_uint64),
                ("compressions_swapped", ctypes.c_uint64),
                ("decompressions", ctypes.c_uint64),
                ("legacy_compressed", ctypes.c_uint64),
                ("external_pagecount", ctypes.c_uint64),
                ("internal_pagecount", ctypes.c_uint64),
                ("purgeable_volatile", ctypes.c_uint64),
                ("purgeable_volatile_compressed", ctypes.c_uint64),
                ("reusable", ctypes.c_uint64),
                ("reusable_compressed", ctypes.c_uint64),
                ("speculative", ctypes.c_uint64),
                ("policy", ctypes.c_int32),
                ("tag_pressure", ctypes.c_int32),
                ("min_address", ctypes.c_uint64),
                ("max_address", ctypes.c_uint64),
                ("unused", ctypes.c_uint32 * 14),
            ]

        info = TaskVmInfo()
        count = ctypes.c_uint32(ctypes.sizeof(info) // ctypes.sizeof(ctypes.c_int32))
        rc = libc.task_info(port, 22, ctypes.byref(info), ctypes.byref(count))
        if rc == 0:
            return int(info.resident_size)
    except (OSError, AttributeError, ValueError):
        return None
    return None


class SocketByteCounter:
    """Per-fd running tally of bytes read from a socket.

    The counter wraps the parser's own ``read_from_socket`` (sync) rather than
    intercepting the kernel, so it counts exactly the bytes each *parser backend*
    consumed, which is what has to match between the old and new parser across a
    switch on the same socket. Counters are keyed by the connection's id so the
    ledger survives the parser object being replaced.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_conn: dict[int, dict[str, int]] = {}

    def record(self, conn_id: int, backend: str, byte_count: int) -> None:
        if byte_count <= 0:
            return
        with self._lock:
            bucket = self._by_conn.setdefault(
                conn_id, {"python": 0, "hiredis": 0, "total": 0}
            )
            bucket[backend] = bucket.get(backend, 0) + byte_count
            bucket["total"] += byte_count

    def snapshot(self) -> dict[int, dict[str, int]]:
        with self._lock:
            return {
                conn_id: dict(bucket) for conn_id, bucket in self._by_conn.items()
            }

    def total_for(self, conn_id: int) -> int:
        """Cumulative bytes read on one connection fd across both backends."""
        with self._lock:
            return self._by_conn.get(conn_id, {}).get("total", 0)


@dataclass
class Receipt:
    """One client-visible reply reconciled to the backend that parsed it."""

    seq: int
    business_id: str
    backend: str
    conn_id: int
    socket_bytes: int
    elapsed_ms: float
    at: float = field(default_factory=time.time)
    digest: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "business_id": self.business_id,
            "backend": self.backend,
            "conn_id": self.conn_id,
            "socket_bytes": self.socket_bytes,
            "elapsed_ms": round(self.elapsed_ms, 4),
            "at": round(self.at, 6),
            "digest": self.digest,
        }


class SwitchError(RuntimeError):
    """Raised when a hot-switch cannot be made safely."""


class ReceiptLedger:
    """Append-only, thread-safe ledger of client receipts.

    Business ids are asserted unique on append: the service guarantees them, and
    a duplicate here means two replies were reconciled to one request, which must
    fail loudly rather than be silently overwritten.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen_business_ids: set[str] = set()
        self._receipts: list[Receipt] = []
        self._seq = 0

    def append(
        self,
        business_id: str,
        backend: str,
        conn_id: int,
        socket_bytes: int,
        elapsed_ms: float,
        digest: Optional[str] = None,
    ) -> Receipt:
        with self._lock:
            if business_id in self._seen_business_ids:
                raise SwitchError(
                    f"duplicate business id {business_id!r}: a reply was "
                    "reconciled twice"
                )
            self._seen_business_ids.add(business_id)
            self._seq += 1
            receipt = Receipt(
                seq=self._seq,
                business_id=business_id,
                backend=backend,
                conn_id=conn_id,
                socket_bytes=socket_bytes,
                elapsed_ms=elapsed_ms,
                digest=digest,
            )
            self._receipts.append(receipt)
            return receipt

    def all(self) -> list[Receipt]:
        with self._lock:
            return list(self._receipts)

    def count_by_backend(self) -> dict[str, int]:
        with self._lock:
            out: dict[str, int] = {}
            for receipt in self._receipts:
                out[receipt.backend] = out.get(receipt.backend, 0) + 1
            return out

    def write_jsonl(self, path: str | Path) -> None:
        path = Path(path)
        with self._lock, path.open("w", encoding="utf-8") as handle:
            for receipt in self._receipts:
                handle.write(json.dumps(receipt.as_dict(), sort_keys=True) + "\n")


def perf_record_cmd(pid: int, output_path: str, duration_s: int = 20) -> list[str]:
    """Linux staging command to capture on-CPU parser stacks for one process.

    Returns the argv to run on the Linux pre-prod host (the macOS sandbox has no
    ``perf``). The call graph is recorded with frame pointers so the pure-Python
    parser's ``read_response`` / ``SocketBuffer`` frames and hiredis' C frames are
    both attributable.
    """
    return [
        "perf",
        "record",
        "-g",
        "--freq",
        "997",
        "-p",
        str(pid),
        "-o",
        str(output_path),
        "--",
        "sleep",
        str(duration_s),
    ]


def perf_report_cmd(output_path: str) -> list[str]:
    """Render the captured perf data, keeping child (parser) call chains first."""
    return ["perf", "report", "--stdio", "-i", str(output_path), "--children"]


def macos_sample_cmd(pid: int, duration_s: int, output_path: str) -> list[str]:
    """macOS equivalent of ``perf record`` for local verification."""
    return ["sample", str(pid), str(duration_s), "-mayDie", "-file", str(output_path)]


def dtrace_onself_cmd(pid: int, duration_s: int) -> list[str]:
    """Kernel-level on-CPU profiling via dtrace when ``sample`` is unavailable."""
    script = (
        "profile-997 /pid == $target/ { @[ustack(40)] = count(); } "
        f"tick-{duration_s}s {{ exit(0); }}"
    )
    return ["dtrace", "-p", str(pid), "-n", script]
