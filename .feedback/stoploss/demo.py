"""
End-to-end stop-loss demonstration against one long-lived service process.

Runs the three cancellation windows back to back against the *same*
ReportService (same pid, same worker thread, same connection entry), measures
write-recovery latency, and records thread-stack plus external-connection
attribution. Run with: .venv/bin/python .feedback/stoploss/demo.py
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from aiosqlite import CancelStatus, OperationCancelledError  # noqa: E402

from .external import ThreadedExternalReader, cli_external_count  # noqa: E402
from .sampling import faulthandler_sample, native_sample  # noqa: E402
from .service import ReportService  # noqa: E402

SLA = 0.200


async def window_queued(svc: ReportService) -> None:
    print("\n[window 1] cancel before the report statement starts (queued)")
    gate = threading.Event()

    def occupy():
        gate.wait(timeout=5.0)

    blocker = asyncio.ensure_future(svc.db._execute(occupy, cancellable=False))
    await asyncio.sleep(0.05)
    handle = svc.submit_report()
    await asyncio.sleep(0.05)
    print("  queued ops:", [o["op_id"] for o in svc.snapshot()["operations"]])
    status = svc.stop_loss(handle.op_id)
    gate.set()
    try:
        await handle.task
    except OperationCancelledError:
        pass
    await blocker
    print(f"  stop_loss -> {status.value}; report aborted={handle.cancelled}")


async def window_running(svc: ReportService, reader: ThreadedExternalReader) -> None:
    print("\n[window 2] cancel while the report is executing")
    # Large enough that the statement cannot finish before the cancel lands,
    # even on a heavily loaded CI box.
    handle = svc.submit_report(limit=30_000_000)
    while svc.snapshot()["current"] != handle.op_id:
        await asyncio.sleep(0.005)

    fh = faulthandler_sample()
    print("  faulthandler sees worker thread:",
          fh.mentions("_connection_worker_thread"))

    # The native sampler blocks for record+report (seconds on Linux); run it on
    # a side thread so the event loop can fire the stop-loss immediately.
    native_box: dict[str, object] = {}

    def run_native() -> None:
        native_box["sample"] = native_sample(os.getpid(), duration=0.5)

    sampler = threading.Thread(target=run_native, daemon=True)
    sampler.start()
    await asyncio.sleep(0.05)  # let the sampler attach while the query runs

    assert svc.snapshot()["current"] == handle.op_id, "report must still run"
    t0 = time.monotonic()
    status = svc.stop_loss(handle.op_id)
    assert status is CancelStatus.RUNNING, status
    try:
        await handle.task
    except OperationCancelledError:
        pass

    writes = [asyncio.ensure_future(svc.write(f"w2-{i}")) for i in range(3)]
    ids = await asyncio.gather(*writes)
    recovery = time.monotonic() - t0
    sampler.join(timeout=15)
    native = native_box.get("sample")
    if native is not None:
        print(f"  native sampler '{native.source}' captured "
              f"{len(native.text)} bytes")
    print(f"  stop_loss -> {status.value}; recovered {len(ids)} writes in "
          f"{recovery*1000:.1f} ms (SLA {SLA*1000:.0f} ms, "
          f"{'PASS' if recovery < SLA else 'FAIL'})")
    print("  external threaded reader count:", reader.ledger_count())
    print("  external sqlite3 CLI count:", cli_external_count(svc.db_path))


async def window_returned(svc: ReportService) -> None:
    print("\n[window 3] cancel right after the statement returns")
    seen: dict[str, object] = {}

    def hook(op_id: str, phase: str) -> None:
        if phase == "complete" and "status" not in seen:
            seen["status"] = svc.db.cancel(op_id)
            seen["future_done"] = svc.db._ops[op_id]["future"].done()

    svc.db.on_op_phase = hook
    handle = svc.submit_report(limit=50)
    rows = await handle.task
    print(f"  stop_loss -> {seen['status'].value}; future resolved at hook: "
          f"{seen['future_done']}; result kept: {handle.result == rows}")
    svc.db.on_op_phase = None


async def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "demo.db")
        svc = ReportService(db_path)
        await svc.start()
        pid = os.getpid()
        entry = svc.connection_entry
        print(f"pid={pid} connection_entry={entry}")

        reader = ThreadedExternalReader(db_path)
        try:
            await window_queued(svc)
            await window_running(svc, reader)
            await window_returned(svc)

            assert svc.pid == pid
            assert svc.connection_entry == entry
            assert svc.db._thread.is_alive()
            print("\nsummary: pid/connection/worker unchanged;",
                  f"aborted={svc.metrics.reports_aborted}",
                  f"completed={svc.metrics.reports_completed}",
                  f"writes={svc.metrics.writes}")
        finally:
            reader.close()
            await svc.stop()


if __name__ == "__main__":
    asyncio.run(main())
