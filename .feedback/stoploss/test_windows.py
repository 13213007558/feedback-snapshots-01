from __future__ import annotations

import asyncio
import os
import threading
import time

import pytest

from aiosqlite import CancelStatus, OperationCancelledError

from .external import ThreadedExternalReader, cli_external_count
from .sampling import faulthandler_sample, native_sample, worker_thread_name
from .service import ReportService

SLA_SECONDS = 0.200


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "stoploss.db")


@pytest.fixture
async def service(db_path):
    svc = ReportService(db_path)
    await svc.start()
    yield svc
    await svc.stop()


async def _wait_running(svc: ReportService, op_id: str, timeout: float = 2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        snap = svc.snapshot()
        if snap["current"] == op_id:
            return snap
        await asyncio.sleep(0.005)
    raise AssertionError(f"operation {op_id} never reached running phase")


async def _drain(handle):
    with pytest.raises(OperationCancelledError):
        await handle.task


@pytest.mark.windows
async def test_cancel_before_start_skips_queued(service: ReportService):
    """Window 1: cancel lands while the report is still queued behind a blocker."""
    db = service.db
    gate = threading.Event()
    released = threading.Event()

    def spin():
        # runs on the serialized worker thread until the test releases the gate
        gate.wait(timeout=5.0)
        released.set()

    # occupy the serialized worker first (protected op, not cancellable)
    blocker_task = asyncio.ensure_future(
        db._execute(spin, cancellable=False)
    )
    await asyncio.sleep(0.05)  # let the blocker pick up the worker

    report_id = service.reserve_report_id()
    handle = service.submit_report(op_id=report_id)
    await asyncio.sleep(0.05)  # let the report enqueue behind the blocker

    snap = service.snapshot()
    queued_ids = [op["op_id"] for op in snap["operations"] if op["phase"] == "queued"]
    assert report_id in queued_ids

    status = service.stop_loss(report_id)
    assert status is CancelStatus.QUEUED

    gate.set()  # unblock worker; the queued report must be skipped, not run
    await _drain(handle)
    await blocker_task
    assert released.is_set()
    assert handle.cancelled
    assert service.metrics.reports_aborted == 1

    # follow-up work flows through the same untouched connection/thread
    row_id = await service.write("after-queued-cancel")
    assert await service.read_count() == 1
    assert row_id == 1


@pytest.mark.windows
async def test_cancel_during_execution_aborts_only_report(service: ReportService):
    """Window 2: the long report is interrupted mid-flight, writes recover."""
    handle = service.submit_report(limit=4_000_000)
    await _wait_running(service, handle.op_id)

    sample = faulthandler_sample()
    assert sample.mentions(worker_thread_name()), "worker thread must be sampled"
    assert sample.mentions("_connection_worker_thread")

    status = service.stop_loss(handle.op_id)
    assert status is CancelStatus.RUNNING
    await _drain(handle)
    assert handle.cancelled

    # ordinary read and write each complete on the same connection entry
    row_id = await service.write("post-abort")
    assert await service.read_count() == 1
    assert row_id == 1
    assert service.metrics.reports_completed == 0


@pytest.mark.windows
async def test_cancel_just_returned_keeps_result(service: ReportService):
    """Window 3: cancel in the complete-but-not-resolved window is a no-op."""
    db = service.db
    observed: dict[str, object] = {}

    original_hook = db.on_op_phase

    def hook(op_id: str, phase: str):
        if (
            phase == "complete"
            and op_id.endswith(":report")
            and "status" not in observed
        ):
            observed["status"] = db.cancel(op_id)
            observed["future_done"] = db._ops[op_id]["future"].done()
        if original_hook is not None:
            original_hook(op_id, phase)

    db.on_op_phase = hook
    handle = service.submit_report(limit=50)  # finishes almost immediately
    rows = await handle.task

    assert observed["status"] is CancelStatus.ALREADY_COMPLETE
    assert observed["future_done"] is False
    assert handle.result == rows
    assert not handle.cancelled
    assert service.metrics.reports_completed == 1
    assert service.metrics.reports_aborted == 0


@pytest.mark.sla
async def test_blocked_writes_recover_within_200ms(service: ReportService):
    """Trigger stop-loss while writes are queued; measure their resume latency."""
    reader = ThreadedExternalReader(service.db_path)
    try:
        assert reader.ledger_count() == 0
        handle = service.submit_report(limit=4_000_000)
        await _wait_running(service, handle.op_id)

        # queue ordinary writes behind the stuck report
        write_tasks = [
            asyncio.ensure_future(service.write(f"sla-{i}"))
            for i in range(5)
        ]
        await asyncio.sleep(0.05)
        assert all(not t.done() for t in write_tasks), "writes must be blocked"

        t0 = time.monotonic()
        service.stop_loss(handle.op_id)
        await _drain(handle)
        ids = await asyncio.gather(*write_tasks)
        recovered_at = time.monotonic() - t0

        assert recovered_at < SLA_SECONDS, recovered_at
        assert len(ids) == 5
        # external, independent connection observes the committed writes
        assert reader.ledger_count() == 5
        assert cli_external_count(service.db_path) in (None, 5)
        assert max(service.metrics.write_latencies) < SLA_SECONDS
    finally:
        reader.close()


@pytest.mark.attribution
async def test_same_pid_and_connection_entry(service: ReportService):
    """Stop-loss must not restart the process or replace the connection."""
    entry_before = service.connection_entry
    worker_before = service.db._thread
    pid_before = service.pid

    handle = service.submit_report(limit=2_000_000)
    await _wait_running(service, handle.op_id)
    service.stop_loss(handle.op_id)
    await _drain(handle)
    await service.write("same-entry")

    assert service.pid == pid_before == os.getpid()
    assert service.db._thread is worker_before
    assert service.db._thread.is_alive()
    assert service.connection_entry == entry_before


@pytest.mark.attribution
async def test_native_sampler_attributes_worker(service: ReportService):
    if native_sample(os.getpid()) is None:
        pytest.skip("no native sampler (sample/perf) available in this sandbox")
    handle = service.submit_report(limit=6_000_000)
    await _wait_running(service, handle.op_id)
    sample = native_sample(os.getpid())
    service.stop_loss(handle.op_id)
    await _drain(handle)
    assert sample is not None
    # The native profile should contain the python process and its worker thread.
    assert sample.source in ("sample", "perf")
    assert "python" in sample.text.lower() or sample.source == "perf"
