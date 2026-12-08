from __future__ import annotations

import asyncio
import time

import pytest

from aiosqlite import CancelStatus, OperationCancelledError

from .external import ThreadedExternalReader
from .service import ReportService

BULK_SQL = (
    "with recursive r(n) as ("
    "select 1 union all select n + 1 from r where n < 3_000_000"
    ") insert into ledger(note) select 'bulk-' || n from r"
)


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "atomic.db")


@pytest.fixture
async def service(db_path):
    # isolation_level=None => explicit BEGIN/COMMIT, no autocommit surprises.
    svc = ReportService(db_path)
    await svc.start()
    assert svc.db is not None
    await svc.db.set_isolation_level(None)
    yield svc
    await svc.stop()


async def _wait_running(svc, op_id, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if svc.snapshot()["current"] == op_id:
            return
        await asyncio.sleep(0.005)
    raise AssertionError("op never ran")


@pytest.mark.atomic
async def test_interrupted_statement_leaves_no_partial_rows(service, db_path):
    """A cancelled bulk write performs a statement-level rollback only."""
    reader = ThreadedExternalReader(db_path)
    try:
        op_id = service.reserve_report_id("bulk")
        task = asyncio.ensure_future(
            service.db._execute(
                service.db._conn.execute, BULK_SQL, op_id=op_id
            )
        )
        await _wait_running(service, op_id)
        assert service.stop_loss(op_id) is CancelStatus.RUNNING
        with pytest.raises(OperationCancelledError):
            await task

        # Nothing partial is visible through an independent connection.
        assert reader.ledger_count() == 0
        assert await service.read_count() == 0

        # Connection still healthy: a normal write commits cleanly.
        row_id = await service.write("recovered")
        assert reader.ledger_count() == 1
        assert reader.ledger_note(row_id) == "recovered"
    finally:
        reader.close()


@pytest.mark.atomic
async def test_explicit_transaction_commits_all_or_none(service, db_path):
    """Queued writes inside one explicit transaction commit atomically."""
    reader = ThreadedExternalReader(db_path)
    try:
        await service.db._execute(service.db._conn.execute, "begin")
        for i in range(10):
            await service.db._execute(
                service.db._conn.execute,
                "insert into ledger(note) values (?)",
                (f"tx-{i}",),
            )
        # Mid-transaction an external reader must see nothing yet.
        assert reader.ledger_count() == 0
        assert service.db.in_transaction is True

        await service.db.commit()
        assert service.db.in_transaction is False
        assert reader.ledger_count() == 10
        assert sorted(
            reader.ledger_note(i) for i in range(1, 11)
        ) == sorted(f"tx-{i}" for i in range(10))
    finally:
        reader.close()


@pytest.mark.atomic
async def test_commit_is_protected_from_cancellation(service, db_path):
    """A stop-loss action cannot interrupt protected boundaries; they run."""
    import threading

    gate = threading.Event()

    def occupy_worker():
        gate.wait(timeout=5.0)

    blocker = asyncio.ensure_future(
        service.db._execute(occupy_worker, cancellable=False)
    )
    await asyncio.sleep(0.05)  # blocker now holds the serialized worker

    op_id = service.reserve_report_id("commit")
    protected = asyncio.ensure_future(
        service.db._execute(
            service.db._conn.execute,
            "insert into ledger(note) values (?)",
            ("protected",),
            op_id=op_id,
            cancellable=False,
        )
    )
    await asyncio.sleep(0.05)  # protected write now queued behind blocker

    assert service.stop_loss(op_id) is CancelStatus.PROTECTED
    gate.set()
    await protected
    await blocker
    await service.db.commit()
    assert await service.read_count() == 1

    # cancelling an already-finished commit is a safe no-op, not an error
    done_id = service.reserve_report_id("done")
    await service.db._execute(
        service.db._conn.execute, "select 1", op_id=done_id, cancellable=False
    )
    assert service.stop_loss(done_id) in (
        CancelStatus.ALREADY_COMPLETE,
        CancelStatus.NOT_FOUND,
    )


@pytest.mark.atomic
async def test_rollback_after_interrupted_read_keeps_prior_writes(service, db_path):
    """Aborting a read inside a transaction does not lose earlier writes."""
    await service.db._execute(service.db._conn.execute, "begin")
    await service.db._execute(
        service.db._conn.execute,
        "insert into ledger(note) values (?)",
        ("kept",),
    )

    op_id = service.reserve_report_id("report")
    task = asyncio.ensure_future(
        service.db.fetchall_cancellable(
            "with recursive r(n) as (select 1 union all "
            "select n+1 from r where n < 3_000_000) select count(*) from r",
            op_id=op_id,
        )
    )
    await _wait_running(service, op_id)
    service.stop_loss(op_id)
    with pytest.raises(OperationCancelledError):
        await task

    assert service.db.in_transaction is True
    await service.db.commit()
    assert await service.read_count() == 1
