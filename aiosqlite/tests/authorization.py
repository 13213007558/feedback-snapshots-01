# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Regression tests for optional request-level authorization.

The scenario mirrors a process where maintenance work and streaming memory
reports share one :class:`aiosqlite.Connection`. A maintenance caller is
restricted to specific tables while a reporting caller keeps read access, and
the policy is enforced on queued statements, the writes SQLite actually runs
(including trigger-driven writes) and each row a cursor fetches.
"""

import asyncio
import sqlite3
import time
from threading import Event
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.access import (
    AuthorizationError,
    Capability,
    RequestAuthorizer,
    Scope,
    TablePolicy,
    table_scope,
)

from .helpers import setup_logger


class RequestAuthorizationTest(IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        setup_logger()

    async def asyncSetUp(self):
        # Maintenance may read/write both real tables; reporting only reads.
        self.policy = TablePolicy(
            readable=frozenset({"metrics", "audit"}),
            writable=frozenset({"metrics", "audit"}),
        )
        self.db = await aiosqlite.connect(
            ":memory:", request_authorizer=self.policy.as_authorizer()
        )
        await self.db.execute(
            "CREATE TABLE metrics (id INTEGER PRIMARY KEY, value INTEGER)"
        )
        await self.db.execute("CREATE TABLE audit (id INTEGER, value INTEGER)")
        await self.db.execute(
            "CREATE TRIGGER metrics_audit AFTER INSERT ON metrics "
            "BEGIN INSERT INTO audit VALUES (new.id, new.value); END"
        )

    async def asyncTearDown(self):
        await self.db.close()

    async def test_two_tables_and_trigger_land(self):
        """A grant covering both tables lets the normal trigger materialize."""
        await self.db.execute("INSERT INTO metrics (value) VALUES (10)")
        await self.db.execute("INSERT INTO metrics (value) VALUES (20)")

        metrics = await self.db.execute_fetchall("SELECT id, value FROM metrics")
        audit = await self.db.execute_fetchall("SELECT id, value FROM audit")
        self.assertEqual(list(metrics), [(1, 10), (2, 20)])
        self.assertEqual(list(audit), [(1, 10), (2, 20)])

    async def test_queued_statement_re_checked_after_revocation(self):
        """A statement still queued when the grant is withdrawn must be denied."""
        self.db.arm_gate()
        task = asyncio.ensure_future(
            self.db.execute("INSERT INTO metrics (value) VALUES (30)")
        )
        try:
            await asyncio.sleep(0.05)
            # Withdraw the maintenance grant before the worker runs the item.
            self.policy.revoke_write("metrics", "audit")
        finally:
            self.db.release_gate()

        with self.assertRaises(AuthorizationError):
            await task

        rows = await self.db.execute_fetchall("SELECT count(*) FROM metrics")
        self.assertEqual(list(rows), [(0,)])

    async def test_reporting_reads_survive_write_revocation(self):
        """Streaming reads and cursor close keep working after writes are cut."""
        await self.db.execute("INSERT INTO metrics (value) VALUES (1)")
        self.policy.revoke_write("metrics", "audit")

        cursor = await self.db.execute("SELECT id, value FROM metrics")
        streamed = [row async for row in cursor]
        self.assertEqual(streamed, [(1, 1)])
        # The cursor is still usable and closeable after the grant change.
        await cursor.close()

    async def test_trigger_write_outside_scope_is_denied_atomically(self):
        """SQLite rejects the whole statement when the trigger lacks a grant."""
        await self.db.execute("INSERT INTO metrics (value) VALUES (1)")
        # Only the base table stays writable; the trigger target is cut.
        self.policy.writable = frozenset({"metrics"})

        with self.assertRaises(sqlite3.DatabaseError):
            await self.db.execute("INSERT INTO metrics (value) VALUES (2)")

        counts = {
            table: list(
                await self.db.execute_fetchall(f"SELECT count(*) FROM {table}")
            )[0][0]
            for table in ("metrics", "audit")
        }
        self.assertEqual(counts, {"metrics": 1, "audit": 1})

    async def test_explicit_read_scope_denied_per_fetch(self):
        """A cursor whose read grant is withdrawn stops returning rows."""
        await self.db.executemany(
            "INSERT INTO metrics (value) VALUES (?)", [(1,), (2,), (3,)]
        )
        cursor = await self.db.execute(
            "SELECT value FROM metrics", scope=Scope.read("metrics")
        )
        self.assertEqual(await cursor.fetchone(), (1,))

        self.policy.readable = frozenset()
        with self.assertRaises(AuthorizationError):
            await cursor.fetchall()
        await cursor.close()

    async def test_cancel_before_worker_takeover_never_runs(self):
        """Cancelling a queued item before takeover leaves the table untouched."""
        self.db.arm_gate()
        task = asyncio.ensure_future(
            self.db.execute("INSERT INTO metrics (value) VALUES (9)")
        )
        await asyncio.sleep(0.05)
        task.cancel()
        self.db.release_gate()

        with self.assertRaises(asyncio.CancelledError):
            await task

        rows = await self.db.execute_fetchall("SELECT count(*) FROM metrics")
        self.assertEqual(list(rows), [(0,)])

    async def test_cancel_after_worker_takeover_keeps_side_effect(self):
        """A cancel after takeover still returns CancelledError but the write lands."""
        started = Event()

        def slow_insert():
            started.set()
            time.sleep(0.2)
            self.db._conn.execute("INSERT INTO metrics (value) VALUES (9)")

        item = self.db._submit(
            slow_insert, sql="INSERT INTO metrics (value) VALUES (9)"
        )
        started.wait()  # The worker thread is now executing the function.
        self.assertTrue(item.started.is_set())
        item.future.cancel()

        with self.assertRaises(asyncio.CancelledError):
            await item.future

        # The in-flight function completes regardless of the future cancel.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            count = list(
                await self.db.execute_fetchall("SELECT count(*) FROM metrics")
            )[0][0]
            if count == 1:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(count, 1)

    async def test_table_scope_parsing(self):
        """The helper extracts base and trigger-target tables in order."""
        sql = (
            "CREATE TRIGGER trg AFTER INSERT ON metrics "
            "BEGIN INSERT INTO audit VALUES (new.id); END"
        )
        self.assertEqual(table_scope(sql), ("metrics", "audit"))

    async def test_scope_covers_table_grants(self):
        scope = Scope(Capability.WRITE, frozenset({"metrics"}))
        self.assertTrue(scope.covers(Capability.WRITE, "metrics"))
        self.assertFalse(scope.covers(Capability.READ, "metrics"))
        self.assertFalse(scope.covers(Capability.WRITE, "audit"))

    async def test_authorizer_can_be_swapped_and_reset(self):
        """A policy installed after connect governs later statements."""
        db = await aiosqlite.connect(":memory:")
        try:
            await db.execute("CREATE TABLE t (id INTEGER)")
            await db.execute("INSERT INTO t VALUES (1)")

            await db.set_request_authorizer(RequestAuthorizer(lambda request: False))
            with self.assertRaises(AuthorizationError):
                await db.execute("INSERT INTO t VALUES (2)")

            await db.set_request_authorizer(None)
            await db.execute("INSERT INTO t VALUES (3)")
            rows = await db.execute_fetchall("SELECT * FROM t")
            self.assertEqual(list(rows), [(1,), (3,)])
        finally:
            await db.close()

    async def test_default_connection_allows_everything(self):
        """Without a request authorizer the connection stays fully open."""
        db = await aiosqlite.connect(":memory:")
        try:
            await db.execute("CREATE TABLE t (id INTEGER)")
            await db.execute("INSERT INTO t VALUES (1)")
            cursor = await db.execute("SELECT id FROM t")
            self.assertEqual(await cursor.fetchone(), (1,))
        finally:
            await db.close()
