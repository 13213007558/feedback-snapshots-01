# Copyright Amethyst Reese
# Licensed under the MIT license

import threading
import unittest
import uuid

import aiosqlite
from aiosqlite.core import _statement_category

from .helpers import setup_logger

APP_INSERT = "INSERT INTO final (value) VALUES (?)"
COMMITTED_SAMPLE = "sample-committed"
ROLLED_BACK_SAMPLE = "sample-rolled-back"

SCHEMA = """
CREATE TABLE final (
    id INTEGER PRIMARY KEY,
    value TEXT UNIQUE
);
CREATE TABLE audit (
    id INTEGER PRIMARY KEY,
    value TEXT,
    source TEXT
);
CREATE TRIGGER audit_final
AFTER INSERT ON final
BEGIN
    INSERT INTO audit (value, source) VALUES (NEW.value, 'trigger');
END;
"""


class TraceAttributionTest(unittest.IsolatedAsyncioTestCase):
    """Regression: a trace event is not proof of an application commit.

    SQLite invokes the trace callback for the application statement and again
    for each trigger body statement, all using the application statement's
    text.  The extra lines therefore do not represent extra application calls,
    savepoints, or commits.  Persistence has to be confirmed from the
    transaction outcome and from an independent reader.
    """

    @classmethod
    def setUpClass(cls):
        setup_logger()

    async def test_trigger_trace_duplicates_do_not_prove_commits(self):
        # A shared-cache in-memory database lets a second connection see the
        # writer's committed state without leaving the process.
        uri = f"file:aiosqlite-trace-{uuid.uuid4().hex}?mode=memory&cache=shared"
        writer = await aiosqlite.connect(uri, uri=True)
        reader = await aiosqlite.connect(uri, uri=True)
        try:
            await writer.executescript(SCHEMA)
            await writer.commit()

            trace = []
            application_calls = []

            async def application_call(value: str) -> None:
                application_calls.append(value)
                await writer.execute(APP_INSERT, (value,))

            def record_statement(statement: str) -> None:
                trace.append((threading.get_ident(), statement))

            await writer.set_trace_callback(record_statement)

            with self.assertLogs("aiosqlite", level="DEBUG") as captured:
                # Application call 1: the same template, ending in COMMIT.
                trace.clear()
                await application_call(COMMITTED_SAMPLE)
                await writer.commit()
                committed_trace = list(trace)
                committed_in_transaction = writer.in_transaction

                # Application call 2: the same template, inside a savepoint
                # that is rolled back before release.
                trace.clear()
                await writer.execute("SAVEPOINT app_call_2")
                await application_call(ROLLED_BACK_SAMPLE)

                cursor = await writer.execute("SELECT value FROM final ORDER BY id")
                inside_final = await cursor.fetchall()
                cursor = await writer.execute(
                    "SELECT value, source FROM audit WHERE value = ?",
                    (ROLLED_BACK_SAMPLE,),
                )
                inside_audit = await cursor.fetchall()
                inside_in_transaction = writer.in_transaction

                await writer.execute("ROLLBACK TO app_call_2")
                cursor = await writer.execute("SELECT value FROM final ORDER BY id")
                after_rollback_final = await cursor.fetchall()
                await writer.execute("RELEASE app_call_2")
                rolled_back_trace = list(trace)
                rolled_back_in_transaction = writer.in_transaction

            # Evidence 1: all trace callbacks ran on the actual worker thread.
            worker_id = writer._thread.ident
            self.assertIsNotNone(worker_id)
            self.assertNotEqual(worker_id, threading.get_ident())
            self.assertEqual(
                {thread_id for thread_id, _ in committed_trace + rolled_back_trace},
                {worker_id},
            )

            # The application made exactly two calls to the same template.
            self.assertEqual(application_calls, [COMMITTED_SAMPLE, ROLLED_BACK_SAMPLE])

            # The trigger ran: while the savepoint was open, both the final
            # table and the trigger's audit table contained the second sample.
            self.assertEqual(
                {row[0] for row in inside_final},
                {COMMITTED_SAMPLE, ROLLED_BACK_SAMPLE},
            )
            self.assertEqual(inside_audit, [(ROLLED_BACK_SAMPLE, "trigger")])
            self.assertTrue(inside_in_transaction)
            self.assertEqual(after_rollback_final, [(COMMITTED_SAMPLE,)])

            # Evidence 2: the trace shows duplicate insert lines for one
            # application statement, but only call 1 reached COMMIT.
            committed_categories = [
                _statement_category(statement)
                for _, statement in committed_trace
            ]
            rolled_back_categories = [
                _statement_category(statement)
                for _, statement in rolled_back_trace
            ]
            self.assertGreater(committed_categories.count("insert"), 1)
            self.assertGreater(rolled_back_categories.count("insert"), 1)
            self.assertEqual(committed_categories.count("commit"), 1)
            self.assertEqual(rolled_back_categories.count("commit"), 0)
            self.assertEqual(rolled_back_categories.count("savepoint"), 1)
            self.assertEqual(rolled_back_categories.count("rollback"), 1)
            self.assertEqual(rolled_back_categories.count("release"), 1)
            self.assertFalse(committed_in_transaction)
            self.assertFalse(rolled_back_in_transaction)

            # The duplicate insert lines are identical text, so their count
            # cannot be used as an application-call or commit counter.
            committed_inserts = [
                statement
                for _, statement in committed_trace
                if _statement_category(statement) == "insert"
            ]
            self.assertGreater(len(committed_inserts), 1)
            self.assertEqual(len(set(committed_inserts)), 1)

            # Evidence 3: an independent reader sees only what call 1 committed.
            cursor = await reader.execute("SELECT value FROM final ORDER BY id")
            final_rows = await cursor.fetchall()
            cursor = await reader.execute("SELECT value, source FROM audit ORDER BY id")
            audit_rows = await cursor.fetchall()
            self.assertEqual(final_rows, [(COMMITTED_SAMPLE,)])
            self.assertEqual(audit_rows, [(COMMITTED_SAMPLE, "trigger")])

            # Public diagnostics report statement category and status only;
            # they never carry the statement text or sample parameters.
            output = "\n".join(captured.output)
            self.assertIn("executing execute:insert", output)
            self.assertIn("operation execute:insert completed", output)
            self.assertIn("operation commit completed", output)
            self.assertNotIn(COMMITTED_SAMPLE, output)
            self.assertNotIn(ROLLED_BACK_SAMPLE, output)
            self.assertNotIn(APP_INSERT, output)
            self.assertNotIn("app_call_2", output)
        finally:
            await writer.close()
            await reader.close()
