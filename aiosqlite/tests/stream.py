# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Tests for the durable, resumable change stream (``aiosqlite.stream``).
"""

import asyncio
import os
import resource
import sqlite3
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

from aiosqlite.stream import Event, EventStore, open_store


class StreamTestCase(IsolatedAsyncioTestCase):
    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name)
        self.db = self.tmp / "stream.db"

    async def asyncSetUp(self):
        self.store = await open_store(self.db)
        self.addAsyncCleanup(self._cleanup_store)

    async def _cleanup_store(self):
        if not self.store.closed:
            await self.store.close()

    async def _drain(self, subscription, count, **kwargs):
        events = []
        for _ in range(count):
            events.append(
                await asyncio.wait_for(subscription.wait_event(**kwargs), 10)
            )
        return events


class AppendAndSubscribeTest(StreamTestCase):
    async def test_append_assigns_gap_free_sequences_and_txids(self):
        first = await self.store.append([b"a", b"b"])
        second = await self.store.append(b"c")
        self.assertEqual(first, [1, 2])
        self.assertEqual(second, [3])

        sub = await self.store.subscribe("c")
        events = await self._drain(sub, 3)
        self.assertEqual([(e.seq, e.txid) for e in events], [(1, 1), (2, 1), (3, 2)])
        self.assertEqual([e.payload for e in events], [b"a", b"b", b"c"])
        self.assertTrue(all(isinstance(e, Event) for e in events))

    async def test_empty_batch_is_noop(self):
        self.assertEqual(await self.store.append([]), [])
        self.assertEqual(await self.store.latest_seq(), 0)
        sub = await self.store.subscribe("c")
        self.assertIsNone(await sub.get())

    async def test_text_payload_round_trips(self):
        await self.store.append("hello")
        sub = await self.store.subscribe("c")
        event = await sub.wait_event()
        self.assertEqual(event.payload, b"hello")

    async def test_get_returns_none_when_caught_up(self):
        await self.store.append(b"x")
        sub = await self.store.subscribe("c")
        self.assertIsNotNone(await sub.get())
        self.assertIsNone(await sub.get())

    async def test_prefetch_watermarks_diverge(self):
        await self.store.append([f"p{i}".encode() for i in range(10)])
        sub = await self.store.subscribe("c")
        first = await sub.get(prefetch=4)
        self.assertEqual(first.seq, 1)
        self.assertEqual(sub.read_seq, 4)
        self.assertEqual(sub.sent_seq, 1)
        self.assertEqual(sub.ack_seq, 0)
        second = await sub.get()
        self.assertEqual(second.seq, 2)
        self.assertEqual(sub.read_seq, 4)
        self.assertEqual(sub.sent_seq, 2)

    async def test_ack_is_monotonic_and_idempotent(self):
        await self.store.append([b"a", b"b", b"c"])
        sub = await self.store.subscribe("c")
        await self._drain(sub, 3)
        self.assertEqual(await sub.ack(2), 2)
        self.assertEqual(await sub.ack(2), 2)
        self.assertEqual(await sub.ack(1), 2)
        with self.assertRaises(ValueError):
            await sub.ack(99)

    async def test_ack_defaults_to_last_sent(self):
        await self.store.append([b"a", b"b"])
        sub = await self.store.subscribe("c")
        await self._drain(sub, 2)
        self.assertEqual(await sub.ack(), 2)


class IndependentConsumerTest(StreamTestCase):
    async def test_two_consumers_advance_independently(self):
        await self.store.append([b"a", b"b", b"c", b"d"])
        slow = await self.store.subscribe("slow")
        fast = await self.store.subscribe("fast")

        slow_events = await self._drain(slow, 2)
        fast_events = await self._drain(fast, 4)
        await slow.ack(slow_events[1].seq)
        await fast.ack(fast_events[-1].seq)

        self.assertEqual(slow.ack_seq, 2)
        self.assertEqual(fast.ack_seq, 4)

        # The scenario: slow confirmed only the first half while fast, whose
        # batch arrived later, already confirmed everything.
        await slow.close()
        await fast.close()

        reopened = await self.store.subscribe("slow")
        again = await reopened.get()
        self.assertEqual(again.seq, 3)
        await reopened.close()

        reopened_fast = await self.store.subscribe("fast")
        self.assertIsNone(await reopened_fast.get())
        await reopened_fast.close()

    async def test_slow_reader_holds_old_transaction_view(self):
        await self.store.append([b"old-1", b"old-2"])
        slow = await self.store.subscribe("slow")
        old_events = await self._drain(slow, 2)
        self.assertEqual([e.payload for e in old_events], [b"old-1", b"old-2"])
        pinned_view = slow.view_txid

        # Slow reader still has buffered data, so its snapshot stays pinned
        # while the writer keeps committing new transactions.
        await self.store.append([b"new-1", b"new-2"])
        await self.store.append(b"new-3")

        rows = await slow._reader.execute_fetchall(
            "SELECT COALESCE(MAX(txid), 0), COUNT(*) FROM stream_events"
        )
        view_txid, visible = rows[0]
        self.assertEqual(view_txid, pinned_view)
        self.assertEqual(visible, 2)
        await slow.close()

    async def test_view_refreshes_after_draining_snapshot(self):
        await self.store.append(b"first")
        sub = await self.store.subscribe("c")
        event = await sub.wait_event()
        self.assertEqual(event.txid, 1)
        self.assertIsNone(await sub.get())  # drain -> snapshot released

        await self.store.append(b"second")
        nxt = await asyncio.wait_for(sub.wait_event(), 10)
        self.assertEqual(nxt.seq, 2)
        self.assertEqual(nxt.txid, 2)
        self.assertEqual(sub.view_txid, 2)
        await sub.close()

    async def test_sync_writer_commits_alongside_pinned_reader(self):
        await self.store.append(b"seed")
        sub = await self.store.subscribe("c")
        await sub.wait_event()

        def sync_write():
            writer = sqlite3.connect(str(self.db), timeout=5)
            try:
                writer.execute("PRAGMA busy_timeout=5000")
                writer.execute(
                    "INSERT INTO stream_events (txid, payload) VALUES (999, ?)",
                    (b"sync",),
                )
                writer.commit()
            finally:
                writer.close()

        await asyncio.get_event_loop().run_in_executor(None, sync_write)

        # Old view is unaffected by the independently committed write.
        rows = await sub._reader.execute_fetchall(
            "SELECT COUNT(*) FROM stream_events WHERE txid = 999"
        )
        self.assertEqual(rows[0][0], 0)
        self.assertIsNone(await sub.get())
        later = await asyncio.wait_for(sub.wait_event(), 10)
        self.assertEqual(later.payload, b"sync")
        self.assertEqual(later.txid, 999)
        await sub.close()


class RecoveryTest(StreamTestCase):
    async def test_reopen_resumes_after_acknowledged_prefix_only(self):
        await self.store.append([f"e{i}".encode() for i in range(6)])
        sub = await self.store.subscribe("worker")
        events = await self._drain(sub, 6, prefetch=3)
        await sub.ack(events[2].seq)  # confirm first half only
        await sub.close()

        # Simulate an export process that crashed after prefetching: all
        # in-memory state is gone, durable ack is the only resume point.
        recovered = await self.store.subscribe("worker")
        remaining = await self._drain(recovered, 3)
        self.assertEqual([e.seq for e in remaining], [4, 5, 6])
        await recovered.ack(6)
        await recovered.close()

        again = await self.store.subscribe("worker")
        self.assertIsNone(await again.get())
        await again.close()

    async def test_crash_before_any_ack_redelivers_full_batch(self):
        await self.store.append([b"a", b"b"])
        sub = await self.store.subscribe("worker")
        await self._drain(sub, 2)
        await sub.close()  # no ack -> nothing was durably confirmed

        recovered = await self.store.subscribe("worker")
        redelivered = await self._drain(recovered, 2)
        self.assertEqual([e.seq for e in redelivered], [1, 2])
        await recovered.close()

    async def test_reopen_preserves_transaction_view(self):
        await self.store.append([b"a", b"b"])
        sub = await self.store.subscribe("worker")
        await self._drain(sub, 2)
        await sub.ack(1)
        await sub.close()

        recovered = await self.store.subscribe("worker")
        self.assertEqual(recovered.ack_seq, 1)
        self.assertEqual(recovered.view_txid, 1)
        first = await recovered.get()
        self.assertEqual(first.seq, 2)
        await recovered.close()

    async def test_prefetch_position_is_not_persisted(self):
        await self.store.append([f"e{i}".encode() for i in range(8)])
        sub = await self.store.subscribe("worker")
        await sub.get(prefetch=8)
        self.assertEqual(sub.read_seq, 8)
        self.assertEqual(sub.sent_seq, 1)
        await sub.ack(1)
        await sub.close()

        recovered = await self.store.subscribe("worker")
        self.assertEqual(recovered.read_seq, 1)
        self.assertEqual(recovered.sent_seq, 1)
        first = await recovered.get()
        self.assertEqual(first.seq, 2)
        await recovered.close()


class CompactionTest(StreamTestCase):
    async def test_compaction_waits_for_slowest_consumer(self):
        await self.store.append([b"a", b"b", b"c", b"d"])
        slow = await self.store.subscribe("slow")
        fast = await self.store.subscribe("fast")

        await self._drain(fast, 4)
        await fast.ack(4)
        await self._drain(slow, 2)
        await slow.ack(2)

        self.assertEqual(await self.store.compact(), 2)
        remaining = await self.store.connection.execute_fetchall(
            "SELECT seq FROM stream_events ORDER BY seq"
        )
        self.assertEqual([row[0] for row in remaining], [3, 4])
        await slow.close()
        await fast.close()

    async def test_released_consumer_no_longer_holds_retention(self):
        await self.store.append([b"a", b"b"])
        ephemeral = await self.store.subscribe("ephemeral")
        keeper = await self.store.subscribe("keeper")
        await self._drain(ephemeral, 2)
        await ephemeral.release()

        await self._drain(keeper, 2)
        await keeper.ack(2)
        self.assertEqual(await self.store.compact(), 2)
        await keeper.close()

    async def test_backlog_compaction_within_three_seconds(self):
        count = 5000
        await self.store.append([f"event-{i}".encode() for i in range(count)])
        sub = await self.store.subscribe("worker")
        events = []
        while len(events) < count:
            batch = await self._drain(
                sub, min(256, count - len(events)), prefetch=256
            )
            events.extend(batch)
            await sub.ack(events[-1].seq)
        await sub.close()

        start = time.monotonic()
        removed = await self.store.compact()
        result = await self.store.truncate_wal()
        elapsed = time.monotonic() - start
        self.assertEqual(removed, count)
        self.assertEqual(result[0], 0)
        self.assertLess(elapsed, 3.0)

    async def test_wal_shrinks_after_reader_releases_and_checkpoint(self):
        await self.store.append([b"x" * 64 for _ in range(500)])
        sub = await self.store.subscribe("c")
        await self._drain(sub, 500, prefetch=128)
        await sub.ack(500)
        await sub.close()
        await self.store.compact()
        result = await self.store.truncate_wal()
        self.assertEqual(result[0], 0)
        wal = self.tmp / "stream.db-wal"
        self.assertEqual(os.path.getsize(wal), 0)


class ResourceTest(StreamTestCase):
    @staticmethod
    def _current_rss() -> int:
        """Resident set size in KiB of the current process."""
        if sys.platform == "linux":
            with open("/proc/self/statm") as statm:
                pages = int(statm.read().split()[1])
            return pages * resource.getpagesize() // 1024

        if sys.platform == "darwin":
            import ctypes
            import ctypes.util

            libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
            mach_task_self = libc.mach_task_self
            mach_task_self.restype = ctypes.c_void_p
            info = (ctypes.c_uint32 * 10)()
            count = ctypes.c_uint32(10)
            libc.task_info(
                mach_task_self(),
                5,  # MACH_TASK_BASIC_INFO
                ctypes.byref(info),
                ctypes.byref(count),
            )
            # mach_task_basic_info: virtual_size then resident_size, each a
            # 64-bit value stored as two 32-bit words (low word first).
            resident_bytes = info[2] | (info[3] << 32)
            return resident_bytes // 1024

        import gc

        gc.collect()
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    async def test_healthy_history_extra_rss_under_eight_mib(self):
        # Prime schema, reader and allocator so the baseline reflects the
        # steady-state cost rather than one-time initialization.
        await self.store.append(b"warmup")
        warm = await self.store.subscribe("warm")
        await warm.wait_event()
        await warm.ack(1)
        await warm.close()

        baseline = self._current_rss()
        count = 5000
        await self.store.append([f"payload-{i}".encode() for i in range(count)])

        sub = await self.store.subscribe("c")
        received = 0
        while received < count:
            event = await sub.wait_event(prefetch=128)
            received += 1
            if event.seq % 500 == 0:
                await sub.ack(event.seq)
        await sub.ack(count)

        current = self._current_rss()
        extra_kib = current - baseline
        self.assertLess(extra_kib, 8 * 1024)
        await sub.close()


class ScenarioTest(StreamTestCase):
    async def test_partial_ack_crash_and_resume_with_sync_writer(self):
        # Two batches committed before any consumer starts.
        await self.store.append([f"b1-{i}".encode() for i in range(10)])
        await self.store.append([f"b2-{i}".encode() for i in range(10)])

        slow = await self.store.subscribe("slow")
        fast = await self.store.subscribe("fast")

        # Slow reader prefetches a batch but confirms only the first half.
        for _ in range(6):
            await slow.wait_event()
        await slow.ack(3)
        self.assertEqual((slow.read_seq, slow.sent_seq, slow.ack_seq), (20, 6, 3))

        # Fast consumer receives a later-arriving batch and confirms it all.
        for _ in range(20):
            await fast.wait_event()
        await fast.ack(20)

        # An independent synchronous writer commits while slow holds its view.
        def sync_commit():
            writer = sqlite3.connect(str(self.db), timeout=5)
            try:
                writer.execute("PRAGMA busy_timeout=5000")
                writer.execute(
                    "INSERT INTO stream_events (txid, payload) VALUES (500, ?)",
                    (b"sync",),
                )
                writer.commit()
            finally:
                writer.close()

        await asyncio.get_event_loop().run_in_executor(None, sync_commit)
        rows = await slow._reader.execute_fetchall(
            "SELECT COUNT(*) FROM stream_events WHERE txid = 500"
        )
        self.assertEqual(rows[0][0], 0)

        # Export process dies without acknowledging seq 4..6.
        await slow.close()
        await fast.close()
        await self.store.close()

        # A fresh process reopens both consumers.
        reopened_store = await open_store(self.db)
        slow2 = await reopened_store.subscribe("slow")
        self.assertEqual(slow2.ack_seq, 3)
        resumed = []
        while True:
            event = await slow2.get()
            if event is None:
                break
            resumed.append(event)
        seqs = [event.seq for event in resumed]
        # No skip of the unconfirmed half, no redelivery of confirmed prefix.
        self.assertEqual(seqs[0], 4)
        self.assertNotIn(3, seqs)
        self.assertEqual(seqs[-1], 21)
        self.assertTrue(any(event.txid == 500 for event in resumed))

        # Fast only sees the write that landed after its acknowledgement.
        fast2 = await reopened_store.subscribe("fast")
        only = await fast2.get()
        self.assertEqual((only.seq, only.txid), (21, 500))
        self.assertIsNone(await fast2.get())

        await slow2.close()
        await fast2.close()
        await reopened_store.close()


class LifecycleTest(StreamTestCase):
    async def test_context_manager_closes_store(self):
        store = await open_store(self.tmp / "other.db")
        async with store:
            await store.append(b"x")
        self.assertTrue(store.closed)

    async def test_subscription_context_manager_closes_reader(self):
        await self.store.append(b"x")
        async with await self.store.subscribe("c") as sub:
            await sub.wait_event()
        self.assertTrue(sub.closed)

    async def test_reopen_returns_same_live_subscription(self):
        first = await self.store.subscribe("c")
        second = await self.store.subscribe("c")
        self.assertIs(first, second)
        await first.close()

    async def test_operations_after_close_raise(self):
        sub = await self.store.subscribe("c")
        await sub.close()
        with self.assertRaises(ValueError):
            await sub.get()
        with self.assertRaises(ValueError):
            await sub.ack(1)

    async def test_in_memory_database_rejects_subscription(self):
        import aiosqlite

        connection = await aiosqlite.connect(":memory:")
        store = EventStore(connection)
        await store.initialize()
        with self.assertRaises(ValueError):
            await store.subscribe("c")
        await connection.close()
