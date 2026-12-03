"""Shutdown evidence for a Trio guest run driven by an in-memory host.

The host here keeps every callback it is handed in an in-memory FIFO queue,
instead of running them immediately. That makes the gap visible that a host
which stops delivering callbacks can otherwise hide: once the guest's main
task has finished the run looks "exited" from the inside, while the final
``done_callback`` is still sitting in the host's queue and has never been
delivered.

``ShutdownEvidence`` is an optional, composable recorder. It does not replace
any of Trio's notification plumbing -- the normal ``run_sync_soon_*`` entry
points and the ``done_callback`` are still the ones doing the work. It just
wraps them and records, in the same place, which ticks actually executed (and
the thread that scheduled versus ran them), when the guest ended, when the
host finally received the outcome, and how any duplicate delivery was
handled.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import TypeAlias, TypeVar

from outcome import Outcome

import trio
import trio.testing

from ...abc import Instrument

T = TypeVar("T")
HostCallback: TypeAlias = Callable[[], object]


@dataclass(eq=False)
class HostEntry:
    """One record covering the whole life of a queued host callback."""

    seq: int
    kind: str  # "guest_tick", "host_callback", or "done"
    callback: HostCallback
    scheduled_thread: str
    scheduled_at: float
    # Mutable lifecycle state, all guarded by the host's queue lock.
    status: str = "waiting"  # "waiting" or "executed"
    executed_thread: str | None = None
    executed_at: float | None = None
    redelivered: int = 0

    def snapshot(self) -> dict[str, object]:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "status": self.status,
            "scheduled_thread": self.scheduled_thread,
            "executed_thread": self.executed_thread,
            "redelivered": self.redelivered,
        }


class ShutdownEvidence(Instrument):
    """Optional recorder explaining how a guest run actually shut down.

    It observes the run lifecycle through the public Instrument hooks and the
    actual tick/done delivery through the wrapped scheduling entry points, so
    Trio's own notification path is left untouched.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at: float | None = None
        self.ended_at: float | None = None
        # Every tick the host was asked to run, in scheduling order.
        self.scheduled_tick_seqs: list[int] = []
        # The subset of those ticks that were actually delivered and executed.
        self.executed_tick_seqs: list[int] = []
        self.executed_tick_threads: list[str] = []
        # Guest-side completion vs. host-side delivery are distinct moments.
        self.guest_done_at: float | None = None
        self.host_received_at: float | None = None
        self.host_received_outcome: Outcome[object] | None = None
        self.duplicate_deliveries: list[dict[str, object]] = []

    def before_run(self) -> None:
        with self._lock:
            self.started_at = time.monotonic()

    def after_run(self) -> None:
        # runner.close() -> after_run happens on the final guest tick, just
        # before that tick raises StopIteration into the done_callback.
        with self._lock:
            self.ended_at = time.monotonic()

    def note_tick_scheduled(self, seq: int) -> None:
        with self._lock:
            self.scheduled_tick_seqs.append(seq)

    def note_tick_executed(self, seq: int) -> None:
        with self._lock:
            if seq not in self.executed_tick_seqs:
                self.executed_tick_seqs.append(seq)
                self.executed_tick_threads.append(
                    threading.current_thread().name,
                )

    def undelivered_tick_seqs(self) -> list[int]:
        with self._lock:
            return [
                seq
                for seq in self.scheduled_tick_seqs
                if seq not in self.executed_tick_seqs
            ]

    def note_guest_done(self) -> None:
        with self._lock:
            self.guest_done_at = time.monotonic()

    def note_host_received(self, outcome: Outcome[object]) -> None:
        with self._lock:
            self.host_received_at = time.monotonic()
            self.host_received_outcome = outcome

    def note_duplicate(self, entry: HostEntry) -> None:
        with self._lock:
            self.duplicate_deliveries.append(entry.snapshot())


@dataclass(eq=False)
class MemoryHost:
    """A host loop that stores callbacks in memory instead of executing them.

    Delivery is driven explicitly by the test, one FIFO entry at a time, so a
    stop can be made to collide with a tick that is still queued.
    """

    evidence: ShutdownEvidence
    host_thread_name: str
    _queue: list[HostEntry] = field(default_factory=list)
    _history: list[HostEntry] = field(default_factory=list)
    _next_seq: int = 0
    _cond: threading.Condition = field(default_factory=threading.Condition)
    stopped: bool = False

    def _enqueue(
        self,
        kind: str,
        callback: HostCallback,
        scheduled_thread: str,
    ) -> HostEntry:
        with self._cond:
            entry = HostEntry(
                seq=self._next_seq,
                kind=kind,
                callback=callback,
                scheduled_thread=scheduled_thread,
                scheduled_at=time.monotonic(),
            )
            self._next_seq += 1
            self._queue.append(entry)
            if kind == "guest_tick":
                self.evidence.note_tick_scheduled(entry.seq)
            self._cond.notify_all()
            return entry

    def run_sync_soon_not_threadsafe(self, fn: HostCallback) -> HostEntry:
        return self._enqueue(
            "guest_tick",
            fn,
            threading.current_thread().name,
        )

    def run_sync_soon_threadsafe(self, fn: HostCallback) -> HostEntry:
        # Called from the Trio I/O worker thread; the callback still only ever
        # runs once the host thread picks the entry out of the queue.
        return self._enqueue(
            "guest_tick",
            fn,
            threading.current_thread().name,
        )

    def schedule_host_callback(self, callback: HostCallback) -> HostEntry:
        return self._enqueue("host_callback", callback, self.host_thread_name)

    def done_callback(self, outcome: Outcome[object]) -> HostEntry:
        # The guest has finished at this point; the host only receives the
        # outcome once the queued entry is delivered below.
        self.evidence.note_guest_done()

        def deliver() -> None:
            self.evidence.note_host_received(outcome)

        return self._enqueue("done", deliver, threading.current_thread().name)

    def _claim_next_locked(self) -> HostEntry | None:
        if self.stopped or not self._queue:
            return None
        return self._queue.pop(0)

    def _dispatch(self, entry: HostEntry) -> None:
        # State changes happen under the condition; the callback itself runs
        # without it, because a guest tick re-enters the scheduling entry
        # points (and a worker thread may enqueue concurrently).
        with self._cond:
            if entry.status == "executed":
                entry.redelivered += 1
                self.evidence.note_duplicate(entry)
                return
            entry.status = "executed"
            entry.executed_thread = threading.current_thread().name
            entry.executed_at = time.monotonic()
            if entry.kind == "guest_tick":
                self.evidence.note_tick_executed(entry.seq)
            callback = entry.callback
        callback()
        with self._cond:
            self._history.append(entry)

    def drain_one(self) -> HostEntry | None:
        """Deliver the oldest queued entry, unless delivery is stopped."""
        with self._cond:
            entry = self._claim_next_locked()
        if entry is None:
            return None
        self._dispatch(entry)
        return entry

    def stop(self) -> None:
        with self._cond:
            self.stopped = True
            self._cond.notify_all()

    def resume(self) -> None:
        with self._cond:
            self.stopped = False
            self._cond.notify_all()

    def recover_one(self) -> HostEntry | None:
        """After a stop, deliver one still-waiting entry in FIFO order."""
        with self._cond:
            entry = self._queue.pop(0) if self._queue else None
        if entry is None:
            return None
        self._dispatch(entry)
        return entry

    def redeliver(self, entry: HostEntry) -> None:
        """Simulate a host handing an already-seen entry out a second time."""
        self._dispatch(entry)

    def pending(self) -> list[HostEntry]:
        with self._cond:
            return list(self._queue)

    def snapshot(self) -> list[dict[str, object]]:
        with self._cond:
            return [entry.snapshot() for entry in self._queue]

    def history(self) -> list[HostEntry]:
        """Entries that have already been delivered, in delivery order."""
        with self._cond:
            return list(self._history)

    def run_until_done(self) -> Outcome[object]:
        while True:
            with self._cond:
                while not self._queue:
                    # The Trio I/O worker thread may be blocked inside
                    # get_events(); it enqueues the next tick when it returns.
                    self._cond.wait(timeout=5)
                entry = self._claim_next_locked()
            assert entry is not None, "host stopped with no way to make progress"
            self._dispatch(entry)
            if entry.kind == "done":
                outcome = self.evidence.host_received_outcome
                assert outcome is not None
                return outcome


def _start_guest(
    host: MemoryHost,
    trio_fn: Callable[[MemoryHost], Awaitable[T]],
) -> None:
    trio.lowlevel.start_guest_run(
        trio_fn,
        host,
        run_sync_soon_threadsafe=host.run_sync_soon_threadsafe,
        run_sync_soon_not_threadsafe=host.run_sync_soon_not_threadsafe,
        done_callback=host.done_callback,
        instruments=[host.evidence],
    )


def test_evidence_records_ticks_guest_end_and_host_receipt() -> None:
    evidence = ShutdownEvidence()
    host = MemoryHost(
        evidence=evidence,
        host_thread_name=threading.current_thread().name,
    )

    async def trio_main(memory_host: MemoryHost) -> str:
        await trio.lowlevel.checkpoint()
        await trio.lowlevel.checkpoint()
        return "ok"

    _start_guest(host, trio_main)
    outcome = host.run_until_done()

    assert outcome.unwrap() == "ok"
    # At least one tick really ran, and every recorded tick ran on the host
    # thread via the normal not-threadsafe entry point.
    assert evidence.executed_tick_seqs
    assert set(evidence.executed_tick_threads) == {host.host_thread_name}
    # A clean run executes every tick it scheduled, in order.
    assert evidence.scheduled_tick_seqs == evidence.executed_tick_seqs
    # The guest ended before, or at the same moment as, the host was told.
    assert evidence.guest_done_at is not None
    assert evidence.host_received_at is not None
    assert evidence.ended_at is not None
    assert evidence.ended_at <= evidence.guest_done_at <= evidence.host_received_at
    assert evidence.started_at is not None
    assert evidence.started_at < evidence.ended_at
    # Nothing is left waiting and nothing was delivered twice.
    assert host.pending() == []
    assert evidence.duplicate_deliveries == []


def test_stop_collides_with_an_undelivered_tick() -> None:
    evidence = ShutdownEvidence()
    host = MemoryHost(
        evidence=evidence,
        host_thread_name=threading.current_thread().name,
    )
    stop_delivered = threading.Event()

    async def trio_main(memory_host: MemoryHost) -> None:
        # From inside the guest, queue a stop that will collide with the next
        # guest tick: both entries sit in the host queue at the same time.
        def stop_then_signal() -> None:
            memory_host.stop()
            stop_delivered.set()

        memory_host.schedule_host_callback(stop_then_signal)
        await trio.lowlevel.checkpoint()
        await trio.lowlevel.checkpoint()

    _start_guest(host, trio_main)

    # Drive entries one at a time until the queued stop has been delivered.
    while not stop_delivered.is_set():
        entry = host.drain_one()
        assert entry is not None, "guest made no progress before the stop"

    # The stop takes effect immediately; the next guest tick is still queued.
    waiting = host.pending()
    assert waiting, "a stop must leave at least one undelivered entry behind"
    # While queued, completion and waiting stay distinct.
    assert all(entry.status == "waiting" for entry in waiting)
    assert any(entry.kind == "guest_tick" for entry in waiting)
    # Evidence keeps "scheduled" and "actually executed" apart.
    stranded = evidence.undelivered_tick_seqs()
    assert stranded
    assert all(seq not in evidence.executed_tick_seqs for seq in stranded)
    executed_before = list(evidence.executed_tick_seqs)

    # A stopped host must not deliver anything, even when poked.
    assert host.drain_one() is None
    assert [entry.seq for entry in host.pending()] == [entry.seq for entry in waiting]

    # Recovery is still FIFO and makes the guest run to completion.
    recovered = host.recover_one()
    assert recovered is not None
    assert recovered.status == "executed"
    host.resume()
    outcome = host.run_until_done()
    assert outcome.unwrap() is None

    # The tick stranded by the stop was not executed twice, and the final
    # notification only reached the host after recovery.
    assert evidence.executed_tick_seqs == sorted(evidence.executed_tick_seqs)
    assert all(seq in evidence.executed_tick_seqs for seq in executed_before)
    assert evidence.guest_done_at is not None
    assert evidence.host_received_at is not None
    assert evidence.guest_done_at <= evidence.host_received_at
    assert host.pending() == []
    assert evidence.undelivered_tick_seqs() == []
    assert evidence.duplicate_deliveries == []


def test_duplicate_delivery_is_skipped_and_recorded() -> None:
    evidence = ShutdownEvidence()
    host = MemoryHost(
        evidence=evidence,
        host_thread_name=threading.current_thread().name,
    )

    async def trio_main(memory_host: MemoryHost) -> str:
        await trio.lowlevel.checkpoint()
        return "ok"

    _start_guest(host, trio_main)

    # Capture one executed guest tick entry and replay it; the guard must stop
    # the finished guest from being ticked a second time.
    captured_tick: HostEntry | None = None
    done_entry: HostEntry | None = None
    while done_entry is None:
        entry = host.drain_one()
        assert entry is not None
        if entry.kind == "guest_tick":
            captured_tick = entry
        if entry.kind == "done":
            done_entry = entry

    assert captured_tick is not None
    original_tick_count = len(evidence.executed_tick_seqs)
    host.redeliver(captured_tick)
    host.redeliver(done_entry)

    # The duplicate never re-ran the callback: thread/result state is stable
    # and the evidence trail records both attempts on the same entries.
    assert len(evidence.executed_tick_seqs) == original_tick_count
    assert captured_tick.redelivered == 1
    assert done_entry.redelivered == 1
    assert {item["seq"] for item in evidence.duplicate_deliveries} == {
        captured_tick.seq,
        done_entry.seq,
    }
    assert all(item["status"] == "executed" for item in evidence.duplicate_deliveries)
    assert evidence.host_received_outcome is not None
    assert evidence.host_received_outcome.unwrap() == "ok"


def test_worker_thread_delivery_is_recorded_with_real_thread_name() -> None:
    evidence = ShutdownEvidence()
    host = MemoryHost(
        evidence=evidence,
        host_thread_name=threading.current_thread().name,
    )

    async def trio_main(memory_host: MemoryHost) -> None:
        # A real timeout blocks in Trio's I/O worker thread, which calls back
        # through run_sync_soon_threadsafe; the socket I/O exercises the same
        # path around an actual readiness wait.
        await trio.sleep(0.02)
        left, right = trio.socket.socketpair()
        with left, right:
            async with trio.open_nursery() as nursery:

                async def receive() -> None:
                    await left.recv(1)

                nursery.start_soon(receive)
                await trio.testing.wait_all_tasks_blocked()
                await right.send(b"x")

    _start_guest(host, trio_main)
    outcome = host.run_until_done()
    assert outcome.unwrap() is None

    # Every callback still executed on the host thread, even though some were
    # scheduled from the Trio I/O worker thread.
    assert set(evidence.executed_tick_threads) == {host.host_thread_name}
    tick_entries = [entry for entry in host.history() if entry.kind == "guest_tick"]
    assert tick_entries
    scheduled_threads = {entry.scheduled_thread for entry in tick_entries}
    executed_threads = {entry.executed_thread for entry in tick_entries}
    assert host.host_thread_name in scheduled_threads
    assert any(name != host.host_thread_name for name in scheduled_threads)
    assert executed_threads == {host.host_thread_name}
    assert evidence.duplicate_deliveries == []
