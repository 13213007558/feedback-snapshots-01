# This file is a part of Dramatiq.
#
# Copyright (C) 2023 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

import asyncio
import contextvars
import dataclasses
import enum
import functools
import itertools
import logging
import threading
import time
from typing import Awaitable, Callable, Optional, ParamSpec, TypeVar

from .threading import Interrupt

__all__ = [
    "EventLoopThread",
    "JobState",
    "async_to_sync",
    "get_event_loop_thread",
    "set_event_loop_thread",
]

R = TypeVar("R")
P = ParamSpec("P")

_event_loop_thread = None


def get_event_loop_thread() -> Optional["EventLoopThread"]:
    """Get the global event loop thread.

    Returns:
      EventLoopThread: The global EventLoopThread.
    """
    return _event_loop_thread


def set_event_loop_thread(thread: Optional["EventLoopThread"]) -> None:
    """Set the global event loop thread."""
    global _event_loop_thread
    _event_loop_thread = thread


def async_to_sync(async_fn: Callable[P, Awaitable[R]]) -> Callable[P, R]:
    """Wrap an async function to run it on the event loop thread and
    synchronously wait for its result on the calling thread.
    """

    @functools.wraps(async_fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        event_loop_thread = get_event_loop_thread()
        if event_loop_thread is None:
            raise RuntimeError(
                "Global event loop thread not set. Have you added the AsyncIO middleware to your middleware stack?"
            )
        return event_loop_thread.run_coroutine(async_fn(*args, **kwargs))

    return wrapper


class JobState(str, enum.Enum):
    """The lifecycle states a coroutine job goes through on the
    :class:`EventLoopThread`."""

    #: The job has been registered but its coroutine has not started yet.
    PENDING = "pending"
    #: The coroutine is executing on the event loop.
    RUNNING = "running"
    #: The worker thread was interrupted and the coroutine was cancelled.
    CANCELLED = "cancelled"
    #: The coroutine completed successfully.
    SUCCEEDED = "succeeded"
    #: The coroutine raised an exception.
    FAILED = "failed"
    #: The coroutine ignored cancellation and was forcefully abandoned
    #: once the hard grace period elapsed.
    ABANDONED = "abandoned"


#: Terminal states, after which a job no longer drives active work.
TERMINAL_JOB_STATES = frozenset(
    {JobState.SUCCEEDED, JobState.FAILED, JobState.ABANDONED}
)


@dataclasses.dataclass(slots=True)
class JobRecord:
    """Bookkeeping for a single coroutine submitted to the event loop.

    Lifecycle fields are written by the event loop thread.  The
    registry is guarded by a lock so worker threads can take consistent
    snapshots without racing the event loop.
    """

    job_id: int
    name: str
    state: JobState
    #: The worker thread that submitted (and blocks on) the job.
    worker_thread: threading.Thread
    #: Identity of the worker thread that submitted the job.
    worker_thread_id: int
    #: Identity of the thread actually running the coroutine (the event
    #: loop thread) once the job has been scheduled.
    event_loop_thread_id: Optional[int]
    #: Monotonic timestamp of registration.
    started_at: float
    #: Monotonic timestamp of the last state transition.
    updated_at: float
    #: Monotonic timestamp of the first cancellation, if any.
    cancelled_at: Optional[float]
    #: Monotonic timestamp of the most recent cancellation request.
    last_cancel_at: Optional[float]
    #: Monotonic timestamp at which the job was abandoned, if any.
    abandoned_at: Optional[float]
    #: Number of cancellation requests delivered to the underlying task.
    cancel_attempts: int
    #: Timestamped lifecycle events, oldest first.
    events: list[tuple[float, str]]
    #: The asyncio task while the job is attached; ``None`` once reaped
    #: or abandoned.
    task: Optional[asyncio.Task]
    #: Set when the coroutine has run to completion, finished its
    #: cleanup after cancellation, or been abandoned.
    done: threading.Event

    def to_dict(self) -> dict:
        """Return a thread-safe snapshot of this record for diagnostics."""
        return {
            "job_id": self.job_id,
            "name": self.name,
            "state": self.state.value,
            "worker_thread_id": self.worker_thread_id,
            "worker_thread_alive": self.worker_thread.is_alive(),
            "event_loop_thread_id": self.event_loop_thread_id,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "cancelled_at": self.cancelled_at,
            "last_cancel_at": self.last_cancel_at,
            "abandoned_at": self.abandoned_at,
            "cancel_attempts": self.cancel_attempts,
            "events": list(self.events),
        }


class EventLoopThread(threading.Thread):
    """A thread that runs an asyncio event loop shared by all worker threads.

    In addition to running coroutines, the thread supervises every job
    submitted to it:

    * each job is tracked in a registry with a full lifecycle audit
      trail (see :meth:`jobs` and :meth:`event_history`);
    * when a worker thread is interrupted, the corresponding coroutine
      is cancelled and, if it keeps ignoring
      :class:`asyncio.CancelledError`, it is cancelled again and finally
      abandoned after a hard grace period so a misbehaving job can never
      pin the event loop indefinitely;
    * a lightweight monitor records event-loop wakeups and scheduling
      lag (see :meth:`loop_stats`) so busy-loop regressions and wakeup
      attribution are observable without restarting the process.
    """

    #: Default interval (in seconds) between supervisor sweeps.
    DEFAULT_SUPERVISOR_INTERVAL = 0.1
    #: Default hard grace period (in seconds) for cancelled jobs that
    #: refuse to terminate.
    DEFAULT_CANCEL_GRACE_PERIOD = 5.0
    #: Default interval (in seconds) of the event-loop liveness monitor.
    DEFAULT_MONITOR_INTERVAL = 0.1

    interrupt_check_ival: float
    logger: logging.Logger
    loop: asyncio.AbstractEventLoop

    def __init__(
        self,
        logger,
        interrupt_check_ival: float = 0.1,
        *,
        supervisor_interval: float = DEFAULT_SUPERVISOR_INTERVAL,
        cancel_grace_period: float = DEFAULT_CANCEL_GRACE_PERIOD,
        monitor_interval: float = DEFAULT_MONITOR_INTERVAL,
        event_history_size: int = 1024,
    ):
        self.interrupt_check_ival = interrupt_check_ival
        self.logger = logger
        self.loop = asyncio.new_event_loop()
        super().__init__(name="dramatiq-event-loop")

        self.supervisor_interval = supervisor_interval
        self.cancel_grace_period = cancel_grace_period
        self.monitor_interval = monitor_interval
        self.event_history_size = event_history_size

        self._registry_lock = threading.RLock()
        self._jobs: dict[int, JobRecord] = {}
        self._job_id_counter = itertools.count(1)
        self._event_history: list[tuple[float, int, str]] = []
        #: Tasks detached from abandoned jobs.  They receive a final
        #: cancellation and are dropped once they settle, keeping their
        #: eventual outcome traceable through the event history.
        self._detached_tasks: set[asyncio.Task] = set()
        self._stopping = False

        # Event-loop liveness statistics.  Written only from the event
        # loop thread; snapshots are taken under the registry lock.
        self._monitor_wakeups = 0
        self._monitor_total_wakeups = 0
        self._monitor_last_tick: Optional[float] = None
        self._loop_lag = 0.0
        self._loop_lag_max = 0.0
        self._supervisor_handle: Optional[asyncio.Handle] = None
        self._monitor_handle: Optional[asyncio.Handle] = None

    def run(self):
        try:
            self.logger.info("Starting event loop...")
            self.loop.call_soon_threadsafe(self._schedule_supervisor)
            self.loop.call_soon_threadsafe(self._schedule_monitor)
            self.loop.run_forever()
        finally:
            self.loop.close()

    def start(self, *, timeout: Optional[float] = None):
        """Starts the event loop thread.

        Parameters:
          timeout: The maximum amount of time (in seconds) to wait for
          the event loop to start.

        Raises:
          RuntimeError: If called more than once on the same thread
            value.
        """
        super().start()

        ready = threading.Event()
        self.loop.call_soon_threadsafe(ready.set)
        if not ready.wait(timeout=timeout):
            raise RuntimeError("Event loop failed to start.")
        self.logger.info("Event loop is running.")

    def stop(self):
        if not self.loop.is_running():
            if not self.loop.is_closed():
                self.loop.close()
            return

        self.logger.info("Stopping event loop...")
        # Run the cooperative cleanup coroutine to completion.  The
        # cleanup schedules loop.stop() itself (via call_soon) so the
        # shutdown future resolves before the loop halts; tasks that
        # ignore cancellation are detached rather than awaited.
        shutdown = asyncio.run_coroutine_threadsafe(self._shutdown(), self.loop)
        try:
            shutdown.result(timeout=self.supervisor_interval + 5.0)
        except Exception:
            self.logger.warning("Timed out while cleaning up jobs during event loop shutdown; forcing stop.")
            if self.loop.is_running():
                self.loop.call_soon_threadsafe(self.loop.stop)

        self.join()
        if not self.loop.is_closed():
            self.loop.close()

    async def _shutdown(self) -> None:
        """Cancel attached jobs and halt the loop.

        Cancellation is cooperative: a coroutine that ignores
        :class:`asyncio.CancelledError` is not awaited indefinitely.
        Such a task is detached (its result consumed by a callback) so
        ``loop.stop()`` is never blocked by user code.
        """
        self._stopping = True

        with self._registry_lock:
            records = list(self._jobs.values())

        for record in records:
            now = time.monotonic()
            record.cancelled_at = record.cancelled_at or now
            record.last_cancel_at = now
            record.cancel_attempts += 1
            if record.state not in TERMINAL_JOB_STATES:
                self._transition(record, JobState.CANCELLED, "shutdown_cancel_requested")
            if record.task is not None and not record.task.done():
                record.task.cancel()

        # Give well-behaved coroutines a bounded window to run cleanup.
        attached = [record.task for record in records if record.task is not None]
        if attached:
            _, pending = await asyncio.wait(
                attached,
                timeout=self.supervisor_interval,
                return_when=asyncio.ALL_COMPLETED,
            )
            for task in pending:
                # The task refused to finish; detach it so neither the
                # loop shutdown nor the worker thread waits on it.
                job_id = next((r.job_id for r in records if r.task is task), -1)
                self._detach_task(task, job_id)
        for record in records:
            record.done.set()

        if self._supervisor_handle is not None:
            self._supervisor_handle.cancel()
        if self._monitor_handle is not None:
            self._monitor_handle.cancel()
        # Schedule the halt as a fresh callback so this coroutine returns
        # (and the shutdown future resolves) before run_forever() exits.
        self.loop.call_soon(self.loop.stop)

    # ------------------------------------------------------------------
    # Job registry and lifecycle
    # ------------------------------------------------------------------

    def _record_event(self, record: JobRecord, event: str) -> None:
        now = time.monotonic()
        record.updated_at = now
        record.events.append((now, event))
        self._event_history.append((now, record.job_id, event))
        if len(self._event_history) > self.event_history_size:
            del self._event_history[: len(self._event_history) - self.event_history_size]

    def _transition(self, record: JobRecord, state: JobState, event: str) -> None:
        record.state = state
        self._record_event(record, event)

    def _register_job(self, coro: Awaitable[R]) -> JobRecord:
        with self._registry_lock:
            job_id = next(self._job_id_counter)
            record = JobRecord(
                job_id=job_id,
                name=getattr(coro, "__qualname__", coro.__class__.__name__),
                state=JobState.PENDING,
                worker_thread=threading.current_thread(),
                worker_thread_id=threading.get_ident(),
                event_loop_thread_id=self.ident,
                started_at=time.monotonic(),
                updated_at=time.monotonic(),
                cancelled_at=None,
                last_cancel_at=None,
                abandoned_at=None,
                cancel_attempts=0,
                events=[],
                task=None,
                done=threading.Event(),
            )
            self._jobs[job_id] = record
            self._record_event(record, "registered")
        return record

    def _unregister_job(self, record: JobRecord) -> None:
        # A worker that propagates an Interrupt can reach here before the
        # event loop has run the scheduled cancellation callback.  Detach
        # any still-active task (cancelling it and consuming its result
        # via a callback) instead of simply dropping the record, which
        # would orphan the task and leave it waking the event loop.
        orphan = record.task
        if orphan is not None and not orphan.done():
            self._detach_task(orphan, record.job_id)
            if record.state is JobState.CANCELLED:
                orphan.cancel()
        with self._registry_lock:
            self._jobs.pop(record.job_id, None)

    async def _run_job(self, record: JobRecord, coro: Awaitable[R]) -> R:
        record.task = asyncio.current_task()
        self._transition(record, JobState.RUNNING, "scheduled")
        try:
            result = await coro
        except asyncio.CancelledError:
            if record.state is JobState.CANCELLED:
                self._record_event(record, "cancellation_observed")
            raise
        except BaseException:
            if record.state is not JobState.ABANDONED:
                self._transition(record, JobState.FAILED, "failed")
            raise
        else:
            if record.state is JobState.CANCELLED:
                # A cancellation was requested but the coroutine
                # completed anyway; honour the observed outcome.
                self._transition(record, JobState.SUCCEEDED, "completed_after_cancel")
            else:
                self._transition(record, JobState.SUCCEEDED, "completed")
            return result
        finally:
            record.task = None
            record.done.set()

    def run_coroutine(self, coro: Awaitable[R]) -> R:
        """Runs the given coroutine on the event loop.

        Parameters:
          coro: The coroutine to run.

        Raises:
          RuntimeError: When the event loop is not running.

        Returns:
          R: The result of the coroutine.
        """
        if not self.loop.is_running():
            raise RuntimeError("Event loop is not running.")

        record = self._register_job(coro)
        context = contextvars.copy_context()
        future = asyncio.run_coroutine_threadsafe(
            context.run(self._run_job, record, coro),
            self.loop,
        )
        try:
            while True:
                try:
                    # Use a timeout to be able to catch asynchronously
                    # raised dramatiq exceptions (Interrupt).
                    return future.result(timeout=self.interrupt_check_ival)
                except TimeoutError:
                    # NOTE: TimeoutError caught here could be from future.result() timing out (i.e. future not done yet),
                    # or a TimeoutError raised inside the future itself (future is done).
                    if not future.done():
                        # future not done, so .result() must've timed out. continue to wait again.
                        continue

                # If execution reaches here, it means a TimeoutError was caught above, and the future is done.
                # There are 3 possibilities here:
                # 1. TimeoutError was raised inside the future. This will re-raise it.
                # 2. First .result() call timed out, but the future completed by the time .done() was called.
                #     a) This will return the future's result, or
                #     b) raise the Exception that happened in the future.
                return future.result(timeout=0)
                # This is outside the 'except' block to avoid any
                # "During handling of the above exception, another exception occurred" messages.
                # zero timeout used because future is now done.

        except Interrupt as e:
            # Asynchronously raised from another thread: ask the event
            # loop to cancel the coroutine.  The supervisor keeps
            # cancelling (and eventually abandons) jobs that ignore
            # cancellation, so this wait is bounded and can never hang
            # the worker thread indefinitely.
            self._request_cancellation(record)
            deadline = self.cancel_grace_period + self.supervisor_interval
            if not record.done.wait(timeout=deadline):
                # The coroutine ignored cancellation long enough to hit
                # the hard grace period.  The supervisor abandons it so
                # the worker's original Interrupt still propagates
                # instead of being masked by a RuntimeError.
                self.logger.error(
                    "Coroutine %r (job %d) did not finish within %.1fs of cancellation; "
                    "abandoning it on the event loop and continuing worker shutdown.",
                    record.name,
                    record.job_id,
                    self.cancel_grace_period,
                )
            raise

        finally:
            self._unregister_job(record)
            # Close a coroutine that never got a chance to start (e.g.
            # the loop was stopped before it could be scheduled) to
            # avoid a "coroutine was never awaited" resource warning.
            if not future.done() and bool(coro.cr_frame):
                coro.close()
            # Clear reference to the future, to prevent an Exception that was raised in the coroutine
            # (and subsequently raised from a future.result() call)
            # from being caught in a reference cycle.
            del future
            # Without this, the potential reference cycle is
            # Exception -> Traceback -> Frames -> run_coroutine() locals -> future -> Exception

    def _request_cancellation(self, record: JobRecord) -> None:
        def cancel() -> None:
            if record.state in TERMINAL_JOB_STATES or self._stopping:
                return
            now = time.monotonic()
            record.cancelled_at = record.cancelled_at or now
            record.last_cancel_at = now
            record.cancel_attempts += 1
            if record.state is JobState.CANCELLED:
                self._record_event(record, "cancel_repeated")
            else:
                self._transition(record, JobState.CANCELLED, "cancel_requested")
            if record.task is not None and not record.task.done():
                record.task.cancel()

        # Mark the cancellation intent synchronously on the worker
        # thread.  The Interrupt may propagate before the event loop
        # gets to run the scheduled callback, so the state and timestamp
        # must be in place regardless; the supervisor then treats any
        # task in CANCELLED state as needing cancellation.
        self._record_event(record, "interrupted")
        if record.state not in TERMINAL_JOB_STATES:
            now = time.monotonic()
            record.cancelled_at = record.cancelled_at or now
            record.last_cancel_at = now
            record.cancel_attempts += 1
            self._transition(record, JobState.CANCELLED, "cancel_requested")
        if self.loop.is_running():
            self.loop.call_soon_threadsafe(cancel)

    # ------------------------------------------------------------------
    # Supervision: re-cancel and abandon jobs that ignore cancellation
    # ------------------------------------------------------------------

    def _schedule_supervisor(self) -> None:
        self._supervisor_handle = self.loop.call_later(self.supervisor_interval, self._supervise)

    def _supervise(self) -> None:
        try:
            now = time.monotonic()
            with self._registry_lock:
                records = list(self._jobs.values())

            for record in records:
                # Orphan guard: an asynchronously raised Interrupt can be
                # delivered while the worker thread is blocked inside a
                # C-level wait, so the worker exits without ever running
                # the cancellation branch.  If the worker thread is gone
                # while its task is still on the loop, cancel it here.
                if (
                    record.state is JobState.RUNNING
                    and record.task is not None
                    and not record.task.done()
                    and not record.worker_thread.is_alive()
                ):
                    self._record_event(record, "orphaned_worker_detected")
                    self._request_cancellation(record)

            for record in records:
                if record.state is not JobState.CANCELLED:
                    continue
                task = record.task
                # The worker thread is gone (orphan), so it can never run
                # its own finally/_unregister_job.  Reap the record once
                # the task has finished or already detached, regardless of
                # whether the event-loop wrapper has cleared the reference.
                if not record.worker_thread.is_alive() and (task is None or task.done()):
                    record.task = None
                    record.done.set()
                    self._unregister_job(record)
                    continue
                if task is None or task.done():
                    continue

                overdue = now - (record.cancelled_at or record.updated_at)
                # Re-deliver a cancellation roughly once per second; a
                # coroutine that swallowed the first CancelledError
                # receives another one at its next await point without
                # flooding the event loop with cancellation callbacks.
                repeat_interval = max(self.supervisor_interval, 1.0)
                if now - (record.last_cancel_at or record.cancelled_at or now) >= repeat_interval:
                    record.last_cancel_at = now
                    record.cancel_attempts += 1
                    self._record_event(record, "cancel_repeated")
                    task.cancel()

                if overdue >= self.cancel_grace_period:
                    self._abandon_job(record, task, overdue)
        finally:
            if self.loop.is_running() and not self._stopping:
                self._schedule_supervisor()

    def _abandon_job(self, record: JobRecord, task: asyncio.Task, overdue: float) -> None:
        """Detach a coroutine that ignored cancellation past the grace period.

        The task is removed from the tracked registry and handed a final
        cancellation; its eventual outcome is consumed by a done callback
        so it cannot log an unretrieved exception and its wakeups are no
        longer attributed to the (now terminal) job.  The worker thread
        has already been released via the record's done event, so it never
        waits on the detached task.
        """
        record.abandoned_at = time.monotonic()
        record.task = None
        self._transition(record, JobState.ABANDONED, "abandoned_after_grace_period")
        record.done.set()
        self.logger.error(
            "Job %d (%r) ignored cancellation for %.1fs and was abandoned; "
            "detaching task %r so the event loop can drain.",
            record.job_id,
            record.name,
            overdue,
            task,
        )
        self._detach_task(task, record.job_id)
        task.cancel()

    def _detach_task(self, task: asyncio.Task, job_id: int) -> None:
        """Track a detached task just long enough to consume its result."""

        def on_finished(finished: asyncio.Task) -> None:
            self._detached_tasks.discard(finished)
            if finished.cancelled():
                self._append_history(job_id, "detached_task_cancelled")
                return
            try:
                finished.result()
            except asyncio.CancelledError:
                # The task propagated CancelledError through user code
                # rather than being marked cancelled outright.
                self._append_history(job_id, "detached_task_cancelled")
            except BaseException:
                self._append_history(job_id, "detached_task_failed")
            else:
                self._append_history(job_id, "detached_task_finished")

        self._detached_tasks.add(task)
        task.add_done_callback(on_finished)

    def _append_history(self, job_id: int, event: str) -> None:
        with self._registry_lock:
            self._event_history.append((time.monotonic(), job_id, event))
            if len(self._event_history) > self.event_history_size:
                del self._event_history[: len(self._event_history) - self.event_history_size]

    # ------------------------------------------------------------------
    # Event-loop liveness monitoring
    # ------------------------------------------------------------------

    def _schedule_monitor(self) -> None:
        self._monitor_handle = self.loop.call_later(self.monitor_interval, self._monitor_tick)

    def _monitor_tick(self) -> None:
        now = time.monotonic()
        if self._monitor_last_tick is not None:
            lag = now - self._monitor_last_tick - self.monitor_interval
            if lag > 0:
                self._loop_lag = lag
                self._loop_lag_max = max(self._loop_lag_max, lag)
        self._monitor_last_tick = now
        self._monitor_wakeups += 1
        self._monitor_total_wakeups += 1
        if self.loop.is_running() and not self._stopping:
            self._schedule_monitor()

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    def jobs(self) -> list[dict]:
        """Return snapshots of all currently registered jobs.

        Each snapshot maps thread occupancy (worker thread and event
        loop thread) and lifecycle state to a specific job id.
        """
        with self._registry_lock:
            return [record.to_dict() for record in self._jobs.values()]

    def job_events(self, job_id: int) -> list[tuple[float, str]]:
        """Return the timestamped event trail of one registered job."""
        with self._registry_lock:
            record = self._jobs.get(job_id)
            if record is None:
                return []
            return list(record.events)

    def event_history(self) -> list[tuple[float, int, str]]:
        """Return recent ``(timestamp, job_id, event)`` entries across
        all jobs, including jobs that have already been reaped."""
        with self._registry_lock:
            return list(self._event_history)

    def loop_stats(self) -> dict:
        """Return event-loop liveness and occupancy statistics.

        ``wakeups`` counts monitor wakeups since the last snapshot and
        resets on every call, making it suitable for polling-based CPU
        baselines.  ``lag_seconds`` is the most recent scheduling delay
        of the monitor callback and ``lag_seconds_max`` the worst delay
        observed since the loop started.
        """
        with self._registry_lock:
            active_job_ids = [
                record.job_id
                for record in self._jobs.values()
                if record.state not in TERMINAL_JOB_STATES
            ]
            stats = {
                "running": self.loop.is_running(),
                "event_loop_thread_id": self.ident,
                "active_job_count": len(active_job_ids),
                "active_job_ids": list(active_job_ids),
                "wakeups": self._monitor_wakeups,
                "total_wakeups": self._monitor_total_wakeups,
                "lag_seconds": self._loop_lag,
                "lag_seconds_max": self._loop_lag_max,
            }
            self._monitor_wakeups = 0
            self._loop_lag = 0.0
        return stats
