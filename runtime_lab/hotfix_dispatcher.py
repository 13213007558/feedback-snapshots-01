"""Live hot-fix payload and reference corrected dispatcher for R001.

The corrected resize protocol is target-count driven: every worker re-evaluates
the desired pool size at a task boundary under the queue lock and retires by
itself when it is surplus, so overlapping shrink/expand calls can never let
freshly started expansion threads consume stale stop tokens and orphan the
queue.  ``stop_count`` keeps its historical meaning for explicit stops and
for ``shutdown()``.
"""

import threading

from waitress.task import ThreadedTaskDispatcher


class FixedThreadedTaskDispatcher(ThreadedTaskDispatcher):
    def __init__(self):
        super().__init__()
        self.target_threads = 0

    def handler_thread(self, thread_no):
        while True:
            with self.lock:
                while (
                    not self.queue
                    and self.stop_count == 0
                    and len(self.threads) <= self.target_threads
                ):
                    self.active_count -= 1
                    self.queue_cv.wait()
                    self.active_count += 1

                if self.stop_count > 0:
                    self.active_count -= 1
                    self.stop_count -= 1
                    self.threads.discard(thread_no)
                    self.thread_exit_cv.notify()
                    break

                if not self.queue and len(self.threads) > self.target_threads:
                    self.active_count -= 1
                    self.threads.discard(thread_no)
                    self.thread_exit_cv.notify()
                    break

                task = self.queue.popleft()
            try:
                task.service()
            except BaseException:
                self.logger.exception("Exception when servicing %r", task)

    def _start_to_target_locked(self, count):
        threads = self.threads
        thread_no = 0
        running = len(threads) - self.stop_count
        started = 0
        while running < count:
            while thread_no in threads:
                thread_no += 1
            threads.add(thread_no)
            running += 1
            started += 1
            self.start_new_thread(self.handler_thread, thread_no)
            self.active_count += 1
            thread_no += 1
        return started

    def set_thread_count(self, count):
        with self.lock:
            self.target_threads = count
            self._start_to_target_locked(count)
            self.queue_cv.notify_all()

    def reconcile(self, target_count=None):
        with self.lock:
            if target_count is not None:
                self.target_threads = target_count
            started = self._start_to_target_locked(self.target_threads)
            self.queue_cv.notify_all()
            return self.snapshot_locked(started)

    def snapshot(self):
        with self.lock:
            return self.snapshot_locked()

    def snapshot_locked(self, started=0):
        return {
            "queue": len(self.queue),
            "queue_ids": [getattr(t, "ticket", None) for t in list(self.queue)[:20]],
            "threads": sorted(self.threads),
            "thread_count": len(self.threads),
            "stop_count": self.stop_count,
            "active_count": self.active_count,
            "target_threads": self.target_threads,
            "started_now": started,
        }


def apply_live_hotfix(dispatcher, target_count):
    """Hot-swap a live pristine dispatcher to the fixed protocol and drain."""
    dispatcher.target_threads = target_count
    dispatcher.__class__ = FixedThreadedTaskDispatcher
    return dispatcher.reconcile(target_count)
