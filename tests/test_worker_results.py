# test_worker_results.py
#
# Tests for receive scope and cleanup ownership of process worker
# results.  An in-process fake channel allows reply frames to be
# released in a precise order, simulating a worker whose computation
# outlives the invocation that requested it.

import pytest
from curio import (spawn, sleep, run_in_process, timeout_after,
                   ProcessResultScope, TaskError, Event)
from curio.workers import ProcessWorker

class FakeChannel:
    '''Controllable stand-in for curio.channel.Connection.'''

    def __init__(self):
        self.sent = []
        self._incoming = []

    async def send(self, msg):
        self.sent.append(msg)

    def deliver(self, frame):
        self._incoming.append(frame)

    async def recv(self):
        while not self._incoming:
            await sleep(0.005)
        return self._incoming.pop(0)


class FakeWorker(ProcessWorker):
    '''ProcessWorker with a local fake process and channel.'''

    def __init__(self, pool=None):
        super().__init__(pool)
        self.client_ch = FakeChannel()
        self.process = _AliveProcess()

    def _launch(self):
        self._pending = {}
        self._receiver = None



class _AliveProcess:
    def __init__(self):
        self.terminated_count = 0

    def is_alive(self):
        return True

    def terminate(self):
        self.terminated_count += 1


def _settle():
    return sleep(0.05)


async def _call(worker, scope):
    return await worker.apply(lambda: None, result_scope=scope)


async def _plain(worker):
    return await worker.apply(lambda: None)


def test_late_result_is_cleaned_and_not_delivered_to_next_job(kernel):
    '''First job is cancelled; its late temporary object goes to its
    cleanup owner, while the second job receives only its own reply
    even though the stale frames arrive first.'''
    cleaned = []
    seen = []

    def cleanup(late):
        cleaned.append((late.request_id, late.value, late.diagnostics))

    async def main():
        worker = FakeWorker()

        # First job is cancelled before any reply arrives.
        first = await spawn(_call, worker, ProcessResultScope(cleanup=cleanup))
        await _settle()
        await first.cancel()
        try:
            await first.join()
        except Exception:
            pass

        # Second job starts while the first job's reply is still on
        # the wire.
        second = await spawn(_call, worker, ProcessResultScope())
        await _settle()

        # Deliver frames in a hostile order.  Frames 1 (diagnostic,
        # then result) belong to the abandoned first job; frame 2 is
        # the second job's own reply.
        worker.client_ch.deliver((1, 'diag', 'stale-diagnostic'))
        worker.client_ch.deliver((1, 'result', 'job1-temp-object'))
        worker.client_ch.deliver((2, 'result', 'job2-result'))

        seen.append(await second.join())
        await _settle()

    kernel.run(main())

    assert seen == ['job2-result']
    assert cleaned == [(1, 'job1-temp-object', ('stale-diagnostic',))]


def test_abandoned_worker_still_reusable_after_late_frames(kernel):
    '''A cancelled scoped job must not strand the worker.  After its
    late frames are cleaned up, the next normal call in the same pool
    gets exactly its own reply.'''
    cleaned = []
    results = []
    worker_sent = []

    def cleanup(late):
        cleaned.append(late.value)

    async def main():
        worker = FakeWorker()
        first = await spawn(_call, worker, ProcessResultScope(cleanup=cleanup))
        await _settle()
        await first.cancel()
        try:
            await first.join()
        except Exception:
            pass

        worker.client_ch.deliver((1, 'result', 'late-object'))
        await _settle()

        second = await spawn(_call, worker, ProcessResultScope())
        await _settle()
        worker.client_ch.deliver((2, 'result', 'fresh'))
        results.append(await second.join())
        await _settle()
        worker_sent.extend([msg[0] for msg in worker.client_ch.sent])

    kernel.run(main())

    assert cleaned == ['late-object']
    assert results == ['fresh']
    assert worker_sent == [1, 2]


def test_plain_process_call_without_scope_is_unchanged(kernel):
    '''Control: a job with no temporary resource keeps the original
    contract -- no scope, no cleanup callback, own result only.'''
    results = []

    async def main():
        worker = FakeWorker()
        call = await spawn(_plain, worker)
        await _settle()
        worker.client_ch.deliver((1, 'result', 'plain'))
        results.append(await call.join())

    kernel.run(main())

    assert results == ['plain']


def test_async_cleanup_callback_is_awaited(kernel):
    '''Cleanup may be a coroutine function; it must be awaited before
    the release, allowing asynchronous resource teardown.'''
    events = []

    async def cleanup(late):
        events.append('start')
        await sleep(0.01)
        events.append(('done', late.request_id, late.value,
                       late.diagnostics))

    async def main():
        worker = FakeWorker()
        first = await spawn(_call, worker, ProcessResultScope(cleanup=cleanup))
        await _settle()
        await first.cancel()
        try:
            await first.join()
        except Exception:
            pass
        worker.client_ch.deliver((1, 'result', 'async-object'))
        await sleep(0.1)

    kernel.run(main())

    # The cleanup owner gets the whole late result, including the
    # diagnostic frame that preceded it.
    assert events == ['start', ('done', 1, 'async-object', ())]


def test_cleanup_error_is_reported_to_handler(kernel):
    '''A failing cleanup callback is reported through on_cleanup_error
    rather than crashing the receiver.'''
    reported = []

    def cleanup(late):
        raise RuntimeError('cannot release')

    def on_error(late, exc):
        reported.append((late.request_id, type(exc).__name__))

    async def main():
        worker = FakeWorker()
        first = await spawn(_call, worker,
                            ProcessResultScope(cleanup=cleanup,
                                               on_cleanup_error=on_error))
        await _settle()
        await first.cancel()
        try:
            await first.join()
        except Exception:
            pass
        worker.client_ch.deliver((1, 'result', 'bad-object'))
        await sleep(0.1)

        # The worker still works for the next job.
        second = await spawn(_call, worker, ProcessResultScope())
        await _settle()
        worker.client_ch.deliver((2, 'result', 'fine'))
        reported.append(('next', await second.join()))

    kernel.run(main())

    assert reported == [(1, 'RuntimeError'), ('next', 'fine')]


def _real_slow_object():
    import time
    time.sleep(0.6)
    return 'real-late-object'


def _real_double(x):
    return x * 2


async def _real_slow_call(scope):
    return await run_in_process(_real_slow_object, result_scope=scope)


def test_real_process_late_result_is_cleaned_and_worker_reused(kernel):
    '''End-to-end against the real spawn-based ProcessWorker: cancel a
    job whose result is still being computed, then submit a normal job
    to the same worker.  The stale result must reach the cleanup owner
    and the normal job must receive its own value.'''
    cleaned = []
    results = []

    async def main():
        finished = Event()

        async def mark_finished(late):
            cleaned.append((late.request_id, late.value))
            await finished.set()

        scope = ProcessResultScope(cleanup=mark_finished)
        job = await spawn(_real_slow_call, scope)
        await sleep(0.1)
        await job.cancel()
        try:
            await job.join()
        except TaskError:
            pass

        # Submitted while the first job's computation is still in
        # progress.  The worker serializes the requests.
        results.append(await run_in_process(_real_double, 21))

        # Bounded wait: the late reply must arrive and be cleaned up.
        try:
            await timeout_after(4, finished.wait())
        except Exception:
            results.append('timeout')

    kernel.run(main())

    assert results == [42]
    assert cleaned == [(1, 'real-late-object')]


def test_scope_terminate_on_cancel_preserves_legacy_behavior(kernel):
    '''Explicitly opting into terminate_on_cancel kills the worker and
    leaves no channel that could deliver a stale result.'''
    processes = []

    async def main():
        worker = FakeWorker()
        proc = worker.process
        first = await spawn(
            _call, worker,
            ProcessResultScope(terminate_on_cancel=True))
        await _settle()
        await first.cancel()
        try:
            await first.join()
        except Exception:
            pass
        processes.append(proc.terminated_count)
        processes.append(worker.terminated)
        processes.append(worker._receiver)

    kernel.run(main())

    assert processes == [1, True, None]


def test_unknown_request_frame_fails_pending_calls(kernel):
    '''Frames whose request id matches nothing must never be guessed
    into a live call.  An explicit ProcessWorkerError is reported for
    the waiting invocation.'''
    outcomes = []

    async def main():
        worker = FakeWorker()
        call = await spawn(_call, worker, ProcessResultScope())
        await _settle()
        worker.client_ch.deliver((99, 'result', 'foreign'))
        try:
            await call.join()
        except Exception as exc:
            cause = exc.__cause__ if exc.__cause__ is not None else exc
            outcomes.append(type(cause).__name__)
            outcomes.append(str(getattr(cause, 'args', ('',))[0]))
        await _settle()

    kernel.run(main())

    assert outcomes[0] == 'ProcessWorkerError'
    assert 'unknown request 99' in outcomes[1]


def test_scope_rejects_bad_arguments():
    with pytest.raises(TypeError):
        ProcessResultScope(cleanup=42)
    with pytest.raises(TypeError):
        ProcessResultScope(on_cleanup_error=42)


def test_default_scope_is_a_no_op_cleanup():
    scope = ProcessResultScope()
    assert scope.cleanup is None
    assert scope.terminate_on_cancel is False


def test_apply_rejects_non_scope_result_scope(kernel):
    '''The receive-scope parameter is typed; a stray object is not
    silently treated as a scope.'''
    class NotAScope:
        pass

    outcomes = []

    async def main():
        worker = FakeWorker()
        try:
            await worker.apply(lambda: None, result_scope=NotAScope())
        except TypeError as exc:
            outcomes.append(str(exc))

    kernel.run(main())

    assert outcomes == ['result_scope must be a ProcessResultScope']
