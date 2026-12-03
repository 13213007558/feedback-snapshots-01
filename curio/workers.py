# curio/workers.py
#
# Functions for performing work outside of curio.  This includes
# running functions in threads and processes.

__all__ = ['run_in_thread', 'run_in_process', 'ProcessResultScope', 'LateResult']

# -- Standard Library

import sys
import multiprocessing
import threading
import traceback
import signal
import logging
from concurrent.futures import Future

# -- Curio

from .errors import (CancelledError, ProcessWorkerError,
                     ResultCleanupError)
from .traps import _future_wait, _get_kernel
from . import sync
from . import task
from .channel import Connection

log = logging.getLogger(__name__)

# Code to embed a traceback in a remote exception.  This is borrowed
# straight from multiprocessing.pool.  Copied here to avoid possible
# confusion when reading the traceback message (it will identify itself
# as originating from curio as opposed to multiprocessing.pool).

class RemoteTraceback(Exception):
    def __init__(self, tb):
        self.tb = tb

    def __str__(self):
        return self.tb


class ExceptionWithTraceback:
    def __init__(self, exc, tb):
        tb = traceback.format_exception(type(exc), exc, tb)
        tb = ''.join(tb)
        self.exc = exc
        self.tb = '\n"""\n%s"""' % tb

    def __reduce__(self):
        return rebuild_exc, (self.exc, self.tb)


def rebuild_exc(exc, tb):
    exc.__cause__ = RemoteTraceback(tb)
    return exc


MAX_WORKER_THREADS = 64

async def reserve_thread_worker():
    '''
    Reserve a thread pool worker
    '''
    kernel = await _get_kernel()
    if not hasattr(kernel, 'thread_pool'):
        kernel.thread_pool = WorkerPool(ThreadWorker, MAX_WORKER_THREADS)
        kernel._call_at_shutdown(kernel.thread_pool.shutdown)
    return (await kernel.thread_pool.reserve())

async def run_in_thread(callable, *args, call_on_cancel=None):
    '''
    Run callable(*args) in a separate thread and return the result. If
    cancelled, be aware that the requested callable may or may not have
    executed.  If it start running, it will run fully to completion
    as a kind of zombie.
    '''
    assert call_on_cancel is None, call_on_cancel
    worker = None
    try:
        worker = await reserve_thread_worker()
        return await worker.apply(callable, args, call_on_cancel)
    finally:
        if worker:
            await worker.release()


MAX_WORKER_PROCESSES = multiprocessing.cpu_count()

class LateResult(object):
    '''
    Description of a process result that arrived after the invocation
    which submitted the work had already been abandoned.  Instances are
    handed to the cleanup callback of a ProcessResultScope.  The
    request_id identifies the abandoned invocation, value is the late
    result payload (for result frames), error is the remote exception
    (for error frames), and diagnostics holds any internal frames that
    arrived ahead of the result.  Late results are never returned to a
    later job invocation.
    '''
    __slots__ = ('request_id', 'value', 'error', 'diagnostics')

    def __init__(self, request_id, value=None, error=None, diagnostics=()):
        self.request_id = request_id
        self.value = value
        self.error = error
        self.diagnostics = tuple(diagnostics)

    def __repr__(self):
        return (f'<LateResult request_id={self.request_id!r} '
                f'value={self.value!r} error={self.error!r} '
                f'diagnostics={self.diagnostics!r}>')


class ProcessResultScope(object):
    '''
    Selection of how results produced by a process worker are received
    and who is responsible for disposing of results that arrive after
    the submitting invocation has been abandoned.

    cleanup is an optional callable (plain or coroutine function) that
    receives a LateResult for every result frame belonging to an
    abandoned request.  This is the place to release a temporary object
    named by the result.  Without a cleanup callback, late results are
    discarded--they are never delivered to another job.

    terminate_on_cancel restores the historical cancellation
    behavior.  With the default False, the worker process is retained
    so that a late result can still arrive and be cleaned up.  With
    True, the process is killed as soon as the request is cancelled,
    in which case no late result can occur.
    '''
    __slots__ = ('cleanup', 'terminate_on_cancel', 'on_cleanup_error')

    def __init__(self, cleanup=None, *, terminate_on_cancel=False,
                 on_cleanup_error=None):
        if cleanup is not None and not callable(cleanup):
            raise TypeError('cleanup must be callable or None')
        if on_cleanup_error is not None and not callable(on_cleanup_error):
            raise TypeError('on_cleanup_error must be callable or None')
        self.cleanup = cleanup
        self.terminate_on_cancel = terminate_on_cancel
        self.on_cleanup_error = on_cleanup_error


async def run_in_process(callable, *args, result_scope=None):
    '''
    Run callable(*args) in a separate process and return the
    result.  In the event of cancellation, the worker process is
    immediately terminated by default.

    The worker process is created using multiprocessing.Process().
    Communication with the process uses multiprocessing.Pipe() and an
    asynchronous message passing channel.  All function arguments and
    return values are seralized using the pickle module.  When
    cancelled, the Process.terminate() method is used to kill the
    worker process.  This results in a SIGTERM signal being sent to
    the process.

    result_scope optionally supplies a ProcessResultScope.  Every
    request is tagged with an invocation identity and responses are
    matched to that identity.  Supplying a scope opts into retaining
    the worker after cancellation so that a late reply can arrive.
    With a cleanup callback, the late reply is handed to that
    callback; without one, it is explicitly discarded.  Either way it
    is never handed to a later invocation, and the worker remains
    usable for the next job.  Set terminate_on_cancel=True to keep the
    historical kill-the-process behavior instead.  Frames belonging to
    an abandoned invocation, including internal diagnostic frames, are
    never handed to a later invocation.  A frame whose identity
    matches nothing is treated as a protocol failure and is reported
    as a ProcessWorkerError rather than guessed at.

    The worker process is a separate isolated Python interpreter.
    Nothing should be assumed about its global state including shared
    variables, files, or connections.
    '''
    kernel = await _get_kernel()
    if not hasattr(kernel, 'process_pool'):
        kernel.process_pool = WorkerPool(ProcessWorker, MAX_WORKER_PROCESSES)
        kernel._call_at_shutdown(kernel.process_pool.shutdown)
    worker = None
    try:
        worker = await kernel.process_pool.reserve()
        return await worker.apply(callable, args, result_scope=result_scope)
    finally:
        if worker:
            await worker.release()

# The _FutureLess class is a custom "Future" implementation solely for
# use by curio. It is used by the ThreadWorker class below and
# provides only the minimal set of functionality needed to transmit a
# result back to the curio kernel.  Unlike the normal Future class,
# this version doesn't require any thread synchronization or
# notification support.  By eliminating that, the overhead associated
# with the handoff between curio tasks and threads is substantially
# faster.


class _FutureLess(object):
    __slots__ = ('_callback', '_exception', '_result')

    def set_result(self, result):
        self._result = result
        self._callback(self)

    def set_exception(self, exc):
        self._exception = exc
        self._callback(self)

    def result(self):
        try:
            return self._result
        except AttributeError:
            raise self._exception from None

    def add_done_callback(self, func):
        self._callback = func

    def cancel(self):
        pass

# A ThreadWorker represents a thread that performs work on behalf of a
# curio task.   A curio task initiates work by executing the
# apply() method. This passes the request to a background thread that
# executes it.  While this takes place, the curio task blocks, waiting
# for a result to be set on an internal Future.


class ThreadWorker(object):
    '''
    Worker that executes a callable on behalf of a curio task in a separate thread.
    '''

    def __init__(self, pool):
        self.thread = None
        self.start_evt = None
        self.lock = None
        self.request = None
        self.terminated = False
        self.pool = pool

    def _launch(self):
        self.start_evt = threading.Event()
        self.thread = threading.Thread(target=self.run_worker, daemon=True)
        self.thread.start()

    def run_worker(self):
        while True:
            self.start_evt.wait()
            self.start_evt.clear()
            # If there is no pending request, but we were signalled to
            # start, it means terminate.
            if not self.request:
                return

            # Run the request
            self.request()

    async def release(self):
        if self.pool:
            await self.pool.release(self)

    def shutdown(self):
        self.terminated = True
        self.request = None
        if self.start_evt:
            self.start_evt.set()

    async def apply(self, func, args=(), call_on_cancel=None):
        '''
        Run the callable func in a separate thread and return the result.
        '''
        if self.thread is None:
            self._launch()

        # Set up a request for the worker thread
        done_evt = threading.Event()
        done_evt.clear()
        cancelled = False
        future = _FutureLess()

        def run_callable():
            try:
                future.set_result(func(*args))
            except BaseException as err:
                future.set_exception(err)
            finally:
                done_evt.wait()
                if cancelled and call_on_cancel:
                    call_on_cancel(future)

        self.request = run_callable
        try:
            await _future_wait(future, self.start_evt)
            return future.result()
        except CancelledError:
            cancelled = True
            self.shutdown()
            raise
        finally:
            done_evt.set()


def _is_awaitable(obj):
    return getattr(obj, '__await__', None) is not None


def _unpack_frame(ingress):
    '''
    Validate the shape of a frame received from a process worker.
    Frames are (request_id, kind, payload) triples where kind is
    'result', 'error', or 'diag'.
    '''
    if not isinstance(ingress, tuple) or len(ingress) != 3:
        raise ProcessWorkerError(
            f'Malformed process worker frame {ingress!r}')
    frame_id, kind, payload = ingress
    if kind not in ('result', 'error', 'diag'):
        raise ProcessWorkerError(
            f'Unknown process worker frame kind {kind!r}')
    if not isinstance(frame_id, int) or frame_id <= 0:
        raise ProcessWorkerError(
            f'Invalid process worker request id {frame_id!r}')
    return frame_id, kind, payload


class _PendingInvocation(object):
    '''
    Per-request bookkeeping.  The receiver task fills in the reply
    for the invocation that submitted the work.  If the caller has
    already abandoned the request (cancellation), the receiver hands
    the late reply to that invocation's cleanup owner.
    '''
    __slots__ = ('request_id', 'scope', 'future', 'abandoned',
                 'reply_kind', 'reply_value', 'diagnostics')

    def __init__(self, request_id, scope):
        self.request_id = request_id
        self.scope = scope
        self.future = Future()
        self.abandoned = False
        self.reply_kind = None
        self.reply_value = None
        self.diagnostics = []


class ProcessWorker(object):
    '''
    Managed process worker for running CPU-intensive tasks.  The main
    purpose of this class is to run workers with reliable
    cancellation/timeout semantics.

    Each submission is tagged with a per-worker request id and every
    reply frame carries that id.  A dedicated receiver task owns the
    communication channel and matches frames to the invocation that
    submitted them.  A cancelled invocation stops waiting immediately;
    a reply that arrives later is processed under its own identity and
    is never handed to a subsequent job.
    '''
    def __init__(self, pool):
        self.process = None
        self.client_ch = None
        self.terminated = False
        self.pool = pool
        self.nrequests = 0
        self._pending = {}
        self._receiver = None

    def _launch(self):
        context = multiprocessing.get_context('spawn')
        client_ch, server_ch = context.Pipe()
        self.process = context.Process(
            target=self.run_server, args=(server_ch, ), daemon=True)
        self.process.start()
        server_ch.close()
        self.client_ch = Connection.from_Connection(client_ch)
        self._pending = {}
        self._receiver = None

    def shutdown(self):
        '''Synchronous shutdown: kill the process, drop channel state.

        Used by WorkerPool.shutdown() at kernel shutdown, where no
        receiver coroutine can be awaited.  Any still-waiting
        invocations are failed rather than left hanging.
        '''
        self.terminated = True
        if self.process:
            self.process.terminate()
            self.process = None
        self._receiver = None
        for slot in self._pending.values():
            if not slot.future.done():
                slot.future.set_exception(
                    ProcessWorkerError('Process worker has been shut down'))
        self._pending.clear()
        self.nrequests = 0

    async def _shutdown(self):
        '''Shutdown from within a task: also stop the receiver task.'''
        receiver, self._receiver = self._receiver, None
        self.shutdown()
        if receiver is not None:
            try:
                await receiver.cancel()
            except Exception:
                pass

    def _retire(self):
        '''Mark the worker unusable after an unrecoverable channel fault.'''
        self.terminated = True
        self._receiver = None
        if self.process:
            self.process.terminate()
            self.process = None

    async def release(self):
        if self.pool:
            await self.pool.release(self)

    def run_server(self, ch):
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        while True:
            request_id, func, args = ch.recv()
            try:
                result = func(*args)
                ch.send((request_id, 'result', result))
            except Exception as e:
                e = ExceptionWithTraceback(e, e.__traceback__)
                ch.send((request_id, 'error', e))
            del func, args

    def _new_request_id(self):
        self.nrequests += 1
        return self.nrequests

    # -- Cleanup delivery

    async def _cleanup(self, fn, late, scope, background=False):
        if background:
            # The submitting job is in its cancellation path.  Run
            # cleanup in an independent daemon task so the pending
            # cancellation cannot prevent the temporary object from
            # being released.
            try:
                await task.spawn(self._invoke_cleanup, fn, late, scope,
                                 daemon=True)
                return
            except Exception:
                pass
        await self._invoke_cleanup(fn, late, scope)

    async def _invoke_cleanup(self, fn, late, scope):
        try:
            returned = fn(late)
            if _is_awaitable(returned):
                await returned
        except Exception as cleanup_err:
            handler = scope.on_cleanup_error if scope else None
            if handler:
                try:
                    handler(late, cleanup_err)
                except Exception:
                    log.exception('Process result cleanup error handler failed')
            else:
                log.exception('Process result cleanup failed for request %r',
                              late.request_id)

    # -- Receiver task

    def _abandon(self, request_id):
        '''
        Mark a request as no longer owned by a waiting caller.  The
        slot stays pending so a late reply can still be matched.
        '''
        slot = self._pending.get(request_id)
        if slot is not None:
            slot.abandoned = True
        return slot

    def _completed_late(self, slot):
        '''Build a LateResult for a reply already delivered to a slot.'''
        diagnostics = tuple(slot.diagnostics)
        if slot.reply_kind == 'error':
            return LateResult(slot.request_id, error=slot.reply_value,
                              diagnostics=diagnostics)
        return LateResult(slot.request_id, value=slot.reply_value,
                          diagnostics=diagnostics)

    async def _handle_frame(self, frame_id, kind, payload):
        slot = self._pending.get(frame_id)
        if slot is None:
            if kind == 'diag':
                # An internal diagnostic with no matching invocation.
                # Drop it; it is never delivered anywhere.
                return
            raise ProcessWorkerError(
                f'Process worker reply for unknown request {frame_id!r}')

        if kind == 'diag':
            slot.diagnostics.append(payload)
            return

        diagnostics = tuple(slot.diagnostics)
        if kind == 'result':
            late = LateResult(frame_id, value=payload,
                              diagnostics=diagnostics)
        elif kind == 'error':
            late = LateResult(frame_id, error=payload,
                              diagnostics=diagnostics)
        else:
            raise ProcessWorkerError(
                f'Unknown process worker frame kind {kind!r}')

        if slot.abandoned:
            self._pending.pop(frame_id, None)
            fn = slot.scope.cleanup if slot.scope else None
            if fn is None:
                return
            try:
                await self._cleanup(fn=fn, late=late, scope=slot.scope)
            except Exception as exc:
                raise ResultCleanupError(
                    f'Unable to start cleanup for request {frame_id!r}') \
                    from exc
        else:
            self._pending.pop(frame_id, None)
            if kind == 'result':
                slot.reply_kind = 'result'
                slot.reply_value = payload
                slot.future.set_result(payload)
            else:
                slot.reply_kind = 'error'
                slot.reply_value = payload
                slot.future.set_exception(payload)

    async def _receiver_loop(self):
        while True:
            try:
                ingress = await self.client_ch.recv()
                frame_id, kind, payload = _unpack_frame(ingress)
                await self._handle_frame(frame_id, kind, payload)
            except (ProcessWorkerError, ResultCleanupError) as exc:
                # A protocol violation is not deliverable to any
                # particular job.  Fail everything still waiting and
                # retire the worker: its channel can no longer be
                # trusted to belong to any invocation.
                self._retire()
                for slot in list(self._pending.values()):
                    if not slot.future.done():
                        slot.future.set_exception(exc)
                self._pending.clear()
                return
            except (EOFError, OSError) as exc:
                # Channel went away underneath us.  Fail anything
                # still waiting with a clear error.
                self._retire()
                failure = ProcessWorkerError(
                    f'Process worker channel failed: {exc}')
                for slot in list(self._pending.values()):
                    if not slot.future.done():
                        slot.future.set_exception(failure)
                self._pending.clear()
                return
            except CancelledError:
                raise
            except Exception as exc:
                self._receiver = None
                failure = ProcessWorkerError(
                    f'Process worker receive failed: {exc!r}')
                for slot in list(self._pending.values()):
                    if not slot.future.done():
                        slot.future.set_exception(failure)
                self._pending.clear()
                return

    # -- Application-facing call

    async def apply(self, func, args=(), result_scope=None):
        if result_scope is not None and not isinstance(result_scope,
                                                       ProcessResultScope):
            raise TypeError('result_scope must be a ProcessResultScope')
        if self.process is None or not self.process.is_alive():
            self._launch()

        requested_scope = result_scope is not None
        scope = result_scope if requested_scope else ProcessResultScope()
        request_id = self._new_request_id()
        slot = _PendingInvocation(request_id, scope)
        self._pending[request_id] = slot

        receiver = self._receiver
        if receiver is None or receiver.terminated:
            self._receiver = await task.spawn(self._receiver_loop)

        msg = (request_id, func, args)
        try:
            await self.client_ch.send(msg)
        except CancelledError:
            self._pending.pop(request_id, None)
            await self._shutdown()
            raise

        keep = False
        try:
            fut = slot.future
            await _future_wait(fut)
            if fut.cancelled():
                # Curio cancels the Future it waits on when the
                # waiting task is cancelled.  That must not be
                # mistaken for a completed reply.
                raise CancelledError()
            return fut.result()
        except CancelledError:
            if slot.reply_kind is not None:
                # The reply had already been delivered when the
                # cancellation landed.  Dispose of it as a late
                # result if a cleanup owner was requested; the worker
                # itself stays usable.
                self._pending.pop(request_id, None)
                if scope.cleanup is not None:
                    late = self._completed_late(slot)
                    await self._cleanup(fn=scope.cleanup, late=late,
                                        scope=scope, background=True)
            elif requested_scope and not scope.terminate_on_cancel:
                # Retain the worker and let the receiver route any
                # late reply to the cleanup owner.  With no cleanup
                # callback the late reply is explicitly discarded.
                # Either way a later job must not consume it.
                self._abandon(request_id)
                keep = True
            else:
                # Legacy behavior (no scope given, or an explicit
                # request to terminate): kill the process so no
                # stale reply can exist.
                self._pending.pop(request_id, None)
                await self._shutdown()
            raise
        finally:
            if not keep:
                self._pending.pop(request_id, None)


# Windows-compatible process worker.  The underlying multiprocessing
# connection is a synchronous object, so reads are performed in a
# thread.  Framing and invocation ownership are otherwise identical to
# ProcessWorker.
class WinProcessWorker(ProcessWorker):
    def _launch(self):
        context = multiprocessing.get_context('spawn')
        client_ch, server_ch = context.Pipe()
        self.process = context.Process(
            target=self.run_server, args=(server_ch, ), daemon=True)
        self.process.start()
        server_ch.close()
        self.client_ch = client_ch
        self._pending = {}
        self._receiver = None

    async def _receiver_loop(self):
        while True:
            try:
                ingress = await run_in_thread(self.client_ch.recv)
                frame_id, kind, payload = _unpack_frame(ingress)
                await self._handle_frame(frame_id, kind, payload)
            except (ProcessWorkerError, ResultCleanupError) as exc:
                self._retire()
                for slot in list(self._pending.values()):
                    if not slot.future.done():
                        slot.future.set_exception(exc)
                self._pending.clear()
                return
            except (EOFError, OSError):
                self._retire()
                for slot in list(self._pending.values()):
                    if not slot.future.done():
                        slot.future.set_exception(
                            ProcessWorkerError('Process worker channel closed'))
                self._pending.clear()
                return


if sys.platform.startswith('win'):
    ProcessWorker = WinProcessWorker

# Pool of workers for carrying out jobs on behalf of curio tasks.
#
# This pool works a bit differently than a normal thread/process
# pool due to some of the different ways that threads get used in Curio.
# Instead of submitting work to the pool, you use the reserve() method
# to obtain a worker:
#
#     worker = await pool.reserve()
#
# Once you have a worker, it is yours for as long as you want to have
# it.  To submit work to it, use the apply() method:
#
#     await worker.apply(callable, args)
#
# When you're done with it, release it back to the pool.
#
#     await worker.release()
#
# Some rationale for this design:  Sometimes when you're working with
# threads, you want to perform multiple steps and you need to make sure
# you're performing each step on the same thread for some reason. This
# is especially true if you're trying to manage work cancellation.
# For example, work started in a thread might need to be cleaned up
# on the same thread.  By reserving/releasing workers, we get more
# control over the whole process of how workers get managed.

class WorkerPool(object):
    def __init__(self, workercls, nworkers):
        self.nworkers = sync.Semaphore(nworkers)
        self.workercls = workercls
        self.workers = []

    def shutdown(self):
        for worker in self.workers:
            worker.shutdown()
        self.workers = []

    async def reserve(self):
        await self.nworkers.acquire()
        if not self.workers:
            return self.workercls(self)
        else:
            return self.workers.pop()

    async def release(self, worker):
        if not worker.terminated:
            self.workers.append(worker)
        await self.nworkers.release()
