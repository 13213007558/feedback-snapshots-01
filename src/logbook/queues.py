"""
logbook.queues
~~~~~~~~~~~~~~

This module implements queue backends.

:copyright: (c) 2010 by Armin Ronacher, Georg Brandl.
:license: BSD, see LICENSE for more details.
"""

import json
import os
import platform
import sys
import threading
import warnings
from collections.abc import Mapping
from queue import Empty, Full
from queue import Queue as ThreadQueue
from threading import Lock, Thread
from typing import Any

from logbook.base import NOTSET, LogRecord, _missing, dispatch_record
from logbook.concurrency import _register_at_fork_reinit_lock
from logbook.handlers import Handler, WrapperHandler
from logbook.helpers import to_safe_json

_MISSING = _missing


def __getattr__(name: str) -> Any:
    if name == "RabbitMQHandler":
        warnings.warn(
            "logbook.queues.RabbitMQHandler is a deprecated alias to "
            "logbook.queues.MessageQueueHandler",
            category=DeprecationWarning,
            stacklevel=2,
        )
        return MessageQueueHandler
    elif name == "RabbitMQSubscriber":
        warnings.warn(
            "logbook.queues.RabbitMQSubscriber is a deprecated alias to "
            "logbook.queues.MessageQueueSubscriber",
            category=DeprecationWarning,
            stacklevel=2,
        )
        return MessageQueueSubscriber
    else:
        msg = f"module '{__name__}' has no attribute '{name}'"
        raise AttributeError(msg)


class RedisHandler(Handler):
    """A handler that sends log messages to a Redis instance.

    It publishes each record as json dump. Requires redis module.

    To receive such records you need to have a running instance of Redis.

    Example setup::

        handler = RedisHandler("127.0.0.1", port=6379, key="redis")

    If your Redis instance is password protected, you can securely connect
    passing your password when creating a RedisHandler object.

    Example::

        handler = RedisHandler(password="your_redis_password")

    If the flush thread cannot push, the records stay buffered and it tries
    again later. The first of consecutive failures is reported through
    :meth:`~logbook.Handler.handle_error` when the handler next emits a
    record. Call :meth:`close` before the process exits, or the records still
    buffered are lost.

    More info about the default buffer size: wp.me/p3tYJu-3b
    """

    def __init__(
        self,
        host="127.0.0.1",
        port=6379,
        key="redis",
        extra_fields=None,
        flush_threshold=128,
        flush_time=1,
        level=NOTSET,
        filter=None,
        password=False,
        bubble=True,
        context=None,
        push_method="rpush",
    ):
        Handler.__init__(self, level, filter, bubble)
        try:
            import redis
            from redis import ResponseError
        except ImportError:
            raise RuntimeError("The redis library is required for the RedisHandler")

        self.redis = redis.Redis(
            host=host, port=port, password=password, decode_responses=True
        )
        try:
            self.redis.ping()
        except ResponseError:
            raise ResponseError("The password provided is apparently incorrect")
        self.key = key
        self.extra_fields = extra_fields or {}
        self.flush_threshold = flush_threshold
        self.queue = []
        self.lock = Lock()
        _register_at_fork_reinit_lock(self.lock)
        self._buffering = True
        self.push_method = push_method

        # Set up a thread that flushes the queue every specified seconds
        self._flush_time = flush_time
        self._start_flushing()

    def _start_flushing(self):
        self._failing = False
        self._error = None
        self._stop_event = threading.Event()
        self._flush_event = threading.Event()
        thread = threading.Thread(
            target=self._flush_task, args=(self._flush_time, self._stop_event)
        )
        thread.daemon = True
        thread.start()
        self._flushing_t = thread
        self._pid = os.getpid()

    def _flush_task(self, time, stop_event):
        pid, flush_event = os.getpid(), self._flush_event
        while not stop_event.is_set() and os.getpid() == pid:
            failing = self._failing
            try:
                self._push()
            except Exception as e:
                if not failing:
                    with self.lock:
                        self._error = e
            flush_event.wait(time)
            flush_event.clear()

    def _stop_flushing(self):
        self._stop_event.set()
        self._flush_event.set()
        if self._flushing_t is not threading.current_thread():
            self._flushing_t.join()
        self._buffering = False
        self._error = None

    def _push(self):
        with self.lock:
            batch, self.queue = self.queue, []
        if not batch:
            return
        try:
            getattr(self.redis, self.push_method)(self.key, *batch)
        except BaseException:
            with self.lock:
                self.queue[:0] = batch
            self._failing = True
            raise
        self._failing = False

    def _flush_buffer(self):
        """Flushes the messaging queue into Redis.

        All values are pushed at once for the same key.

        The method rpush/lpush is defined by push_method argument
        """
        if self.queue:
            getattr(self.redis, self.push_method)(self.key, *self.queue)
        self.queue = []

    def disable_buffering(self):
        """Disables buffering.

        If called, every single message will be directly pushed to Redis.
        Buffered records are pushed first. If that fails, the error is raised
        and they stay buffered.
        """
        self._stop_flushing()
        self.flush_threshold = 1
        with self.lock:
            self._flush_buffer()

    def emit(self, record):
        """Emits a pair (key, value) to redis.

        The key is the one provided when creating the handler, or redis if none
        was provided. The value contains both the message and the hostname.
        Extra values are also appended to the message.
        """
        with self.lock:
            r = {
                "message": record.msg,
                "channel": record.channel,
                "host": platform.node(),
                "level": record.level_name,
                "time": record.time.isoformat(),
            }
            r.update(self.extra_fields)
            r.update(record.kwargs)
            self.queue.append(json.dumps(r))
            if not self._buffering:
                self._flush_buffer()
            elif self._pid != os.getpid():
                self._start_flushing()
            elif len(self.queue) >= self.flush_threshold and not self._failing:
                self._flush_event.set()
            error, self._error = self._error, None
        if error is not None:
            raise error

    def emit_batch(self, records, reason):
        """Handles each record as a logging call would, so a failure is
        reported through :meth:`~logbook.Handler.handle_error` with that
        record.
        """
        for record in records:
            self.handle(record)

    def close(self):
        """Stop periodic flushing and push the buffered records.

        If that fails, the error is raised and the records stay buffered.
        Records emitted after closing are pushed immediately.
        """
        self._stop_flushing()
        with self.lock:
            self._flush_buffer()


class MessageQueueHandler(Handler):
    """A handler that acts as a message queue publisher, which publishes each
    record as json dump. Requires the kombu module.

    The queue will be filled with JSON exported log records.  To receive such
    log records from a queue you can use the :class:`MessageQueueSubscriber`.

    For an AMQP backend such as RabbitMQ::

        handler = MessageQueueHandler("amqp://guest:guest@localhost//")

    This requires the py-amqp or the librabbitmq client library.

    For Redis (requires redis client library)::

        handler = MessageQueueHandler("redis://localhost:8889/0")

    For MongoDB (requires pymongo)::

        handler = MessageQueueHandler("mongodb://localhost:27017/logging")

    Several other backends are also supported.
    Refer to the `kombu`_ documentation

    .. _kombu: https://docs.celeryq.dev/projects/kombu/en/latest/introduction.html
    """

    def __init__(
        self, uri=None, queue="logging", level=NOTSET, filter=None, bubble=False
    ):
        Handler.__init__(self, level, filter, bubble)
        try:
            import kombu
        except ImportError:
            raise RuntimeError(
                "The kombu library is required for the MessageQueueHandler."
            )
        connection = kombu.Connection(uri)
        self.queue = connection.SimpleQueue(queue)

    def export_record(self, record):
        """Exports the record into a dictionary ready for JSON dumping."""
        return record.to_dict(json_safe=True)

    def emit(self, record):
        self.queue.put(self.export_record(record))

    def close(self):
        self.queue.close()


class ZeroMQHandler(Handler):
    """A handler that acts as a ZeroMQ publisher, which publishes each record
    as json dump.  Requires the pyzmq library.

    The queue will be filled with JSON exported log records.  To receive such
    log records from a queue you can use the :class:`ZeroMQSubscriber`.

    If `multi` is set to `True`, the handler will use a `PUSH` socket to
    publish the records. This allows multiple handlers to use the same `uri`.
    The records can be received by using the :class:`ZeroMQSubscriber` with
    `multi` set to `True`.


    Example setup::

        handler = ZeroMQHandler("tcp://127.0.0.1:5000")
    """

    def __init__(
        self,
        uri=None,
        level=NOTSET,
        filter=None,
        bubble=False,
        context=None,
        multi=False,
    ):
        Handler.__init__(self, level, filter, bubble)
        try:
            import zmq
        except ImportError:
            raise RuntimeError("The pyzmq library is required for the ZeroMQHandler.")
        #: the zero mq context
        self.context = context or zmq.Context()

        if multi:
            #: the zero mq socket.
            self.socket = self.context.socket(zmq.PUSH)
            if uri is not None:
                self.socket.connect(uri)
        else:
            #: the zero mq socket.
            self.socket = self.context.socket(zmq.PUB)
            if uri is not None:
                self.socket.bind(uri)

    def export_record(self, record):
        """Exports the record into a dictionary ready for JSON dumping."""
        return record.to_dict(json_safe=True)

    def emit(self, record):
        self.socket.send(json.dumps(self.export_record(record)).encode("utf-8"))

    def close(self, linger=-1):
        self.socket.close(linger)

    def __del__(self):
        # When the Handler is deleted we must close our socket in a
        # non-blocking fashion (using linger).
        # Otherwise it can block indefinitely, for example if the Subscriber is
        # not reachable.
        # If messages are pending on the socket, we wait 100ms for them to be
        # sent then we discard them.
        if hasattr(self, "socket"):
            self.close(linger=100)


class ThreadController:
    """A helper class used by queue subscribers to control the background
    thread.  This is usually created and started in one go by
    :meth:`~logbook.queues.ZeroMQSubscriber.dispatch_in_background` or
    a comparable function.
    """

    def __init__(self, subscriber, setup=None):
        self.setup = setup
        self.subscriber = subscriber
        self.running = False
        self._thread = None

    def start(self):
        """Starts the task thread."""
        if self._thread is not None:
            raise RuntimeError("Thread already started")
        self.running = True
        self._thread = Thread(target=self._target)
        self._thread.daemon = True
        self._thread.start()

    def stop(self):
        """Stops the task thread."""
        if self._thread is not None:
            self.running = False
            self._thread.join()
            self._thread = None

    def _target(self):
        if self.setup is not None:
            self.setup.push_context()
        try:
            while self.running:
                self.subscriber.dispatch_once(timeout=0.05)
        finally:
            if self.setup is not None:
                self.setup.pop_context()


class SubscriberBase:
    """Baseclass for all subscribers."""

    def recv(self, timeout=None):
        """Receives a single record from the socket.  Timeout of 0 means
        nonblocking, `None` means blocking and otherwise it's a timeout in
        seconds after which the function just returns with `None`.

        Subclasses have to override this.
        """
        raise NotImplementedError()

    def dispatch_once(self, timeout=None):
        """Receives one record from the socket, loads it and dispatches it.  Returns
        `True` if something was dispatched or `False` if it timed out.
        """
        rv = self.recv(timeout)
        if rv is not None:
            dispatch_record(rv)
            return True
        return False

    def dispatch_forever(self):
        """Starts a loop that dispatches log records forever."""
        while 1:
            self.dispatch_once()

    def dispatch_in_background(self, setup=None):
        """Starts a new daemonized thread that dispatches in the background.
        An optional handler setup can be provided that pushed to the new
        thread (can be any :class:`logbook.base.StackedObject`).

        Returns a :class:`ThreadController` object for shutting down
        the background thread.  The background thread will already be
        running when this function returns.
        """
        controller = ThreadController(self, setup)
        controller.start()
        return controller


class MessageQueueSubscriber(SubscriberBase):
    """A helper that acts as a message queue subscriber and will dispatch
    received log records to the active handler setup. There are multiple ways
    to use this class.

    It can be used to receive log records from a queue::

        subscriber = MessageQueueSubscriber("mongodb://localhost:27017/logging")
        record = subscriber.recv()

    But it can also be used to receive and dispatch these in one go::

        with target_handler:
            subscriber = MessageQueueSubscriber("mongodb://localhost:27017/logging")
            subscriber.dispatch_forever()

    This will take all the log records from that queue and dispatch them
    over to `target_handler`.  If you want you can also do that in the
    background::

        subscriber = MessageQueueSubscriber("mongodb://localhost:27017/logging")
        controller = subscriber.dispatch_in_background(target_handler)

    The controller returned can be used to shut down the background
    thread::

        controller.stop()
    """

    def __init__(self, uri=None, queue="logging"):
        try:
            import kombu
        except ImportError:
            raise RuntimeError("The kombu library is required.")
        connection = kombu.Connection(uri)
        self.queue = connection.SimpleQueue(queue)

    def __del__(self):
        try:
            self.close()
        except AttributeError:
            # subscriber partially created
            pass

    def close(self):
        self.queue.close()

    def recv(self, timeout=None):
        """Receives a single record from the socket.  Timeout of 0 means
        nonblocking, `None` means blocking and otherwise it's a timeout in
        seconds after which the function just returns with `None`.
        """
        if timeout == 0:
            try:
                rv = self.queue.get(block=False)
            except Exception:
                return
        else:
            try:
                rv = self.queue.get(timeout=timeout)
            except Empty:
                return None

        log_record = rv.payload
        rv.ack()

        return LogRecord.from_dict(log_record)


class ZeroMQSubscriber(SubscriberBase):
    """A helper that acts as ZeroMQ subscriber and will dispatch received
    log records to the active handler setup.  There are multiple ways to
    use this class.

    It can be used to receive log records from a queue::

        subscriber = ZeroMQSubscriber("tcp://127.0.0.1:5000")
        record = subscriber.recv()

    But it can also be used to receive and dispatch these in one go::

        with target_handler:
            subscriber = ZeroMQSubscriber("tcp://127.0.0.1:5000")
            subscriber.dispatch_forever()

    This will take all the log records from that queue and dispatch them
    over to `target_handler`.  If you want you can also do that in the
    background::

        subscriber = ZeroMQSubscriber("tcp://127.0.0.1:5000")
        controller = subscriber.dispatch_in_background(target_handler)

    The controller returned can be used to shut down the background
    thread::

        controller.stop()

    If `multi` is set to `True`, the subscriber will use a `PULL` socket
    and listen to records published by a `PUSH` socket (usually via a
    :class:`ZeroMQHandler` with `multi` set to `True`). This allows a
    single subscriber to dispatch multiple handlers.
    """

    def __init__(self, uri=None, context=None, multi=False):
        try:
            import zmq
        except ImportError:
            raise RuntimeError(
                "The pyzmq library is required for the ZeroMQSubscriber."
            )
        self._zmq = zmq

        #: the zero mq context
        self.context = context or zmq.Context()

        if multi:
            #: the zero mq socket.
            self.socket = self.context.socket(zmq.PULL)
            if uri is not None:
                self.socket.bind(uri)
        else:
            #: the zero mq socket.
            self.socket = self.context.socket(zmq.SUB)
            if uri is not None:
                self.socket.connect(uri)
            self.socket.setsockopt_unicode(zmq.SUBSCRIBE, "")

    def __del__(self):
        try:
            self.close()
        except AttributeError:
            # subscriber partially created
            pass

    def close(self):
        """Closes the zero mq socket."""
        self.socket.close()

    def recv(self, timeout=None):
        """Receives a single record from the socket.  Timeout of 0 means
        nonblocking, `None` means blocking and otherwise it's a timeout in
        seconds after which the function just returns with `None`.
        """
        if timeout is None:
            rv = self.socket.recv()
        elif not timeout:
            try:
                rv = self.socket.recv(self._zmq.NOBLOCK)
            except self._zmq.Again:
                return None
        else:
            if not self._zmq.select([self.socket], [], [], timeout)[0]:
                return
            rv = self.socket.recv(self._zmq.NOBLOCK)
        rv = rv.decode("utf-8")
        return LogRecord.from_dict(json.loads(rv))


def _fix_261_mplog():
    """necessary for older python's to disable a broken monkeypatch
    in the logging module.  See multiprocessing/util.py for the
    hasattr() check.  At least in Python 2.6.1 the multiprocessing
    module is not imported by logging and as such the test in
    the util fails.
    """
    import logging
    import multiprocessing

    logging.multiprocessing = multiprocessing


class MultiProcessingHandler(Handler):
    """Implements a handler that dispatches over a queue to a different
    process.  It is connected to a subscriber with a
    :class:`multiprocessing.Queue`::

        from multiprocessing import Queue
        from logbook.queues import MultiProcessingHandler

        queue = Queue(-1)
        handler = MultiProcessingHandler(queue)

    By default the complete exported record is put on the queue, exactly
    as :meth:`LogRecord.to_dict` produces it.  Pass an iterable of
    approved field selectors as `allowed_fields` to hand out a restricted
    snapshot instead.  Selectors name top level fields (``"channel"``,
    ``"msg"``, ``"kwargs"``, ...) or dotted paths into nested mappings
    (``"extra.task.name"``).  The snapshot is projected and frozen while
    the record is still in the producing thread, so the representation
    on the queue never shares mutable nested data with the original
    record and later changes by the producer cannot reach the consumer.

    See :class:`PublicMultiProcessingHandler` and
    :class:`MultiProcessingHandoff` for the paired public/internal
    handoff.
    """

    def __init__(
        self, queue, level=NOTSET, filter=None, bubble=False, allowed_fields=None
    ):
        Handler.__init__(self, level, filter, bubble)
        self.queue = queue
        #: Optional approved handoff scope.  ``None`` keeps the full
        #: record representation; otherwise only the named selectors are
        #: exported as a frozen snapshot.
        self.allowed_fields = (
            tuple(allowed_fields) if allowed_fields is not None else None
        )
        _fix_261_mplog()

    def export_record(self, record):
        """Exports the record into the dictionary put on the queue.

        With no :attr:`allowed_fields` scope this is the full JSON-safe
        record export.  With a scope it is the frozen approved snapshot
        produced by :func:`freeze_record_snapshot`.
        """
        if self.allowed_fields is None:
            return record.to_dict(json_safe=True)
        return freeze_record_snapshot(record, self.allowed_fields)

    def emit(self, record):
        self.queue.put_nowait(self.export_record(record))


class MultiProcessingSubscriber(SubscriberBase):
    """Receives log records from the given multiprocessing queue and
    dispatches them to the active handler setup.  Make sure to use the same
    queue for both handler and subscriber.  Idaelly the queue is set
    up with maximum size (``-1``)::

        from multiprocessing import Queue

        queue = Queue(-1)

    It can be used to receive log records from a queue::

        subscriber = MultiProcessingSubscriber(queue)
        record = subscriber.recv()

    But it can also be used to receive and dispatch these in one go::

        with target_handler:
            subscriber = MultiProcessingSubscriber(queue)
            subscriber.dispatch_forever()

    This will take all the log records from that queue and dispatch them
    over to `target_handler`.  If you want you can also do that in the
    background::

        subscriber = MultiProcessingSubscriber(queue)
        controller = subscriber.dispatch_in_background(target_handler)

    The controller returned can be used to shut down the background
    thread::

        controller.stop()

    If no queue is provided the subscriber will create one.  This one can the
    be used by handlers::

        subscriber = MultiProcessingSubscriber()
        handler = MultiProcessingHandler(subscriber.queue)
    """

    def __init__(self, queue=None):
        if queue is None:
            from multiprocessing import Queue

            queue = Queue(-1)
        self.queue = queue
        _fix_261_mplog()

    def recv(self, timeout=None):
        if timeout is None:
            rv = self.queue.get()
        else:
            try:
                rv = self.queue.get(block=True, timeout=timeout)
            except Empty:
                return None
        return LogRecord.from_dict(rv)


#: Fields approved for a public handoff when no explicit scope is given.
#: These are the record identity and the raw formatting inputs, so the
#: consuming side can format the message lazily from the frozen values.
#: Computed presentation fields such as the cached ``message`` and
#: frame-derived location data are deliberately excluded.  Nested task
#: context is projected with dotted selectors, for example
#: ``"extra.task.name"``.
DEFAULT_PUBLIC_HANDOFF_FIELDS = (
    "channel",
    "level",
    "msg",
    "args",
    "kwargs",
    "time",
)


def _field_path(selector):
    if not isinstance(selector, str) or not selector:
        raise ValueError(
            "handoff field selectors must be non-empty dotted strings, "
            f"got {selector!r}"
        )
    return tuple(part for part in selector.split(".") if part)


def freeze_record_snapshot(record, allowed_fields):
    """Builds the frozen approved-field snapshot for a public queue.

    The record is first exported with :meth:`LogRecord.to_dict` using
    ``json_safe=True``.  That pulls cached information and rebuilds every
    mapping and sequence into detached, JSON-safe values while the
    producing thread still owns the record.  The scope then keeps only
    the approved selectors: a selector is either a top level field name
    (``"channel"``) or a dotted path into nested mappings
    (``"extra.task.name"``).  Selectors sharing a prefix are merged into
    nested mappings.

    The returned mapping contains plain data only and shares no mutable
    container with the original record.  It is therefore safe to hand to
    a queue whose forwarding thread serializes asynchronously: a producer
    mutating its context after enqueue can neither change the queued
    representation nor leak unapproved nested fields.
    """
    exported = record.to_dict(json_safe=True)
    snapshot = {}
    for selector in allowed_fields:
        path = _field_path(selector)
        current = exported
        for key in path:
            if isinstance(current, Mapping) and key in current:
                current = current[key]
            elif len(path) == 1:
                # Properties such as ``level_name`` are not part of the
                # record __dict__ export; resolve them from the record.
                try:
                    current = getattr(record, key)
                except AttributeError:
                    current = _MISSING
                if current is _MISSING:
                    break
                current = to_safe_json(current)
            else:
                current = _MISSING
                break
        if current is _MISSING:
            continue
        target = snapshot
        for key in path[:-1]:
            next_target = target.get(key)
            if not isinstance(next_target, dict):
                next_target = {}
                target[key] = next_target
            target = next_target
        target[path[-1]] = current
    return snapshot


class PublicMultiProcessingHandler(MultiProcessingHandler):
    """A queue publisher that only sends a frozen approved-field snapshot.

    This is the public/trusted-boundary counterpart of
    :class:`MultiProcessingHandler`.  The `allowed_fields` scope is fixed
    at construction and applied while the record is exported in the
    producing thread; the queue therefore never carries the full record
    representation.  The snapshot keeps the raw message template and
    format arguments (plus any approved nested context), so the public
    subscriber can reconstruct a :class:`~logbook.LogRecord` and format
    its message lazily in the consumer's own context.

    Example::

        from multiprocessing import Queue
        from logbook.queues import PublicMultiProcessingHandler

        public_queue = Queue(-1)
        handler = PublicMultiProcessingHandler(
            public_queue,
            allowed_fields=("channel", "level", "msg", "kwargs",
                            "extra.task.name", "extra.task.kind"),
        )
    """

    def __init__(
        self,
        queue,
        allowed_fields=DEFAULT_PUBLIC_HANDOFF_FIELDS,
        level=NOTSET,
        filter=None,
        bubble=False,
    ):
        super().__init__(queue, level, filter, bubble, allowed_fields)


class PublicMultiProcessingSubscriber(MultiProcessingSubscriber):
    """Receives frozen approved-field snapshots from a public queue.

    Works exactly like :class:`MultiProcessingSubscriber`: each payload is
    rebuilt with :meth:`LogRecord.from_dict`.  Because the queued payload
    already only contains the fields approved at enqueue time, the
    rebuilt record cannot expose omitted internal fields through its lazy
    properties (for example ``message`` or ``formatted_exception``) or
    through processors attached on the consuming side.
    """


#: Symmetric aliases for the internal/full-fidelity lane.  The internal
#: subscriber receives the complete exported representation produced by
#: the default :class:`MultiProcessingHandler`.
InternalMultiProcessingHandler = MultiProcessingHandler
InternalMultiProcessingSubscriber = MultiProcessingSubscriber


class MultiProcessingHandoff(Handler):
    """A single handler that fans the same record out to an internal and a
    public queue.

    The internal lane keeps the original complete representation through
    :class:`MultiProcessingHandler`; the public lane receives the frozen
    approved snapshot through :class:`PublicMultiProcessingHandler`.
    Both queues are local :class:`multiprocessing.Queue` objects and the
    two subscribers consume them independently, in any order.

    Because the handoff itself is a :class:`~logbook.Handler`, it can be
    attached to a logger or pushed with a context manager like any other
    handler::

        handoff = MultiProcessingHandoff(
            internal_queue=internal_queue,
            public_queue=public_queue,
            allowed_fields=("channel", "level", "msg", "kwargs",
                            "extra.task.name"),
        )
        with handoff:
            logger.info("task finished", task_id="T-A")

    The queues and lane handlers can also be supplied directly, which is
    useful when the internal and public subscribers live in other
    processes.  :meth:`emit` can furthermore be called directly from
    producer threads.
    """

    def __init__(
        self,
        internal_queue=None,
        public_queue=None,
        allowed_fields=DEFAULT_PUBLIC_HANDOFF_FIELDS,
        level=NOTSET,
        filter=None,
        bubble=False,
        *,
        internal_handler=None,
        public_handler=None,
    ):
        Handler.__init__(self, level, filter, bubble)
        if internal_handler is None:
            if internal_queue is None:
                from multiprocessing import Queue

                internal_queue = Queue(-1)
            internal_handler = MultiProcessingHandler(internal_queue)
        if public_handler is None:
            if public_queue is None:
                from multiprocessing import Queue

                public_queue = Queue(-1)
            public_handler = PublicMultiProcessingHandler(public_queue, allowed_fields)
        self.internal_handler = internal_handler
        self.public_handler = public_handler
        self.internal_queue = getattr(internal_handler, "queue", internal_queue)
        self.public_queue = getattr(public_handler, "queue", public_queue)

    def emit(self, record):
        """Sends the full representation to the internal lane and the
        frozen approved snapshot to the public lane."""
        self.internal_handler.emit(record)
        self.public_handler.emit(record)

    def close(self):
        """Closes both underlying queues when they support closing."""
        for queue in (self.internal_queue, self.public_queue):
            close = getattr(queue, "close", None)
            if close is not None:
                close()
            join_thread = getattr(queue, "join_thread", None)
            if join_thread is not None:
                join_thread()


class ExecnetChannelHandler(Handler):
    """Implements a handler that dispatches over a execnet channel
    to a different process.
    """

    def __init__(self, channel, level=NOTSET, filter=None, bubble=False):
        Handler.__init__(self, level, filter, bubble)
        self.channel = channel

    def emit(self, record):
        self.channel.send(record.to_dict(json_safe=True))


class ExecnetChannelSubscriber(SubscriberBase):
    """subscribes to a execnet channel"""

    def __init__(self, channel):
        self.channel = channel

    def recv(self, timeout=None):
        try:
            rv = self.channel.receive(timeout=timeout)
        except self.channel.RemoteError:
            # XXX: handle
            return None
        except (self.channel.TimeoutError, EOFError):
            return None
        else:
            return LogRecord.from_dict(rv)


class TWHThreadController:
    """A very basic thread controller that pulls things in from a
    queue and sends it to a handler.  Both queue and handler are
    taken from the passed :class:`ThreadedWrapperHandler`.
    """

    class Command:
        stop = object()
        emit = object()
        emit_batch = object()

    def __init__(self, wrapper_handler):
        self.wrapper_handler = wrapper_handler
        self.running = False
        self._thread = None

    def start(self):
        """Starts the task thread."""
        if self._thread is not None:
            raise RuntimeError("Thread already started")
        self.running = True
        self._thread = Thread(target=self._target)
        self._thread.daemon = True
        self._thread.start()

    def stop(self):
        """Stops the task thread."""
        if self._thread is not None:
            if self._thread is threading.current_thread():
                raise RuntimeError("cannot close the handler from its worker thread")
            while self._thread.is_alive():
                try:
                    self.wrapper_handler.queue.put((self.Command.stop,), timeout=0.05)
                    break
                except Full:
                    pass
            self._thread.join()
            self._thread = None

    def _target(self):
        while 1:
            item = self.wrapper_handler.queue.get()
            command, data = item[0], item[1:]
            if command is self.Command.stop:
                self.running = False
                break
            try:
                if command is self.Command.emit:
                    (record,) = data
                    self.wrapper_handler.handler.emit(record)
                elif command is self.Command.emit_batch:
                    records, reason = data
                    record = records[-1]
                    self.wrapper_handler.handler.emit_batch(records, reason)
            except Exception:
                self.wrapper_handler.handler.handle_error(record, sys.exc_info())


class ThreadedWrapperHandler(WrapperHandler):
    """This handled uses a single background thread to dispatch log records
    to a specific other handler using an internal queue.  The idea is that if
    you are using a handler that requires some time to hand off the log records
    (such as the mail handler) and would block your request, you can let
    Logbook do that in a background thread.

    The threaded wrapper handler will automatically adopt the methods and
    properties of the wrapped handler.  All the values will be reflected:

    >>> twh = ThreadedWrapperHandler(TestHandler())
    >>> from logbook import WARNING
    >>> twh.level_name = 'WARNING'
    >>> twh.handler.level_name
    'WARNING'
    """

    _direct_attrs = frozenset(["handler", "queue", "controller"])

    def __init__(self, handler, maxsize=0):
        WrapperHandler.__init__(self, handler)
        self.queue = ThreadQueue(maxsize)
        self.controller = TWHThreadController(self)
        self.controller.start()

    def close(self):
        self.controller.stop()
        self.handler.close()

    def emit(self, record):
        record.pull_information()
        item = (TWHThreadController.Command.emit, record)
        try:
            self.queue.put_nowait(item)
        except Full:
            # silently drop
            pass

    def emit_batch(self, records, reason):
        records = list(records)
        if not records:
            return
        for record in records:
            record.pull_information()
        item = (TWHThreadController.Command.emit_batch, records, reason)
        try:
            self.queue.put_nowait(item)
        except Full:
            # silently drop
            pass


class GroupMember(ThreadController):
    def __init__(self, subscriber, queue):
        ThreadController.__init__(self, subscriber, None)
        self.queue = queue

    def _target(self):
        if self.setup is not None:
            self.setup.push_context()
        try:
            while self.running:
                if record := self.subscriber.recv(0.05):
                    try:
                        self.queue.put(record, timeout=0.05)
                    except Full:
                        pass
        finally:
            if self.setup is not None:
                self.setup.pop_context()


class SubscriberGroup(SubscriberBase):
    """This is a subscriber which represents a group of subscribers.

    This is helpful if you are writing a server-like application which has
    "slaves". This way a user is easily able to view every log record which
    happened somewhere in the entire system without having to check every
    single slave::

        subscribers = SubscriberGroup(
            [MultiProcessingSubscriber(queue), ZeroMQSubscriber("tcp://127.0.0.1:5000")]
        )
        with target_handler:
            subscribers.dispatch_forever()
    """

    def __init__(self, subscribers=None, queue_limit=10):
        self.members = []
        self.queue = ThreadQueue(queue_limit)
        for subscriber in subscribers or []:
            self.add(subscriber)

    def add(self, subscriber):
        """Adds the given `subscriber` to the group."""
        member = GroupMember(subscriber, self.queue)
        member.start()
        self.members.append(member)

    def recv(self, timeout=None):
        try:
            return self.queue.get(timeout=timeout)
        except Empty:
            return

    def stop(self):
        """Stops the group from internally recieving any more messages, once the
        internal queue is exhausted :meth:`recv` will always return `None`.
        """
        for member in self.members:
            member.stop()
