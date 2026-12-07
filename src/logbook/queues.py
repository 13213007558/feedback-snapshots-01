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

from logbook.base import NOTSET, LogRecord, dispatch_record
from logbook.concurrency import _new_fine_grained_lock, _register_at_fork_reinit_lock
from logbook.handlers import Handler, WrapperHandler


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


class SubscriptionSettings:
    """Declares which channels may be delivered to which handlers.

    A policy maps a :class:`~logbook.Handler` to the channels that may reach
    that handler.  The mapping is checked when a subscriber takes a record
    off its queue, not when the record enters it.  Changing the policy
    therefore affects records that are already queued: a record queued
    before a channel or handler was revoked is dropped when it is dequeued
    under the new policy.

    ``'*'`` grants every channel, and a handler missing from the policy
    receives nothing.  ``retain=True`` marks a handler as an internal
    archive: it receives the original record object so it can keep frame
    and traceback information.  All other handlers receive a copy without
    the interpreter frame and traceback, which is enough for delivery.

    Both delivery and retention are decided when a record is dequeued.  A
    record waiting on the queue is kept open so a handler that is granted
    ``retain`` after the record was queued still receives the original
    object.  Handlers that are granted only delivery receive a copy.

    ::

        policy = SubscriptionSettings()
        policy.allow(archive, "*", retain=True)
        policy.allow(partner, "delivery")

    Settings are kept by reference: a subscriber given a settings object
    sees later changes on its next dequeue.  :class:`SubscriptionPolicy`
    is an alias.  Policies are thread safe; a change is atomic with
    respect to a concurrent delivery decision.
    """

    def __init__(self, rules=None):
        self._lock = _new_fine_grained_lock()
        self._rules = {}
        _register_at_fork_reinit_lock(self._lock)
        if rules is None:
            return
        if isinstance(rules, Mapping):
            for handler, channels in rules.items():
                self.allow(handler, channels)
            return
        for handler, channels, retain in rules:
            self.allow(handler, channels, retain=retain)

    def allow(self, handler, channels, retain=False):
        """Allow the given channels to be delivered to `handler`.

        `channels` is a channel name or an iterable of channel names.
        Use ``'*'`` for every channel.  With `retain` the handler receives
        the original record instead of a copy.
        """
        if isinstance(channels, str):
            channels = (channels,)
        normalized = frozenset(channels)
        if not normalized:
            raise ValueError("channels must contain at least one channel")
        with self._lock:
            self._rules[handler] = (normalized, retain)

    def revoke(self, handler, channels=None):
        """Revoke channels from `handler`.

        Without `channels` the handler is removed from the policy and
        receives nothing.  Otherwise only the given channels are removed;
        if none remain, the handler is removed entirely.  Individual
        channels cannot be revoked from a ``'*'`` grant, because that grant
        covers every channel; replace it with :meth:`allow` instead.
        """
        with self._lock:
            rule = self._rules.get(handler)
            if rule is None:
                return
            if channels is None:
                del self._rules[handler]
                return
            if isinstance(channels, str):
                channels = (channels,)
            channels = frozenset(channels)
            allowed, retain = rule
            if "*" in channels:
                del self._rules[handler]
                return
            if "*" in allowed:
                raise ValueError(
                    "cannot revoke individual channels from a wildcard grant; "
                    "call revoke(handler) to remove the handler or "
                    "allow(handler, channels) to replace the grant"
                )
            remaining = allowed - channels
            if not remaining:
                del self._rules[handler]
            else:
                self._rules[handler] = (remaining, retain)

    def copy(self):
        """Return an independent copy of this policy."""
        rv = type(self)()
        with self._lock:
            rv._rules = dict(self._rules)
        return rv

    def decision(self, handler, record):
        """Return ``(allowed, retain)`` for delivering `record` to
        `handler` under the current policy.

        Both values are read under one lock so a concurrent change cannot
        produce a decision from a mixture of old and new rules.
        """
        channel = record.channel
        with self._lock:
            rule = self._rules.get(handler)
            if rule is None:
                return False, False
            channels, retain = rule
            return "*" in channels or channel in channels, retain

    def allowed_handlers(self, record):
        """Return ``[(handler, retain), ...]`` for the handlers that may
        receive `record`, in the order they were added to the policy.
        """
        return self.route(record)[0]

    def route(self, record):
        """Return ``(allowed, denied)`` for `record`.

        `allowed` is ``[(handler, retain), ...]`` in policy order.  `denied`
        lists the remaining handlers in the policy.  The whole decision is
        taken under one lock.
        """
        with self._lock:
            rules = list(self._rules.items())
        allowed = []
        denied = []
        channel = record.channel
        for handler, (channels, retain) in rules:
            if "*" in channels or channel in channels:
                allowed.append((handler, retain))
            else:
                denied.append(handler)
        return allowed, denied

    def snapshot(self):
        """Return ``{handler: (channels, retain)}`` for inspection."""
        with self._lock:
            return dict(self._rules)


#: An alias for :class:`SubscriptionSettings`, for callers that prefer the
#: policy terminology.
SubscriptionPolicy = SubscriptionSettings


class DispatchResult:
    """The outcome of passing a received record to the subscription policy.

    An instance is available as :attr:`SubscriberBase.last_result` after
    every :meth:`SubscriberBase.dispatch_once` call.  `delivered_to` and
    `retained_by` name the handlers that handled the record.  `denied`
    names handlers in the policy that did not allow the record's channel.
    `dropped` is `True` when no handler was allowed to take the record.

    A record that reaches a ``retain`` handler is delivered even when no
    other handler is allowed, because the internal archive still keeps it.
    `delivered_to` is empty in that case and `retained_by` names the
    archive.

    Records that are already queued are judged with the policy in force
    when they are taken off the queue.  A record can therefore reach the
    partner before a policy change and be withheld afterwards.
    """

    __slots__ = (
        "record",
        "delivered_to",
        "retained_by",
        "denied",
        "status",
    )

    def __init__(
        self,
        record,
        delivered_to=(),
        retained_by=(),
        denied=(),
        status="delivered",
    ):
        self.record = record
        self.delivered_to = list(delivered_to)
        self.retained_by = list(retained_by)
        self.denied = list(denied)
        self.status = status

    @property
    def delivered(self):
        """`True` if at least one handler received the record."""
        return self.status == "delivered"

    @property
    def dropped(self):
        """`True` if the policy allowed no handler to receive the record."""
        return self.status == "dropped"

    def __repr__(self):
        return (
            f"<DispatchResult status={self.status!r} "
            f"delivered_to={self.delivered_to!r} denied={self.denied!r}>"
        )


def _delivery_copy(record):
    """Return a record copy safe for an external handler.

    The copy keeps the channel, message and metadata needed for delivery
    but does not expose the original interpreter frame or traceback.
    """
    data = record.to_dict(json_safe=True)
    for key in ("exc_info", "frame", "calling_frame", "formatted_exception"):
        data.pop(key, None)
    return LogRecord.from_dict(data)


class _PolicyHandler(Handler):
    """A handler that delivers only records its policy allows.

    This is the internal target used by :class:`SubscriberGroup` and
    :class:`MemorySubscriber` to route received records.  It is not pushed
    onto the Logbook stack; it is called directly with the record taken off
    the queue.
    """

    def __init__(self, policy):
        Handler.__init__(self)
        self.policy = policy

    def should_handle(self, record):
        return bool(self.policy.route(record)[0])

    def dispatch(self, record):
        """Route `record` and return a :class:`DispatchResult`."""
        allowed, denied = self.policy.route(record)
        delivered_to = []
        retained_by = []
        try:
            for target, retain in allowed:
                if retain:
                    retained_by.append(target)
                    target.handle(record)
                else:
                    delivered_to.append(target)
                    target.handle(_delivery_copy(record))
        finally:
            if not retained_by:
                record.close()
        status = "delivered" if allowed else "dropped"
        return DispatchResult(record, delivered_to, retained_by, denied, status)

    def handle(self, record):
        return self.dispatch(record).delivered

    def enqueue(self, record):
        """Take ownership of a record that will be queued for delivery.

        The record is kept open until it is dequeued.  The decision, and
        possibly a ``retain`` grant, is made at dequeue time, so the
        original object must still be intact then.
        """
        record.pull_information()
        record.keep_open = True
        return record

    def close(self):
        """Close every handler declared in the policy."""
        for target, _ in self.policy.snapshot().items():
            target.close()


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
    """Baseclass for all subscribers.

    If `policy` is given, :meth:`dispatch_once` routes received records
    through that :class:`SubscriptionSettings` instead of dispatching them
    to the handlers on the Logbook stack.  Only handlers declared in the
    settings receive records, and the decision is made when the record is
    taken off the queue.
    """

    def __init__(self, policy=None):
        self._policy = None
        self.policy = policy
        self._last_result = None

    @property
    def last_result(self):
        """The :class:`DispatchResult` of the most recent dequeued record,
        or `None` before the first dispatch.

        This is how a caller inspects what the actual handlers received,
        as opposed to what the settings say should happen.
        """
        return self._last_result

    @last_result.setter
    def last_result(self, value):
        self._last_result = value

    @property
    def policy(self):
        """The :class:`SubscriptionSettings` used for dequeued records."""
        return self._policy

    @policy.setter
    def policy(self, policy):
        self._policy = policy
        self._policy_handler = _PolicyHandler(policy) if policy is not None else None

    def recv(self, timeout=None):
        """Receives a single record from the socket.  Timeout of 0 means
        nonblocking, `None` means blocking and otherwise it's a timeout in
        seconds after which the function just returns with `None`.

        Subclasses have to override this.
        """
        raise NotImplementedError()

    def dispatch_once(self, timeout=None):
        """Receives one record and dispatches it.  Returns `True` if a
        record was taken off the queue (even if the policy dropped it) or
        `False` if it timed out.

        With a policy, :attr:`last_result` records which handlers received
        the record and which were denied.  Without one, the record is
        passed to the handlers on the Logbook stack.
        """
        rv = self.recv(timeout)
        if rv is None:
            return False
        handler = getattr(self, "_policy_handler", None)
        if handler is None:
            dispatch_record(rv)
        else:
            self.last_result = handler.dispatch(rv)
        return True

    def set_policy(self, policy):
        """Replace the subscription policy used for future dequeued records.

        Records already on the queue are judged by the new policy when they
        are taken off it.
        """
        self.policy = policy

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


class MemorySubscriber(SubscriberBase):
    """An in-memory subscriber useful for demonstrations and tests.

    Records are put on a :class:`queue.Queue` and taken off again by
    :meth:`recv` or :meth:`dispatch_once`.  Pair it with a
    :class:`MemoryHandler` to deliver local records, or call :meth:`put`
    directly with a :class:`~logbook.LogRecord`::

        subscriber = MemorySubscriber(policy)
        handler = MemoryHandler(subscriber)

    Because the queue outlives a policy change, the policy is applied
    when a record is dequeued, not when it is put on the queue.
    """

    def __init__(self, policy=None, queue=None):
        SubscriberBase.__init__(self, policy)
        self.queue = queue if queue is not None else ThreadQueue()

    def put(self, record):
        """Put a record on the in-memory queue."""
        self.queue.put(record)

    def recv(self, timeout=None):
        try:
            if timeout is None:
                return self.queue.get()
            return self.queue.get(timeout=timeout)
        except Empty:
            return None

    @property
    def pending(self):
        """The number of records still waiting on the queue."""
        return self.queue.qsize()


class MemoryHandler(Handler):
    """A handler that puts records on a :class:`MemorySubscriber`.

    This is the publishing counterpart of :class:`MemorySubscriber` and
    makes it possible to demonstrate queue delivery in one process.
    """

    def __init__(self, subscriber, level=NOTSET, filter=None, bubble=False):
        Handler.__init__(self, level, filter, bubble)
        self.subscriber = subscriber

    def emit(self, record):
        handler = getattr(self.subscriber, "_policy_handler", None)
        if handler is not None:
            record = handler.enqueue(record)
        else:
            record.pull_information()
        self.subscriber.put(record)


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

    def __init__(self, uri=None, queue="logging", policy=None):
        SubscriberBase.__init__(self, policy)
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

    def __init__(self, uri=None, context=None, multi=False, policy=None):
        SubscriberBase.__init__(self, policy)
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

    """

    def __init__(self, queue, level=NOTSET, filter=None, bubble=False):
        Handler.__init__(self, level, filter, bubble)
        self.queue = queue
        _fix_261_mplog()

    def emit(self, record):
        self.queue.put_nowait(record.to_dict(json_safe=True))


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

    def __init__(self, queue=None, policy=None):
        SubscriberBase.__init__(self, policy)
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

    def __init__(self, channel, policy=None):
        SubscriberBase.__init__(self, policy)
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

    def __init__(self, subscribers=None, queue_limit=10, policy=None):
        SubscriberBase.__init__(self, policy)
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
