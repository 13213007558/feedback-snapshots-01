import json
import os
import sys
import threading
import time
from queue import Full, Queue

import pytest

import logbook

from .fork_locks import fork, fork_while_held
from .utils import LETTERS, missing, require_module, unused_tcp_address

REDIS_HOST = os.environ.get("LOGBOOK_REDIS_HOST")
REDIS_PORT = int(os.environ.get("LOGBOOK_REDIS_PORT", "6379"))
RABBITMQ_URL = os.environ.get("LOGBOOK_RABBITMQ_URL")

# The Redis and RabbitMQ tests write to the server, so they only run when asked.
requires_redis_server = pytest.mark.skipif(
    not REDIS_HOST, reason="Needs a Redis server at LOGBOOK_REDIS_HOST."
)


@require_module("zmq")
def test_zeromq_handler(logger, handlers, subscriber):
    tests = [
        "Logging something",
        "Something with umlauts äöü",
        "Something else for good measure",
    ]
    for test in tests:
        for handler in handlers:
            with handler:
                logger.warning(test)
                record = subscriber.recv()
                assert record.message == test
                assert record.channel == logger.name


@require_module("zmq")
def test_zeromq_background_thread(logger, handlers, subscriber):
    test_handler = logbook.TestHandler()
    controller = subscriber.dispatch_in_background(test_handler)

    for handler in handlers:
        with handler:
            logger.warning("This is a warning")
            logger.error("This is an error")

    # stop the controller.  This will also stop the loop and join the
    # background process.  Before that we give it a fraction of a second
    # to get all results
    time.sleep(0.5)
    controller.stop()

    assert test_handler.has_warning("This is a warning")
    assert test_handler.has_error("This is an error")


@require_module("zmq")
def test_zeromq_subscriber_recv_nonblocking(logger, handlers, subscriber):
    for handler in handlers:
        with handler:
            logger.warning("Logging something")
    assert subscriber.socket.poll(1000)
    assert subscriber.recv(0).message == "Logging something"


@require_module("zmq")
def test_zeromq_subscriber_recv_nonblocking_empty(subscriber):
    assert subscriber.recv(0) is None


@missing("zmq")
def test_missing_zeromq():
    from logbook.queues import ZeroMQHandler, ZeroMQSubscriber

    with pytest.raises(RuntimeError):
        ZeroMQHandler("tcp://127.0.0.1:42000")
    with pytest.raises(RuntimeError):
        ZeroMQSubscriber("tcp://127.0.0.1:42000")


class MultiProcessingHandlerSendBack:
    def __init__(self, queue):
        self.queue = queue

    def __call__(self):
        from logbook.queues import MultiProcessingHandler

        handler = MultiProcessingHandler(self.queue)
        handler.push_thread()
        try:
            logbook.warning("Hello World")
        finally:
            handler.pop_thread()


@require_module("multiprocessing")
def test_multi_processing_handler():
    if os.getenv("APPVEYOR") == "True":
        pytest.skip("Test hangs on AppVeyor CI")
    from multiprocessing import Process, Queue

    from logbook.queues import MultiProcessingSubscriber

    queue = Queue(-1)
    test_handler = logbook.TestHandler()
    subscriber = MultiProcessingSubscriber(queue)

    p = Process(target=MultiProcessingHandlerSendBack(queue))
    p.start()
    p.join()

    with test_handler:
        subscriber.dispatch_once()
        assert test_handler.has_warning("Hello World")


class BatchTestHandler(logbook.TestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.batches = []

    def emit(self, record):
        super().emit(record)
        self.batches.append([record])

    def emit_batch(self, records, reason):
        for record in records:
            super().emit(record)
        self.batches.append(records)


def test_threaded_wrapper_handler(logger):
    from logbook.queues import ThreadedWrapperHandler

    test_handler = BatchTestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        logger.warning("Just testing")
        logger.error("More testing")

    # give it some time to sync up
    handler.close()

    assert not handler.controller.running
    assert len(test_handler.records) == 2
    assert len(test_handler.batches) == 2
    assert all(len(records) == 1 for records in test_handler.batches)
    assert test_handler.has_warning("Just testing")
    assert test_handler.has_error("More testing")


def test_threaded_wrapper_handler_emit():
    from logbook.queues import ThreadedWrapperHandler

    test_handler = BatchTestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        lr = logbook.LogRecord("Test Logger", logbook.WARNING, "Just testing")
        test_handler.emit(lr)
        lr = logbook.LogRecord("Test Logger", logbook.ERROR, "More testing")
        test_handler.emit(lr)

    # give it some time to sync up
    handler.close()

    assert not handler.controller.running
    assert len(test_handler.records) == 2
    assert len(test_handler.batches) == 2
    assert all(len(records) == 1 for records in test_handler.batches)
    assert test_handler.has_warning("Just testing")
    assert test_handler.has_error("More testing")


def test_threaded_wrapper_handler_emit_batched():
    from logbook.queues import ThreadedWrapperHandler

    test_handler = BatchTestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        test_handler.emit_batch(
            [
                logbook.LogRecord("Test Logger", logbook.WARNING, "Just testing"),
                logbook.LogRecord("Test Logger", logbook.ERROR, "More testing"),
            ],
            "group",
        )

    # give it some time to sync up
    handler.close()

    assert not handler.controller.running
    assert len(test_handler.records) == 2
    assert len(test_handler.batches) == 1
    (records,) = test_handler.batches
    assert len(records) == 2
    assert test_handler.has_warning("Just testing")
    assert test_handler.has_error("More testing")


def test_threaded_wrapper_handler_start_twice():
    from logbook.queues import ThreadedWrapperHandler

    handler = ThreadedWrapperHandler(logbook.TestHandler())
    with pytest.raises(RuntimeError):
        handler.controller.start()
    handler.close()


def test_threaded_wrapper_handler_escalation(logger):
    from logbook.queues import ThreadedWrapperHandler

    test_handler = logbook.TestHandler()
    handler = logbook.FingersCrossedHandler(ThreadedWrapperHandler(test_handler))
    with handler:
        logger.warning("Just testing")
        logger.error("More testing")

    handler.close()

    assert test_handler.has_warning("Just testing")
    assert test_handler.has_error("More testing")


def test_threaded_wrapper_handler_error(logger, capsys):
    from logbook.queues import ThreadedWrapperHandler

    class FailingTestHandler(logbook.TestHandler):
        def emit(self, record):
            if record.msg == "Failing":
                raise ValueError("emit failed")
            super().emit(record)

        def emit_batch(self, records, reason):
            if not records:
                raise ValueError("empty batch")
            super().emit_batch(records, reason)

    test_handler = FailingTestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        logger.warning("Failing")
        handler.emit_batch(
            [logbook.LogRecord("Test Logger", logbook.WARNING, "Failing")], "group"
        )
        handler.emit_batch([], "group")
        logger.error("More testing")

    handler.close()

    assert test_handler.has_error("More testing")
    err = capsys.readouterr().err
    assert err.count("ValueError: emit failed") == 2
    assert err.count("Logged from file") == 2


def test_threaded_wrapper_handler_delayed_error(logger, capsys):
    """The handler fails after the logging call has returned, so the error
    report must still name the logging call's file and line.
    """
    from logbook.queues import ThreadedWrapperHandler

    release = threading.Event()

    class SlowFailingTestHandler(logbook.TestHandler):
        def emit(self, record):
            assert release.wait(5)
            raise ValueError("emit failed")

    with ThreadedWrapperHandler(SlowFailingTestHandler()) as handler:
        lineno = sys._getframe().f_lineno + 1
        logger.warning("Failing")
        release.set()

    handler.close()

    err = capsys.readouterr().err
    assert f"Logged from file {__file__}, line {lineno}\n" in err


def test_threaded_wrapper_handler_pulls_information(logger):
    """The handler runs after the logging call has closed the record, which
    clears its exception and frame.
    """
    from logbook.queues import ThreadedWrapperHandler

    release = threading.Event()
    thread_names = []

    class BlockingTestHandler(logbook.TestHandler):
        def emit(self, record):
            assert release.wait(5)
            thread_names.append(record.thread_name)
            super().emit(record)

    test_handler = BlockingTestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        try:
            raise ValueError("threaded exception")
        except ValueError:
            logger.exception("Failed")
        release.set()

    handler.close()

    [record] = test_handler.records
    assert "ValueError: threaded exception" in record.formatted_exception
    assert record.func_name == "test_threaded_wrapper_handler_pulls_information"
    assert thread_names == [threading.current_thread().name]


def test_threaded_wrapper_handler_emit_batch_pulls_information():
    from logbook.queues import ThreadedWrapperHandler

    record = logbook.LogRecord("Test Logger", logbook.ERROR, "Failed", exc_info=True)
    try:
        raise ValueError("batched exception")
    except ValueError:
        record.heavy_init()

    test_handler = logbook.TestHandler()
    with ThreadedWrapperHandler(test_handler) as handler:
        handler.emit_batch([record], "group")
        record.close()

    handler.close()

    [record] = test_handler.records
    assert "ValueError: batched exception" in record.formatted_exception


def release_when_close_waits(monkeypatch, handler, release):
    queue_put = handler.queue.put

    def put(item, block=True, timeout=None):
        if block:
            release.set()
        return queue_put(item, block, timeout)

    monkeypatch.setattr(handler.queue, "put", put)


def test_threaded_wrapper_handler_close_full_queue(logger, monkeypatch):
    from logbook.queues import ThreadedWrapperHandler

    started = threading.Event()
    release = threading.Event()

    class BlockingTestHandler(logbook.TestHandler):
        def emit(self, record):
            started.set()
            assert release.wait(5)
            super().emit(record)

    test_handler = BlockingTestHandler()
    with ThreadedWrapperHandler(test_handler, maxsize=1) as handler:
        logger.warning("Just testing")
        assert started.wait(5)
        logger.error("More testing")

    release_when_close_waits(monkeypatch, handler, release)
    handler.close()

    assert test_handler.has_warning("Just testing")
    assert test_handler.has_error("More testing")


def test_threaded_wrapper_handler_close_dead_worker(logger, monkeypatch):
    from logbook.queues import ThreadedWrapperHandler

    started = threading.Event()
    release = threading.Event()

    class SlowFailingTestHandler(logbook.TestHandler):
        def emit(self, record):
            started.set()
            assert release.wait(5)
            raise ValueError("emit failed")

    errors = []
    monkeypatch.setattr(threading, "excepthook", errors.append)
    with logbook.Flags(errors="raise").applicationbound():
        with ThreadedWrapperHandler(SlowFailingTestHandler(), maxsize=1) as handler:
            logger.warning("Just testing")
            assert started.wait(5)
            logger.error("More testing")

        release_when_close_waits(monkeypatch, handler, release)
        closer = threading.Thread(target=handler.close, daemon=True)
        closer.start()
        closer.join(5)
    assert not closer.is_alive()
    handler.close()
    assert [error.exc_type for error in errors] == [ValueError]


def test_threaded_wrapper_handler_close_from_worker(logger):
    from logbook.queues import ThreadedWrapperHandler

    started = threading.Event()
    queued = threading.Event()
    errors = []

    class ClosingTestHandler(logbook.TestHandler):
        def emit(self, record):
            if record.msg == "Close":
                started.set()
                assert queued.wait(5)
                try:
                    handler.close()
                except RuntimeError as e:
                    errors.append(e)
            super().emit(record)

    test_handler = ClosingTestHandler()
    with ThreadedWrapperHandler(test_handler, maxsize=1) as handler:
        logger.warning("Close")
        assert started.wait(5)
        logger.error("More testing")
        queued.set()

    closer = threading.Thread(target=handler.close, daemon=True)
    closer.start()
    closer.join(5)
    assert not closer.is_alive()
    assert len(errors) == 1
    assert test_handler.has_error("More testing")


class InstrumentedTargetHandler(logbook.TestHandler):
    """A target that records batch order and reasons, the handle_error
    arguments, and the ordering of target.close relative to the worker.

    When a gate is supplied, emit_batch parks the worker after the item was
    dequeued but before the batch is recorded or sent, so the test controls
    when "actual sending" happens without guessing thread progress.
    """

    def __init__(self, gate=None, fail_message=None):
        super().__init__()
        self.gate = gate
        self.fail_message = fail_message
        self.batches = []
        self.error_calls = []
        self.close_threads = []
        self.delivered = threading.Event()

    def emit_batch(self, records, reason):
        if self.gate is not None:
            worker_parked, consume = self.gate
            worker_parked.set()
            assert consume.wait(5)
        self.batches.append((reason, [record.message for record in records]))
        if self.fail_message is not None and self.fail_message in (
            record.message for record in records
        ):
            raise ValueError("target delivery failed")
        for record in records:
            super().emit(record)
        self.delivered.set()

    def handle_error(self, record, exc_info):
        self.error_calls.append((record, exc_info[:2]))

    def close(self):
        self.close_threads.append(threading.current_thread())
        super().close()


def track_dropped_items(monkeypatch, handler, dropped):
    """Record every item the wrapper has to discard because the queue is full."""
    original_put_nowait = handler.queue.put_nowait

    def tracking_put_nowait(item):
        try:
            original_put_nowait(item)
        except Full:
            dropped.append(item)
            raise

    monkeypatch.setattr(handler.queue, "put_nowait", tracking_put_nowait)


def signal_when_close_waits(monkeypatch, handler, close_waiting):
    """Signal when controller.stop() is blocked retrying the stop command
    against a queue that is still full."""
    from logbook.queues import TWHThreadController

    original_put = handler.queue.put

    def signalling_put(item, block=True, timeout=None):
        if block and item[0] is TWHThreadController.Command.stop:
            close_waiting.set()
        return original_put(item, block, timeout)

    monkeypatch.setattr(handler.queue, "put", signalling_put)


def resetting_fingers_crossed(target):
    """A FingersCrossedHandler that re-arms after each escalation so each
    trigger record starts a fresh batch with the "escalation" reason.
    """
    return logbook.FingersCrossedHandler(target, reset=True)


def test_fingers_crossed_threaded_wrapper_full_queue_and_failure(logger, monkeypatch):
    """Walk every state the on-call rotation has to distinguish, from a real
    FingersCrossed trigger through to the background target:

    * the first escalation batch is dequeued and in flight, but its actual
      send has not started yet,
    * the second escalation batch is accepted into the bounded queue but not
      yet sent,
    * the third escalation batch is discarded by the capacity limit,
    * the target fails once actual sending starts, routed through
      handle_error with the triggering record,
    * a further alert during shutdown is also capacity-dropped,
    * the worker thread exits before the target handler is closed.
    """
    from logbook.queues import TWHThreadController, ThreadedWrapperHandler

    worker_parked = threading.Event()
    consume = threading.Event()
    close_waiting = threading.Event()
    dropped = []

    target = InstrumentedTargetHandler(
        gate=(worker_parked, consume), fail_message="trigger one"
    )
    wrapper = ThreadedWrapperHandler(target, maxsize=1)
    track_dropped_items(monkeypatch, wrapper, dropped)
    signal_when_close_waits(monkeypatch, wrapper, close_waiting)

    fingers_crossed = resetting_fingers_crossed(wrapper)
    worker_thread = wrapper.controller._thread
    fingers_crossed.push_context()
    try:
        # The warning is buffered; the error triggers the first escalation
        # batch. The worker dequeues it and parks before the actual send.
        logger.warning("lead one")
        logger.error("trigger one")
        assert worker_parked.wait(5)
        assert target.batches == []
        assert not target.delivered.is_set()
        assert not fingers_crossed.triggered
        assert wrapper.queue.empty()

        # While the worker is parked, the second escalation batch occupies the
        # one free slot: accepted and queued, but not sent yet.
        logger.warning("lead two")
        logger.error("trigger two")
        assert wrapper.queue.qsize() == 1
        assert target.batches == []
        assert dropped == []

        # The third escalation batch finds the queue still full and is dropped.
        logger.warning("lead three")
        logger.error("trigger three")
        assert len(dropped) == 1
        assert dropped[0][0] is TWHThreadController.Command.emit_batch
        assert dropped[0][2] == "escalation"
        assert [record.message for record in dropped[0][1]] == [
            "lead three",
            "trigger three",
        ]
        assert wrapper.queue.qsize() == 1

        # close() cannot enqueue its stop command while the queue is full, so
        # interleave it with a further alert. FingersCrossed rolls it over into
        # a single-record escalation batch, which is dropped as well.
        closer = threading.Thread(target=fingers_crossed.close, daemon=True)
        closer.start()
        assert close_waiting.wait(5)
        assert closer.is_alive()
        logger.error("shutdown alert")
        assert len(dropped) == 2
        assert dropped[1][0] is TWHThreadController.Command.emit_batch
        assert dropped[1][2] == "escalation"
        assert [record.message for record in dropped[1][1]] == ["shutdown alert"]

        # Releasing the worker starts the actual sends; the first one fails.
        consume.set()
        closer.join(5)
    finally:
        fingers_crossed.pop_context()
    assert not closer.is_alive()

    # Both queued batches reached the target, in order with the escalation
    # reason. The first send raised, so only the second batch's records land.
    assert target.batches == [
        ("escalation", ["lead one", "trigger one"]),
        ("escalation", ["lead two", "trigger two"]),
    ]
    assert [record.message for record in target.records] == [
        "lead two",
        "trigger two",
    ]
    assert len(target.error_calls) == 1
    error_record, (error_type, error_value) = target.error_calls[0]
    assert error_record.message == "trigger one"
    assert error_type is ValueError
    assert str(error_value) == "target delivery failed"

    assert not wrapper.controller.running
    assert not worker_thread.is_alive()
    assert target.close_threads == [closer]
    assert wrapper.queue.empty()


def test_fingers_crossed_threaded_wrapper_delivers_after_queue_frees(
    logger, monkeypatch
):
    """Control case: a batch dropped against a full queue is not retried, but
    once the worker drains the queue a later escalation batch is really
    delivered, with ordered records, the escalation reason, no handle_error
    call, and an orderly worker-exit-before-target-close shutdown.
    """
    from logbook.queues import TWHThreadController, ThreadedWrapperHandler

    worker_parked = threading.Event()
    consume = threading.Event()
    dropped = []

    target = InstrumentedTargetHandler(gate=(worker_parked, consume))
    wrapper = ThreadedWrapperHandler(target, maxsize=1)
    track_dropped_items(monkeypatch, wrapper, dropped)

    fingers_crossed = resetting_fingers_crossed(wrapper)
    worker_thread = wrapper.controller._thread
    fingers_crossed.push_context()
    try:
        logger.warning("lead one")
        logger.error("trigger one")
        assert worker_parked.wait(5)
        assert wrapper.queue.empty()

        # Batch two queues into the free slot; batch three is dropped.
        logger.warning("lead two")
        logger.error("trigger two")
        assert wrapper.queue.qsize() == 1
        logger.warning("lead three")
        logger.error("trigger three")
        assert len(dropped) == 1
        assert dropped[0][0] is TWHThreadController.Command.emit_batch
        assert dropped[0][2] == "escalation"
        assert [record.message for record in dropped[0][1]] == [
            "lead three",
            "trigger three",
        ]

        # Releasing the gate drains the queue: batches one and two are sent.
        consume.set()
        assert target.delivered.wait(5)
        assert target.batches == [
            ("escalation", ["lead one", "trigger one"]),
            ("escalation", ["lead two", "trigger two"]),
        ]
        assert [record.message for record in target.records] == [
            "lead one",
            "trigger one",
            "lead two",
            "trigger two",
        ]
        assert wrapper.queue.empty()

        # The queue has drained, so the next escalation batch is delivered.
        target.delivered.clear()
        logger.warning("lead four")
        logger.error("trigger four")
        assert target.delivered.wait(5)
        assert len(dropped) == 1
    finally:
        fingers_crossed.pop_context()

    fingers_crossed.close()

    assert target.batches == [
        ("escalation", ["lead one", "trigger one"]),
        ("escalation", ["lead two", "trigger two"]),
        ("escalation", ["lead four", "trigger four"]),
    ]
    assert [record.message for record in target.records] == [
        "lead one",
        "trigger one",
        "lead two",
        "trigger two",
        "lead four",
        "trigger four",
    ]
    assert target.error_calls == []
    assert not wrapper.controller.running
    assert not worker_thread.is_alive()
    assert target.close_threads == [threading.current_thread()]


@require_module("execnet")
def test_execnet_handler():
    def run_on_remote(channel):
        import logbook
        from logbook.queues import ExecnetChannelHandler

        handler = ExecnetChannelHandler(channel)
        log = logbook.Logger("Execnet")
        handler.push_application()
        log.info("Execnet works")

    import execnet

    gw = execnet.makegateway()
    channel = gw.remote_exec(run_on_remote)
    from logbook.queues import ExecnetChannelSubscriber

    subscriber = ExecnetChannelSubscriber(channel)
    record = subscriber.recv()
    assert record.msg == "Execnet works"
    gw.exit()


class SubscriberGroupSendBack:
    def __init__(self, message, queue):
        self.message = message
        self.queue = queue

    def __call__(self):
        from logbook.queues import MultiProcessingHandler

        with MultiProcessingHandler(self.queue):
            logbook.warning(self.message)


@require_module("multiprocessing")
def test_subscriber_group():
    if os.getenv("APPVEYOR") == "True":
        pytest.skip("Test hangs on AppVeyor CI")
    from multiprocessing import Process, Queue

    from logbook.queues import MultiProcessingSubscriber, SubscriberGroup

    a_queue = Queue(-1)
    b_queue = Queue(-1)
    subscriber = SubscriberGroup(
        [MultiProcessingSubscriber(a_queue), MultiProcessingSubscriber(b_queue)]
    )

    for _ in range(10):
        p1 = Process(target=SubscriberGroupSendBack("foo", a_queue))
        p2 = Process(target=SubscriberGroupSendBack("bar", b_queue))
        p1.start()
        p2.start()
        p1.join()
        p2.join()
        messages = [subscriber.recv().message for i in (1, 2)]
        assert sorted(messages) == ["bar", "foo"]


def test_thread_controller_start_twice():
    from logbook.queues import SubscriberGroup

    controller = SubscriberGroup().dispatch_in_background()
    with pytest.raises(RuntimeError):
        controller.start()
    controller.stop()


def test_thread_controller_restart_after_interrupted_stop(monkeypatch):
    from logbook.queues import SubscriberGroup

    def interrupted_join():
        raise KeyboardInterrupt

    controller = SubscriberGroup().dispatch_in_background()
    with monkeypatch.context() as m:
        m.setattr(controller._thread, "join", interrupted_join)
        with pytest.raises(KeyboardInterrupt):
            controller.stop()
    controller.stop()
    controller.start()
    controller.stop()


def test_subscriber_group_stops_while_idle():
    from logbook.queues import MultiProcessingSubscriber, SubscriberGroup

    group = SubscriberGroup([MultiProcessingSubscriber()])
    stopper = threading.Thread(target=group.stop, daemon=True)
    stopper.start()
    stopper.join(2)
    assert not stopper.is_alive()


def test_message_queue_subscriber_recv_timeout():
    from logbook.queues import MessageQueueSubscriber

    subscriber = object.__new__(MessageQueueSubscriber)
    subscriber.queue = Queue()
    assert subscriber.recv(0.01) is None


@require_module("kombu")
@pytest.mark.skipif(
    not RABBITMQ_URL, reason="Needs a RabbitMQ broker at LOGBOOK_RABBITMQ_URL."
)
def test_message_queue_default_broker_rabbitmq(logger, monkeypatch):
    """Without a URI, the handler and subscriber leave the broker to kombu's
    default. The test checks that and connects them to LOGBOOK_RABBITMQ_URL.
    """
    import kombu

    from logbook.queues import MessageQueueHandler, MessageQueueSubscriber

    uris = []
    connection = kombu.Connection

    def default_broker(uri):
        uris.append(uri)
        return connection(RABBITMQ_URL)

    monkeypatch.setattr(kombu, "Connection", default_broker)
    subscriber = MessageQueueSubscriber()
    handler = MessageQueueHandler()
    try:
        with handler:
            logger.warning("Hello")
        record = subscriber.recv(5)
    finally:
        handler.close()
        subscriber.close()
    assert uris == [None, None]
    assert record.message == "Hello"


@require_module("redis")
@requires_redis_server
def test_redis_handler():
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}"
    FIELDS = ["message", "host"]
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    redis_handler = RedisHandler(
        REDIS_HOST, REDIS_PORT, key=KEY, level=logbook.INFO, bubble=True
    )
    # We don't want output for the tests, so we can wrap everything in a
    # NullHandler
    null_handler = logbook.NullHandler()

    # Check default values
    with null_handler.applicationbound():
        with redis_handler:
            logbook.info(LETTERS)

    key, message = r.blpop(KEY)
    # Are all the fields in the record?
    for field in FIELDS:
        assert message.find(field)
    assert key == KEY
    assert message.find(LETTERS)
    assert json.loads(message)["channel"] == "Generic"

    # Change the key of the handler and check on redis
    KEY = f"test_another_key-{os.getpid()}"
    redis_handler.key = KEY

    with null_handler.applicationbound():
        with redis_handler:
            logbook.info(LETTERS)

    key, message = r.blpop(KEY)
    assert key == KEY

    # Check that extra fields are added if specified when creating the handler
    FIELDS.append("type")
    extra_fields = {"type": "test"}
    del redis_handler
    redis_handler = RedisHandler(
        REDIS_HOST,
        REDIS_PORT,
        key=KEY,
        level=logbook.INFO,
        extra_fields=extra_fields,
        bubble=True,
    )

    with null_handler.applicationbound():
        with redis_handler:
            logbook.info(LETTERS)

    key, message = r.blpop(KEY)
    for field in FIELDS:
        assert message.find(field)
    assert message.find("test")

    # And finally, check that fields are correctly added if appended to the
    # log message
    FIELDS.append("more_info")
    with null_handler.applicationbound():
        with redis_handler:
            logbook.info(LETTERS, more_info="This works")

    key, message = r.blpop(KEY)
    for field in FIELDS:
        assert message.find(field)
    assert message.find("This works")


@require_module("redis")
@requires_redis_server
def test_redis_handler_lpush():
    """
    Test if lpush stores messages in the right order
    new items should be first on list
    """
    import redis

    from logbook.queues import RedisHandler

    null_handler = logbook.NullHandler()

    KEY = "lpushed-"
    redis_handler = RedisHandler(
        REDIS_HOST,
        REDIS_PORT,
        key=KEY,
        push_method="lpush",
        level=logbook.INFO,
        bubble=True,
    )

    with null_handler.applicationbound():
        with redis_handler:
            logbook.info("old item")
            logbook.info("new item")

    time.sleep(1.5)

    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    logs = r.lrange(KEY, 0, -1)
    assert logs
    assert "new item" in logs[0]
    r.delete(KEY)


@require_module("redis")
@requires_redis_server
def test_redis_handler_rpush():
    """
    Test if rpush stores messages in the right order
    old items should be first on list
    """
    import redis

    from logbook.queues import RedisHandler

    null_handler = logbook.NullHandler()

    KEY = "rpushed-" + str(os.getpid())
    redis_handler = RedisHandler(
        REDIS_HOST,
        REDIS_PORT,
        key=KEY,
        push_method="rpush",
        level=logbook.INFO,
        bubble=True,
    )

    with null_handler.applicationbound():
        with redis_handler:
            logbook.info("old item")
            logbook.info("new item")

    time.sleep(1.5)

    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    logs = r.lrange(KEY, 0, -1)
    assert logs
    assert "old item" in logs[0]
    r.delete(KEY)


def redis_record(message):
    record = logbook.LogRecord("redis", logbook.INFO, message)
    record.heavy_init()
    return record


def redis_messages(r, key):
    return [json.loads(value)["message"] for value in r.lrange(key, 0, -1)]


def wait_for_redis_messages(r, key, messages):
    deadline = time.monotonic() + 2
    while redis_messages(r, key) != messages and time.monotonic() < deadline:
        time.sleep(0.01)
    assert redis_messages(r, key) == messages


@require_module("redis")
@requires_redis_server
def test_redis_handler_flushes_without_blocking_emit(monkeypatch):
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}-flush"
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    r.delete(KEY)
    handler = RedisHandler(
        REDIS_HOST, REDIS_PORT, key=KEY, flush_threshold=1, flush_time=60
    )
    entered = threading.Event()
    release = threading.Event()
    rpush = handler.redis.rpush

    def blocking_rpush(*args):
        entered.set()
        assert release.wait(2)
        return rpush(*args)

    monkeypatch.setattr(handler.redis, "rpush", blocking_rpush)
    handler.emit(redis_record("a"))
    assert entered.wait(2)
    handler.emit(redis_record("b"))
    closer = threading.Thread(target=handler.close)
    closer.start()
    closer.join(0.1)
    assert closer.is_alive()
    release.set()
    closer.join(2)
    assert redis_messages(r, KEY) == ["a", "b"]
    assert not handler._flushing_t.is_alive()
    r.delete(KEY)


@require_module("redis")
@requires_redis_server
def test_redis_handler_retries_failed_flush(monkeypatch, capsys):
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}-retry"
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    r.delete(KEY)
    handler = RedisHandler(REDIS_HOST, REDIS_PORT, key=KEY, flush_time=0.01)
    failures = 2
    entered = threading.Event()
    release = threading.Event()
    rpush = handler.redis.rpush

    def failing_rpush(*args):
        nonlocal failures
        if failures:
            failures -= 1
            if not failures:
                entered.set()
                assert release.wait(2)
            raise redis.ConnectionError("Redis is down")
        return rpush(*args)

    monkeypatch.setattr(handler.redis, "rpush", failing_rpush)
    handler.emit(redis_record("a"))
    assert entered.wait(2)
    assert capsys.readouterr().err == ""
    handler.emit_batch([redis_record("b"), redis_record("c")], "group")
    err = capsys.readouterr().err
    assert err.count("ConnectionError: Redis is down") == 1
    assert f"Logged from file {os.path.abspath(__file__)}, line " in err
    release.set()
    wait_for_redis_messages(r, KEY, ["a", "b", "c"])
    handler.handle(redis_record("d"))
    assert capsys.readouterr().err == ""
    wait_for_redis_messages(r, KEY, ["a", "b", "c", "d"])
    failures = 1
    handler.emit(redis_record("e"))
    wait_for_redis_messages(r, KEY, ["a", "b", "c", "d", "e"])
    with logbook.Flags(errors="raise"), pytest.raises(redis.ConnectionError):
        handler.handle(redis_record("f"))
    handler.close()
    assert redis_messages(r, KEY) == ["a", "b", "c", "d", "e", "f"]
    assert capsys.readouterr().err == ""
    r.delete(KEY)


@require_module("redis")
@requires_redis_server
def test_redis_handler_pushes_directly_when_not_buffering():
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}-direct"
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    r.delete(KEY)
    handler = RedisHandler(REDIS_HOST, REDIS_PORT, key=KEY, flush_time=60)
    handler.emit(redis_record("a"))
    handler.disable_buffering()
    handler.emit(redis_record("b"))
    assert redis_messages(r, KEY) == ["a", "b"]
    handler.close()

    handler = RedisHandler(REDIS_HOST, REDIS_PORT, key=KEY, flush_time=60)
    handler.close()
    handler.emit(redis_record("c"))
    assert redis_messages(r, KEY) == ["a", "b", "c"]
    r.delete(KEY)


@require_module("redis")
@requires_redis_server
@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
@pytest.mark.filterwarnings("ignore:This process:DeprecationWarning")
def test_redis_handler_pushes_from_forked_child():
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}-fork"
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    r.delete(KEY)
    handler = RedisHandler(
        REDIS_HOST, REDIS_PORT, key=KEY, flush_threshold=1, flush_time=60
    )

    def child():
        handler.emit(redis_record("a"))
        wait_for_redis_messages(r, KEY, ["a"])

    fork(child)
    handler.close()
    r.delete(KEY)


@require_module("redis")
@requires_redis_server
@pytest.mark.skipif(not hasattr(os, "fork"), reason="requires os.fork")
@pytest.mark.filterwarnings("ignore:This process:DeprecationWarning")
def test_redis_handler_lock_held_by_another_thread_at_fork():
    import redis

    from logbook.queues import RedisHandler

    KEY = f"redis-{os.getpid()}-fork-lock"
    r = redis.Redis(REDIS_HOST, REDIS_PORT, decode_responses=True)
    r.delete(KEY)
    handler = RedisHandler(
        REDIS_HOST, REDIS_PORT, key=KEY, flush_threshold=1, flush_time=60
    )

    def child():
        handler.emit(redis_record("a"))
        wait_for_redis_messages(r, KEY, ["a"])

    fork_while_held(handler.lock, child)
    handler.close()
    r.delete(KEY)


@pytest.fixture
def handlers(handlers_subscriber):
    return handlers_subscriber[0]


@pytest.fixture
def subscriber(handlers_subscriber):
    return handlers_subscriber[1]


@pytest.fixture
def handlers_subscriber(multi):
    from logbook.queues import ZeroMQHandler, ZeroMQSubscriber

    host, unused_port = unused_tcp_address()

    # Retrieve the ZeroMQ handler and subscriber
    uri = "tcp://%s:%d" % (host, unused_port)  # noqa: UP031
    if multi:
        handlers = [ZeroMQHandler(uri, multi=True) for _ in range(3)]
    else:
        handlers = [ZeroMQHandler(uri)]
    subscriber = ZeroMQSubscriber(uri, multi=multi)
    # Enough time to start
    time.sleep(0.1)
    return handlers, subscriber


@pytest.fixture(params=[True, False], ids=["multi", "nomulti"])
def multi(request):
    return request.param
