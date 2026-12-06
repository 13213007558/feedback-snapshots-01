"""Restricted public/internal handoff over the local multiprocessing queue.

These tests exercise the supported restricted handoff::

* two producers enqueue concurrently with same-named nested task fields;
* one producer mutates its nested metadata *after* enqueue returns;
* the public subscriber consumes the frozen approved snapshot first and the
  internal subscriber consumes the full representation afterwards;
* the rebuilt ``LogRecord`` instances and the actual formatted output are
  cross-checked through the same-named nested fields;
* the restriction covers the representation actually put on the queue and
  cannot be bypassed by a consumer-side processor or by the record's lazy
  attributes.
"""

import json
import pickle
import threading
import traceback
from multiprocessing import Queue

import logbook
from logbook.handlers import StringFormatter
from logbook.queues import (
    DEFAULT_PUBLIC_HANDOFF_FIELDS,
    InternalMultiProcessingSubscriber,
    MultiProcessingHandler,
    MultiProcessingHandoff,
    MultiProcessingSubscriber,
    PublicMultiProcessingHandler,
    PublicMultiProcessingSubscriber,
    freeze_record_snapshot,
)

#: Nested task context shared by both producers.  ``id``/``name``/... are
#: the same-named fields the public lane is allowed to carry; ``secret``
#: and the sibling ``note`` are internal and must never reach it.
TASK_SPECS = [
    {
        "id": "T-A",
        "name": "alpha",
        "stage": "build",
        "label": "Alpha 公开",
        "secret": "ALPHA-INTERNAL-TOKEN",
        "note": "内部备注-A",
    },
    {
        "id": "T-B",
        "name": "beta",
        "stage": "deploy",
        "label": "Beta 公开",
        "secret": "BETA-INTERNAL-TOKEN",
        "note": "内部备注-B",
    },
]

#: Approved handoff scope: identity/format inputs plus the nested public
#: task fields along dotted paths.  ``extra.task.secret`` and
#: ``extra.note`` are deliberately absent.
PUBLIC_SCOPE = (
    "channel",
    "level",
    "msg",
    "args",
    "kwargs",
    "time",
    "extra.task.id",
    "extra.task.name",
    "extra.task.stage",
    "extra.task.label",
)

#: Consumer-side format string that renders the frozen nested task context
#: lazily when the public processing group formats the rebuilt record.
PUBLIC_FORMAT = (
    "[{record.level_name}] {record.channel} "
    "task={record.extra[task][id]}:{record.extra[task][name]} "
    "stage={record.extra[task][stage]} "
    "label={record.extra[task][label]} message={record.message}"
)

INTERNAL_MARKERS = (
    "ALPHA-INTERNAL-TOKEN",
    "BETA-INTERNAL-TOKEN",
    "ALPHA-CHANGED-TOKEN",
    "internal_note",
    '"note"',
    "内部备注",
    "alpha-CHANGED",
    "beta-CHANGED",
    "CHANGED",
)


def build_task_record(spec):
    """Builds a record whose nested task metadata is a live mapping the
    producing thread keeps a reference to."""
    task = {
        "id": spec["id"],
        "name": spec["name"],
        "stage": spec["stage"],
        "label": spec["label"],
        "secret": spec["secret"],
    }
    extra = {"task": task, "note": spec["note"]}
    record = logbook.LogRecord(
        channel="production",
        level=logbook.INFO,
        msg="生产任务 {task_id} 已完成",
        kwargs={"task_id": spec["id"]},
        extra=extra,
    )
    record.heavy_init()
    return record, task, extra


def expected_public_line(spec):
    return (
        f"[INFO] production task={spec['id']}:{spec['name']} "
        f"stage={spec['stage']} label={spec['label']} "
        f"message=生产任务 {spec['id']} 已完成"
    )


def assert_no_internal_markers(blob):
    for marker in INTERNAL_MARKERS:
        assert marker not in blob, f"internal data leaked via marker {marker!r}"


class RecordingQueue:
    """Queue proxy that records the exact objects handed to ``put_nowait``
    while delegating everything else (including ``get``) to a real
    :class:`multiprocessing.Queue`."""

    def __init__(self, queue):
        self._queue = queue
        self.sent = []

    def put_nowait(self, obj):
        self.sent.append(obj)
        return self._queue.put_nowait(obj)

    def __getattr__(self, name):
        return getattr(self._queue, name)


def test_freeze_snapshot_projects_dotted_nested_fields_and_detaches():
    spec = TASK_SPECS[0]
    record, task, _ = build_task_record(spec)

    snapshot = freeze_record_snapshot(record, PUBLIC_SCOPE)

    assert snapshot["channel"] == "production"
    assert snapshot["level"] == logbook.INFO
    assert snapshot["msg"] == "生产任务 {task_id} 已完成"
    assert snapshot["kwargs"] == {"task_id": "T-A"}
    assert snapshot["extra"]["task"] == {
        "id": "T-A",
        "name": "alpha",
        "stage": "build",
        "label": "Alpha 公开",
    }
    assert set(snapshot["extra"]) == {"task"}
    assert "secret" not in snapshot["extra"]["task"]
    assert "note" not in snapshot["extra"]

    # The frozen snapshot must not share mutable nested data with the
    # producer's live metadata.
    task["name"] = "alpha-CHANGED"
    task["secret"] = "ALPHA-CHANGED-TOKEN"
    assert snapshot["extra"]["task"]["name"] == "alpha"

    # Selectors sharing a prefix are merged into one nested mapping.
    merged = freeze_record_snapshot(
        build_task_record(TASK_SPECS[1])[0],
        ["extra.task.name", "extra.task.stage"],
    )
    assert merged == {"extra": {"task": {"name": "beta", "stage": "deploy"}}}


def test_freeze_snapshot_resolves_computed_top_level_properties():
    record, _, _ = build_task_record(TASK_SPECS[0])
    snapshot = freeze_record_snapshot(record, ["channel", "level_name"])
    assert snapshot == {"channel": "production", "level_name": "INFO"}


def test_public_handler_round_trip_and_serialized_wire():
    queue = Queue(-1)
    handler = PublicMultiProcessingHandler(queue, PUBLIC_SCOPE)
    record, _, _ = build_task_record(TASK_SPECS[1])

    handler.emit(record)
    wire_payload = queue.get(timeout=5)

    # The representation serialized over the queue already lacks internals.
    wire_blob = json.dumps(wire_payload, ensure_ascii=False)
    assert_no_internal_markers(wire_blob)
    assert "secret" not in wire_blob

    rebuilt = logbook.LogRecord.from_dict(wire_payload)
    assert isinstance(rebuilt, logbook.LogRecord)
    assert rebuilt.extra["task"]["name"] == "beta"
    assert rebuilt.extra["task"]["id"] == "T-B"
    # Formatting is lazy on the consumer side from the frozen template args.
    assert rebuilt.message == "生产任务 T-B 已完成"

    # Pickle (the multiprocessing queue wire format) stays clean too.
    assert b"BETA-INTERNAL-TOKEN" not in pickle.dumps(wire_payload)
    queue.close()
    queue.join_thread()


def test_multi_processing_handler_optional_scope_and_full_default():
    scoped_queue = Queue(-1)
    full_queue = Queue(-1)
    scoped = MultiProcessingHandler(scoped_queue, allowed_fields=("channel", "msg"))
    full = MultiProcessingHandler(full_queue)
    record, _, _ = build_task_record(TASK_SPECS[0])

    scoped.emit(record)
    full.emit(record)

    scoped_payload = scoped_queue.get(timeout=5)
    full_payload = full_queue.get(timeout=5)

    assert scoped_payload == {
        "channel": "production",
        "msg": "生产任务 {task_id} 已完成",
    }
    assert set(scoped_payload) == {"channel", "msg"}

    # The default handler keeps the original complete representation.
    assert full_payload["extra"]["task"]["secret"] == "ALPHA-INTERNAL-TOKEN"
    assert full_payload["extra"]["note"] == "内部备注-A"
    assert full_payload["kwargs"] == {"task_id": "T-A"}

    scoped_queue.close()
    full_queue.close()
    scoped_queue.join_thread()
    full_queue.join_thread()


def test_default_public_scope_is_restricted():
    queue = Queue(-1)
    handler = PublicMultiProcessingHandler(queue)
    assert handler.allowed_fields == DEFAULT_PUBLIC_HANDOFF_FIELDS
    record, _, _ = build_task_record(TASK_SPECS[0])

    # The exported object handed to the queue has no context projection...
    payload = handler.export_record(record)
    assert "extra" not in payload
    assert "message" not in payload
    assert payload["channel"] == "production"
    assert payload["level"] == logbook.INFO

    # ...and the default-scope snapshot rebuilds into a working record even
    # though it omits ``extra``; lazy formatting still uses the frozen args.
    handler.emit(record)
    received = PublicMultiProcessingSubscriber(queue).recv(timeout=10)
    assert received is not None
    assert received.channel == "production"
    assert received.extra == {}
    assert received.message == "生产任务 T-A 已完成"
    queue.close()
    queue.join_thread()


def test_concurrent_producers_public_first_then_internal():
    internal_queue = RecordingQueue(Queue(-1))
    public_queue = RecordingQueue(Queue(-1))
    handoff = MultiProcessingHandoff(
        internal_queue=internal_queue,
        public_queue=public_queue,
        allowed_fields=PUBLIC_SCOPE,
    )
    public_subscriber = PublicMultiProcessingSubscriber(public_queue)
    internal_subscriber = InternalMultiProcessingSubscriber(internal_queue)

    records = {}
    live_contexts = {}
    for spec in TASK_SPECS:
        record, task, extra = build_task_record(spec)
        records[spec["id"]] = record
        live_contexts[spec["id"]] = (task, extra)

    ready = threading.Barrier(2)
    enqueued = threading.Barrier(2)
    errors = []
    mutation_done = threading.Event()

    def produce(spec):
        try:
            # Both producers enter the queue handoff interleaved.
            ready.wait(timeout=10)
            handoff.emit(records[spec["id"]])
            # Wait until both enqueue calls have returned before mutating.
            enqueued.wait(timeout=10)
            if spec["id"] == "T-A":
                task, extra = live_contexts["T-A"]
                # The originator changes its metadata after enqueue.
                task["name"] = "alpha-CHANGED"
                task["secret"] = "ALPHA-CHANGED-TOKEN"
                extra["note"] = "内部备注-A-CHANGED"
                mutation_done.set()
        except BaseException:  # pragma: no cover - reported via errors
            errors.append(traceback.format_exc())

    threads = [
        threading.Thread(target=produce, args=(spec,), name=f"producer-{spec['id']}")
        for spec in TASK_SPECS
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        assert not any(thread.is_alive() for thread in threads)
        assert not errors, errors
        assert mutation_done.wait(timeout=5)

        # The public subscribers consume first.
        public_records = {}
        for _ in TASK_SPECS:
            record = public_subscriber.recv(timeout=10)
            assert record is not None
            public_records[record.extra["task"]["id"]] = record

        # The exact frozen objects handed to the public queue entry carry
        # only the approved fields and enqueue-time values.
        assert len(public_queue.sent) == len(TASK_SPECS)
        sent_by_id = {
            payload["extra"]["task"]["id"]: payload for payload in public_queue.sent
        }
        for spec in TASK_SPECS:
            payload = sent_by_id[spec["id"]]
            assert set(payload) == {
                "channel",
                "level",
                "msg",
                "args",
                "kwargs",
                "time",
                "extra",
            }
            assert set(payload["extra"]) == {"task"}
            assert set(payload["extra"]["task"]) == {
                "id",
                "name",
                "stage",
                "label",
            }
            wire_blob = json.dumps(payload, ensure_ascii=False)
            assert_no_internal_markers(wire_blob)
            assert payload["extra"]["task"]["name"] == spec["name"]

        # The internal subscribers consume afterwards and get the complete
        # original representation.
        internal_records = {}
        for _ in TASK_SPECS:
            record = internal_subscriber.recv(timeout=10)
            assert record is not None
            internal_records[record.extra["task"]["id"]] = record

        formatter = StringFormatter(PUBLIC_FORMAT)
        consumer = logbook.TestHandler(format_string=PUBLIC_FORMAT)
        consumer_processor_calls = []

        def consumer_processor(record):
            # The receiving processor group annotates the public record but
            # can only see what the frozen snapshot contained.
            consumer_processor_calls.append(record.extra["task"]["id"])
            record.extra["consumer"] = "public-processing-group"

        with consumer:
            with logbook.Processor(consumer_processor):
                for record in public_records.values():
                    logbook.dispatch_record(record)

        assert sorted(consumer_processor_calls) == ["T-A", "T-B"]
        assert len(consumer.records) == 2

        for spec in TASK_SPECS:
            task_id = spec["id"]
            public_record = public_records[task_id]
            internal_record = internal_records[task_id]

            # Same-named nested fields tie the rebuilt records together and
            # prove each consumer got its own producer's frozen values (no
            # borrowing between the two concurrent tasks).
            assert public_record.extra["task"]["name"] == spec["name"]
            assert internal_record.extra["task"]["name"] == spec["name"]
            assert public_record.extra["task"]["id"] == task_id
            assert internal_record.extra["task"]["id"] == task_id

            # The internal lane still has every original field, including
            # the internal nested secret and sibling note.
            assert internal_record.extra["task"]["secret"] == spec["secret"]
            assert internal_record.extra["note"] == spec["note"]

            # Both lanes reflect the enqueue-time snapshot, not the later
            # mutation performed by producer T-A.
            assert public_record.extra["task"]["name"] != "alpha-CHANGED"
            assert internal_record.extra["task"]["name"] == spec["name"]
            assert "CHANGED" not in json.dumps(
                internal_record.extra, ensure_ascii=False, default=str
            )

            # Lazy formatting on the public consumer side yields the same
            # message as the producer-formatted internal record.
            assert public_record.message == f"生产任务 {task_id} 已完成"
            assert internal_record.message == public_record.message

            # The actual formatted output is checked against the same
            # nested fields used to rebuild the records.
            public_line = formatter(public_record, None)
            internal_line = formatter(internal_record, None)
            expected_line = expected_public_line(spec)
            assert public_line == expected_line
            assert internal_line == expected_line
            assert spec["name"] in public_line
            assert f"task={task_id}:{spec['name']}" in public_line
            assert_no_internal_markers(public_line)

            # The consumer-side handler pipeline rendered the same safe line.
            consumer_line = next(
                line
                for record, line in zip(consumer.records, consumer.formatted_records)
                if record.extra["task"]["id"] == task_id
            )
            assert consumer_line == expected_line
            assert_no_internal_markers(consumer_line)

            # Touch every lazy attribute; none may resurrect internal data.
            for attr in (
                "message",
                "formatted_exception",
                "exception_name",
                "exception_message",
                "filename",
                "func_name",
                "module",
                "lineno",
                "thread",
                "thread_name",
                "process_name",
                "greenlet",
                "calling_frame",
            ):
                value = getattr(public_record, attr)
                assert_no_internal_markers(repr(value))

            record_blob = json.dumps(
                vars(public_record), ensure_ascii=False, default=str
            )
            assert_no_internal_markers(record_blob)

        consumer.close()
    finally:
        handoff.close()


def test_handoff_with_logger_and_context_processor():
    internal_queue = Queue(-1)
    public_queue = Queue(-1)
    handoff = MultiProcessingHandoff(
        internal_queue=internal_queue,
        public_queue=public_queue,
        allowed_fields=(
            "channel",
            "level",
            "msg",
            "args",
            "kwargs",
            "time",
            "extra.task.name",
        ),
    )
    logger = logbook.Logger("task-worker")
    # The handoff is one handler that fans the record out to both lanes.
    logger.handlers.append(handoff)

    task_context = {"name": "gamma", "secret": "GAMMA-INTERNAL-TOKEN"}

    def inject_task_context(record):
        record.extra["task"] = task_context

    try:
        with logbook.Processor(inject_task_context):
            logger.info("worker task {who}", who="gamma")

        public_record = PublicMultiProcessingSubscriber(public_queue).recv(timeout=10)
        internal_record = InternalMultiProcessingSubscriber(internal_queue).recv(
            timeout=10
        )

        assert public_record is not None
        assert internal_record is not None
        assert public_record.channel == "task-worker"
        assert public_record.extra["task"]["name"] == "gamma"
        assert "secret" not in public_record.extra["task"]
        assert public_record.message == "worker task gamma"

        assert internal_record.extra["task"]["name"] == "gamma"
        assert internal_record.extra["task"]["secret"] == "GAMMA-INTERNAL-TOKEN"
    finally:
        handoff.close()


def test_scoped_base_handler_works_with_generic_subscriber():
    """The optional scope on the queue entry itself is enough: the plain
    MultiProcessingSubscriber rebuilds the restricted snapshot and lazy
    formatting still works from the frozen template arguments."""
    queue = Queue(-1)
    handler = MultiProcessingHandler(
        queue,
        allowed_fields=("channel", "level", "msg", "kwargs", "extra.task.name"),
    )
    record, task, _ = build_task_record(TASK_SPECS[0])
    handler.emit(record)

    received = MultiProcessingSubscriber(queue).recv(timeout=10)
    assert received is not None
    assert isinstance(received, logbook.LogRecord)
    assert received.channel == "production"
    assert received.extra["task"] == {"name": "alpha"}
    assert "secret" not in received.extra["task"]
    assert received.message == "生产任务 T-A 已完成"

    # Mutating the live context after the handoff cannot reach the rebuilt
    # consumer record (the queue payload was frozen at enqueue).
    task["name"] = "alpha-CHANGED"
    assert received.extra["task"]["name"] == "alpha"
    queue.close()
    queue.join_thread()
