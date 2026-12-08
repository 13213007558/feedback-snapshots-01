"""Runtime reconfiguration of pub/sub subscriptions with an auditable cutover.

The plain :class:`~redis.client.PubSub` object mutates its channel-to-handler
table in place while a background worker keeps reading the same socket. A
message the server delivered before a reconfiguration can therefore be looked
up against the *new* handler table once it finally reaches the worker - the
"old event handed to the new handler" failure.

This module keeps the single connection / single reader model of redis-py but
makes every routing decision against an immutable generation snapshot:

* A :class:`SubscriptionPlan` names the channels of one configuration and the
  handler each channel owns.
* :meth:`PubSubReconfigurer.reconfigure` diffs the new plan against the active
  one, issues only the necessary ``SUBSCRIBE`` / ``UNSUBSCRIBE`` commands and
  blocks until Redis acknowledges every one of them. Overlapping channels are
  never re-subscribed, so a message on them is still delivered exactly once.
* Every message is stamped with two monotonic numbers: the number the
  publishing side asked Redis to accept (``server_seq``, carried in the
  payload) and the number this process assigned when the message actually
  left the socket (``delivery_seq``). The cutover record stores the boundary
  between two generations in terms of both numbers, so the switch point is
  queryable afterwards.
* Reconfiguration never creates a worker thread. One dispatcher thread and one
  fixed pool of callback threads live for the whole lifetime of the
  reconfigurer, no matter how often the plan changes.

Only exact channel subscriptions are managed; patterns and shard channels are
out of scope. Handlers are owned by this module rather than registered on the
underlying ``PubSub`` object, which lets channel names stay binary.
"""

from __future__ import annotations

import json
import queue
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, cast

from redis._parsers.encoders import Encoder
from redis.client import PubSub, Redis
from redis.exceptions import PubSubError

ChannelT = str | bytes
HandlerT = Callable[[dict[str, Any]], Any]


@dataclass(frozen=True)
class SubscriptionPlan:
    """An immutable channel configuration.

    Args:
        channels: Mapping of channel name to the handler that owns every
            message delivered on that channel while this plan is active.
        generation: Monotonic identifier of the configuration. Assigned
            automatically by :class:`PubSubReconfigurer` when left at zero.
    """

    channels: Mapping[ChannelT, HandlerT] = field(default_factory=dict)
    generation: int = 0


@dataclass(frozen=True)
class CutoverRecord:
    """The auditable boundary between two subscription generations.

    A message belongs to the old generation when its ``delivery_seq`` is at
    most :attr:`last_old_delivery_seq`, and to the new generation otherwise.
    The same boundary expressed with the publishing side's numbers is
    :attr:`last_old_server_seq`.
    """

    generation: int
    previous_generation: int
    began_at: float
    completed_at: float
    added: tuple[ChannelT, ...]
    removed: tuple[ChannelT, ...]
    retained: tuple[ChannelT, ...]
    last_old_delivery_seq: int
    last_old_server_seq: Optional[int]
    expected_acknowledgements: int
    acknowledged: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "previous_generation": self.previous_generation,
            "began_at": self.began_at,
            "completed_at": self.completed_at,
            "added": [_jsonable(channel) for channel in self.added],
            "removed": [_jsonable(channel) for channel in self.removed],
            "retained": [_jsonable(channel) for channel in self.retained],
            "last_old_delivery_seq": self.last_old_delivery_seq,
            "last_old_server_seq": self.last_old_server_seq,
            "expected_acknowledgements": self.expected_acknowledgements,
            "acknowledged": self.acknowledged,
        }


@dataclass(frozen=True)
class DispatchedEvent:
    """A pub/sub message enriched with the generation that handled it."""

    delivery_seq: int
    server_seq: Optional[int]
    generation: int
    channel: ChannelT
    pattern: Optional[ChannelT]
    data: Any
    received_at: float
    handled_at: float
    handler_name: Optional[str]

    def as_dict(self) -> dict[str, Any]:
        return {
            "delivery_seq": self.delivery_seq,
            "server_seq": self.server_seq,
            "generation": self.generation,
            "channel": _jsonable(self.channel),
            "pattern": _jsonable(self.pattern),
            "data": _jsonable(self.data),
            "received_at": self.received_at,
            "handled_at": self.handled_at,
            "handler_name": self.handler_name,
        }


def _jsonable(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


def _extract_server_seq(data: Any) -> Optional[int]:
    """Read the publishing-side sequence number from a message payload.

    Publishers are encouraged to send a JSON object ``{"server_seq": N, ...}``
    or a bare integer. Anything else yields None rather than failing the
    callback path.
    """
    if isinstance(data, bool):
        return None
    if isinstance(data, int):
        return data
    if isinstance(data, (bytes, str)):
        try:
            decoded = json.loads(data)
        except ValueError:
            return None
    else:
        return None
    if isinstance(decoded, bool):
        return None
    if isinstance(decoded, int):
        return decoded
    if isinstance(decoded, dict):
        value = decoded.get("server_seq")
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


class ReconfigurationJournal:
    """Append-only JSONL record of cutovers and dispatched messages.

    Each line is one self-contained JSON object. The journal is written under
    a lock so the dispatcher and the reconfiguring thread can share it, and is
    flushed after every event to stay readable while the process is alive.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def write(self, event_type: str, payload: Mapping[str, Any]) -> None:
        record = {"event": event_type, "time": time.time(), **payload}
        line = json.dumps(record, ensure_ascii=False, default=_jsonable)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()

    def records(self) -> list[dict[str, Any]]:
        with self.path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def cutovers(self) -> list[dict[str, Any]]:
        return [record for record in self.records() if record["event"] == "cutover"]


class _Generation:
    """Immutable routing snapshot used while one plan is confirmed."""

    __slots__ = ("generation", "channels", "handlers", "started_at")

    def __init__(
        self,
        generation: int,
        channels: Mapping[ChannelT, HandlerT],
        started_at: float,
        normalize: Callable[[ChannelT], ChannelT],
    ):
        normalized = {
            normalize(channel): handler for channel, handler in channels.items()
        }
        self.generation = generation
        self.channels = frozenset(normalized)
        self.handlers = normalized
        self.started_at = started_at


@dataclass(frozen=True)
class _WorkItem:
    generation: "_Generation"
    message: dict[str, Any]
    delivery_seq: int


class _FixedCallbackPool:
    """A fixed set of worker threads consuming one bounded work queue.

    The threads are created once in the constructor and reused for every
    message of every generation. Reconfiguration only swaps the routing
    snapshot; it never submits thread objects or resizes the pool, so the
    process cannot accumulate threads across repeated switches.
    """

    def __init__(
        self,
        max_workers: int,
        work_queue: "queue.Queue[Optional[_WorkItem]]",
        run_callback: Callable[[_WorkItem], None],
    ):
        self._work_queue = work_queue
        self._run_callback = run_callback
        self._threads = [
            threading.Thread(
                target=self._worker,
                name=f"pubsub-callback-{index}",
                daemon=True,
            )
            for index in range(max_workers)
        ]
        for thread in self._threads:
            thread.start()

    def _worker(self) -> None:
        while True:
            item = self._work_queue.get()
            try:
                if item is None:
                    return
                self._run_callback(item)
            finally:
                self._work_queue.task_done()

    def shutdown(self) -> None:
        for _ in self._threads:
            self._work_queue.put(None)
        for thread in self._threads:
            thread.join()

    @property
    def size(self) -> int:
        return len(self._threads)


class PubSubReconfigurer:
    """Reconfigure pub/sub subscriptions at runtime with a queryable cutover.

    The reconfigurer owns one :class:`~redis.client.PubSub` connection and one
    dispatcher thread. A reconfiguration diffs the channel set instead of
    rebuilding the connection, waits for the server acknowledgements and only
    then publishes the new routing generation. Messages already off the
    socket keep the old generation, so an in-flight slow callback always
    finishes against its own handler while later messages obey the new plan.

    Args:
        client: Redis client used to create the pub/sub connection.
        initial_plan: The first confirmed configuration.
        journal_path: Optional path of a JSONL audit journal. When set, every
            cutover and dispatched message is recorded.
        callback_workers: Number of threads running user callbacks. The
            default of one preserves redis-py's sequential ordering; raise it
            to let a slow callback stop blocking the next message. The pool is
            created once and never resized by reconfiguration.
        poll_timeout: Seconds the dispatcher waits on the socket per poll,
            bounding how quickly a running reconfigurer observes shutdown.
        queue_maxsize: Backpressure bound on messages accepted from the
            socket and waiting for a callback worker. When full, the
            dispatcher stops reading and TCP flow control throttles the
            publisher instead of letting the process grow without limit.
    """

    def __init__(
        self,
        client: Redis,
        initial_plan: SubscriptionPlan,
        journal_path: Optional[str | Path] = None,
        callback_workers: int = 1,
        poll_timeout: float = 0.05,
        queue_maxsize: int = 1024,
    ):
        if callback_workers < 1:
            raise ValueError("callback_workers must be at least 1")
        self._pubsub = client.pubsub()
        # Keep subscribe/unsubscribe confirmation frames so reconfigure() can
        # block on the server acknowledging every channel change.
        self._journal = ReconfigurationJournal(journal_path) if journal_path else None
        self._poll_timeout = poll_timeout
        self._encoder = cast(Encoder, self._pubsub.encoder)
        self._generation_lock = threading.RLock()
        self._control_lock = threading.RLock()
        # Reconfiguration pauses the dispatcher and reads the subscription
        # acknowledgements itself. The read lock plus the paused flag guarantee
        # exclusive socket access: a reconfiguration holds the lock while the
        # flag is set, and the dispatcher re-checks the flag under that same
        # lock before every read.
        self._paused = threading.Event()
        self._read_lock = threading.Lock()
        self._stopped = threading.Event()
        self._delivery_seq = 0
        self._generation_counter = 0
        self._active = _Generation(
            self._next_generation(),
            initial_plan.channels,
            time.time(),
            self._normalize_channel,
        )
        self._work: queue.Queue[Optional[_WorkItem]] = queue.Queue(
            maxsize=queue_maxsize
        )
        self._drained = threading.Condition()
        self._accepted_count = 0
        self._completed_count = 0
        self._dispatched: list[DispatchedEvent] = []
        self._dispatched_lock = threading.Lock()
        # Latest server-side sequence actually taken off the socket. Recorded
        # at acceptance rather than callback completion so a cutover boundary
        # stays correct while a slow callback from the old generation is still
        # running.
        self._last_accepted_server_seq: Optional[int] = None
        self._callback_pool = _FixedCallbackPool(
            callback_workers, self._work, self._run_callback
        )
        self._dispatcher = threading.Thread(
            target=self._dispatch_loop, name="pubsub-reconfigurer", daemon=True
        )
        try:
            self._install_subscriptions(self._active.channels)
        except BaseException:
            # The callback threads are already running; tear them and the
            # connection down so a failed construction cannot leak threads.
            self._stopped.set()
            self._callback_pool.shutdown()
            self._pubsub.close()
            raise
        self._dispatcher.start()

    def _normalize_channel(self, channel: ChannelT) -> ChannelT:
        return self._encoder.decode(self._encoder.encode(channel))

    @property
    def generation(self) -> int:
        """Generation of the plan currently confirmed with Redis."""
        return self._active.generation

    @property
    def channels(self) -> frozenset[ChannelT]:
        return self._active.channels

    @property
    def callback_pool_size(self) -> int:
        return self._callback_pool.size

    def _next_generation(self) -> int:
        self._generation_counter += 1
        return self._generation_counter

    def _install_subscriptions(self, channels: frozenset[ChannelT]) -> None:
        if channels:
            self._pubsub.subscribe(*channels)
        self._collect_acknowledgements(len(channels))

    def _collect_acknowledgements(self, expected: int, timeout: float = 10.0) -> int:
        """Read subscribe/unsubscribe confirmations off the pub/sub socket.

        Only called while the dispatcher is paused, so this thread is the
        sole reader of the socket. User messages interleaved with the
        confirmations are real deliveries, so they are enqueued under whatever
        generation is active right now rather than being dropped or mis-routed.
        """
        if expected == 0:
            return 0
        deadline = time.monotonic() + timeout
        seen = 0
        while seen < expected:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PubSubError(
                    f"timed out waiting for {expected - seen} reconfiguration "
                    "acknowledgement(s)"
                )
            message = self._pubsub.get_message(
                ignore_subscribe_messages=False, timeout=remaining
            )
            if message is None:
                continue
            if message["type"] in PubSub.PUBLISH_MESSAGE_TYPES:
                self._accept_message(message)
            else:
                seen += 1
        return seen

    def reconfigure(
        self, plan: SubscriptionPlan, *, timeout: float = 10.0
    ) -> CutoverRecord:
        """Move to a new subscription plan and wait for its confirmation.

        The method returns only after Redis has acknowledged every added and
        removed channel, at which point subsequent messages are guaranteed to
        obey the new plan. It is safe to call repeatedly; the dispatcher and
        callback threads are never recreated.

        Args:
            plan: The desired channel configuration. Its ``generation`` field
                is ignored; the reconfigurer assigns the next monotonic one.
            timeout: Seconds to wait for the server acknowledgements.

        Returns:
            A :class:`CutoverRecord` describing the boundary in both server
            and delivery sequence numbers.
        """
        with self._control_lock:
            began_at = time.time()
            old_generation = self._active
            candidate = _Generation(0, plan.channels, began_at, self._normalize_channel)
            added = tuple(sorted(candidate.channels - old_generation.channels, key=str))
            removed = tuple(
                sorted(old_generation.channels - candidate.channels, key=str)
            )
            retained = tuple(
                sorted(candidate.channels & old_generation.channels, key=str)
            )
            with self._generation_lock:
                last_old_delivery_seq = self._delivery_seq
            last_old_server_seq = self._last_accepted_server_seq

            self._pause_dispatcher()
            try:
                if added:
                    self._pubsub.subscribe(*added)
                if removed:
                    self._pubsub.unsubscribe(*removed)
                acknowledged = self._collect_acknowledgements(
                    len(added) + len(removed), timeout
                )
            finally:
                self._resume_dispatcher()

            completed_at = time.time()
            with self._generation_lock:
                candidate.generation = self._next_generation()
                candidate.started_at = completed_at
                self._active = candidate
                record = CutoverRecord(
                    generation=candidate.generation,
                    previous_generation=old_generation.generation,
                    began_at=began_at,
                    completed_at=completed_at,
                    added=added,
                    removed=removed,
                    retained=retained,
                    last_old_delivery_seq=last_old_delivery_seq,
                    last_old_server_seq=last_old_server_seq,
                    expected_acknowledgements=len(added) + len(removed),
                    acknowledged=acknowledged,
                )
            if self._journal is not None:
                self._journal.write("cutover", record.as_dict())
            return record

    def _dispatch_loop(self) -> None:
        pubsub = self._pubsub
        while not self._stopped.is_set():
            with self._read_lock:
                if self._paused.is_set():
                    continue
                try:
                    message = pubsub.get_message(
                        ignore_subscribe_messages=False,
                        timeout=self._poll_timeout,
                    )
                except Exception:
                    if self._stopped.is_set():
                        return
                    raise
            if message is None or message["type"] not in PubSub.PUBLISH_MESSAGE_TYPES:
                continue
            self._accept_message(message)

    def _pause_dispatcher(self) -> None:
        self._paused.set()
        self._read_lock.acquire()

    def _resume_dispatcher(self) -> None:
        self._paused.clear()
        self._read_lock.release()

    def _accept_message(self, message: dict[str, Any]) -> None:
        with self._generation_lock:
            generation = self._active
            self._delivery_seq += 1
            delivery_seq = self._delivery_seq
        server_seq = _extract_server_seq(message.get("data"))
        if server_seq is not None:
            self._last_accepted_server_seq = server_seq
        with self._drained:
            self._accepted_count += 1
            self._drained.notify_all()
        # Bounded put: once callbacks cannot keep up, the dispatcher blocks
        # here instead of reading more of the socket, so backpressure reaches
        # the publisher through TCP rather than growing memory unbounded.
        self._work.put(_WorkItem(generation, message, delivery_seq), block=True)

    def _run_callback(self, item: _WorkItem) -> None:
        generation = item.generation
        message = item.message
        received_at = time.time()
        try:
            channel = self._normalize_channel(message["channel"])
            handler = generation.handlers.get(channel)
            handler_name = getattr(handler, "__name__", None)
            if handler is not None:
                handler(message)
            handled_at = time.time()
            event = DispatchedEvent(
                delivery_seq=item.delivery_seq,
                server_seq=_extract_server_seq(message.get("data")),
                generation=generation.generation,
                channel=channel,
                pattern=message.get("pattern"),
                data=message.get("data"),
                received_at=received_at,
                handled_at=handled_at,
                handler_name=handler_name,
            )
            with self._dispatched_lock:
                self._dispatched.append(event)
            if self._journal is not None:
                self._journal.write("message", event.as_dict())
        finally:
            with self._drained:
                self._completed_count += 1
                if self._completed_count == self._accepted_count:
                    self._drained.notify_all()

    def wait_drained(self, timeout: Optional[float] = None) -> bool:
        """Wait until every *accepted* message has finished its callback.

        A message counts as accepted once it has left the socket, even if its
        callback has not started. Returns True when no accepted callback is
        outstanding, False on timeout. Note this does not wait for messages
        that have not reached the socket yet; use :meth:`wait_for_delivery`
        when the number of published messages is known.
        """
        with self._drained:
            return self._drained.wait_for(
                lambda: self._completed_count == self._accepted_count,
                timeout=timeout,
            )

    def wait_for_delivery(self, count: int, timeout: float = 10.0) -> bool:
        """Wait until at least ``count`` messages have completed callbacks.

        Deterministic barrier for callers that know how many messages they
        published: it returns only after that many callbacks have run, so a
        subsequent :meth:`reconfigure` cannot overtake a still-in-transit
        message.
        """
        deadline = time.monotonic() + timeout
        with self._drained:
            while self._completed_count < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._drained.wait(timeout=remaining)
            return True

    def wait_for_acceptance(self, count: int, timeout: float = 10.0) -> bool:
        """Wait until at least ``count`` messages have left the socket.

        Unlike :meth:`wait_for_delivery`, their callbacks may still be running
        when this returns. It is the barrier to use immediately before a
        reconfiguration when a slow callback must remain in flight, because it
        proves every pre-switch message has already been bound to its
        generation without waiting for the handler to finish.
        """
        deadline = time.monotonic() + timeout
        with self._drained:
            while self._accepted_count < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._drained.wait(timeout=remaining)
            return True

    def events(self) -> tuple[DispatchedEvent, ...]:
        """Snapshot of every message handled since startup, in delivery order."""
        with self._dispatched_lock:
            return tuple(self._dispatched)

    def cutovers(self) -> list[dict[str, Any]]:
        if self._journal is None:
            return []
        return self._journal.cutovers()

    def close(self, *, drain: bool = True, timeout: Optional[float] = 10.0) -> None:
        """Stop the dispatcher and release the pub/sub connection.

        Args:
            drain: When True, wait for accepted callbacks to finish first.
            timeout: Bound on the drain and on callback pool shutdown.
        """
        if self._stopped.is_set():
            return
        if drain and not self.wait_drained(timeout):
            raise PubSubError("timed out draining in-flight callbacks during close")
        self._stopped.set()
        if self._dispatcher.is_alive():
            self._dispatcher.join(timeout)
        self._callback_pool.shutdown()
        self._pubsub.close()

    def __enter__(self) -> "PubSubReconfigurer":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
