from __future__ import annotations

import collections.abc as c
import inspect
import sys
import time
import typing as t
import weakref
from collections import defaultdict
from contextlib import contextmanager
from functools import cached_property
from inspect import iscoroutinefunction

from ._utilities import make_id
from ._utilities import make_ref
from ._utilities import Symbol

F = t.TypeVar("F", bound=c.Callable[..., t.Any])

ANY = Symbol("ANY")
"""Symbol for "any sender"."""

ANY_ID = 0

#: Reasons a :class:`SubscriptionChange` can be recorded under.
SUBSCRIPTION_CONNECTED = "connected"
"""A receiver was connected to a sender."""

SUBSCRIPTION_DISCONNECTED = "disconnected"
"""``disconnect`` was called by application code."""

SUBSCRIPTION_RECEIVER_COLLECTED = "receiver_collected"
"""A weakly referenced receiver was garbage collected."""

SUBSCRIPTION_SENDER_COLLECTED = "sender_collected"
"""A weakly referenced sender was garbage collected."""

SUBSCRIPTION_CONNECTED_ROLLED_BACK = "connected_rolled_back"
"""A connection was undone because ``receiver_connected`` raised."""

REASON_WEAK_RECEIVER = "weak_receiver"
"""A receiver was collected while connected."""

REASON_WEAK_SENDER = "weak_sender"
"""The only remaining relation was dropped with its sender."""


def _exception_name(error: BaseException) -> str:
    return f"{type(error).__module__}.{type(error).__qualname__}"


def _describe(obj: t.Any) -> tuple[str, str]:
    """Return a stable ``(kind, name)`` pair for *obj* without keeping a
    strong reference to it. Anonymous callables have names such as
    ``<function <lambda> at 0x...>``; only the part before `` at 0x`` is
    used so the value does not depend on the object's address.
    """
    if obj is ANY:
        return "any", "ANY"

    if isinstance(obj, str):
        return "str", obj

    if isinstance(obj, int):
        return "int", repr(obj)

    if isinstance(obj, type):
        return "class", f"{obj.__module__}.{obj.__qualname__}"

    if isinstance(obj, c.Callable):
        func = getattr(obj, "__func__", obj)
        owner = getattr(obj, "__self__", None)
        if owner is not None and inspect.ismethod(obj):
            return (
                "method",
                f"{type(owner).__qualname__}.{func.__qualname__}",
            )

        name = getattr(func, "__qualname__", None) or type(func).__qualname__
        return "callable", name.rsplit(" at 0x", 1)[0]

    return "object", type(obj).__qualname__


class SubscriptionChange(t.NamedTuple):
    """An immutable record of a relation between a receiver and a sender.

    Records hold only identifiers and short descriptions, never the receiver
    or sender objects themselves, so keeping them after either object has
    been released is safe. They are not emitted through a :class:`Signal`;
    :attr:`Signal.subscription_changed` is the audit signal that forwards
    them.

    .. versionadded:: 1.10
    """

    sequence: int
    """Monotonic counter shared by every record emitted from one
    :class:`Signal`."""

    action: str
    """One of ``"connected"``, ``"disconnected"``, ``"receiver_collected"``,
    ``"sender_collected"``, or ``"connected_rolled_back"``."""

    receiver_id: c.Hashable
    """Identifier returned by ``make_id(receiver)``."""

    sender_id: c.Hashable
    """Identifier of the sender, or :data:`ANY_ID` for :data:`ANY`."""

    receiver_kind: str
    """``"callable"``, ``"method"``, ``"class"``, ``"object"``, ``"str"``,
    ``"int"``, or ``"any"``."""

    receiver_name: str
    """Short, address-free description of the receiver."""

    sender_kind: str
    """Description kind of the sender, or ``"any"``."""

    sender_name: str
    """Short, address-free description of the sender, or ``"ANY"``."""

    weak: bool
    """Whether the receiver was tracked with a weak reference when
    connected."""

    reason: str | None
    """Extra context for a collection: ``"weak_receiver"``,
    ``"weak_sender"``, or ``None``."""

    timestamp: float
    """``time.monotonic()`` when the change occurred."""


class SubscriptionAuditFailure(t.NamedTuple):
    """A record that could not be delivered to ``subscription_changed``.

    Only the exception type and message are kept, so the failure does not
    retain a traceback or any objects referenced by it.

    .. versionadded:: 1.10
    """

    record: SubscriptionChange
    """The record whose delivery failed."""

    exception_type: str
    """Fully qualified name of the exception type raised by an audit
    receiver."""

    exception_message: str
    """String form of the exception."""


class SubscriptionAuditReport(t.NamedTuple):
    """Result of comparing the audit log to the live subscription state.

    .. versionadded:: 1.10
    """

    records: tuple[SubscriptionChange, ...]
    """Every record, in sequence order."""

    live: tuple[tuple[c.Hashable, c.Hashable], ...]
    """``(receiver_id, sender_id)`` pairs that are currently subscribed."""

    missing_evidence: tuple[int, ...]
    """Sequences that an external audit log cannot be expected to contain.

    This includes records that an audit receiver did not receive, for
    example because of an I/O error, and connections whose relation has
    disappeared without a matching disconnect or collection record.
    """

    unrecorded_live: tuple[tuple[c.Hashable, c.Hashable], ...]
    """Live subscriptions with no matching connection record in the log.
    This indicates the live state changed without the audit hook seeing it."""

    unexpected_connections: tuple[tuple[c.Hashable, c.Hashable], ...]
    """Relationships that are still connected according to the log, but are
    not present in the live subscription state. When the receiver or sender
    has already been released, the matching collection callback did not run
    or was not recorded."""


class Signal:
    """A notification emitter.

    :param doc: The docstring for the signal.
    """

    ANY = ANY
    """An alias for the :data:`~blinker.ANY` sender symbol."""

    set_class: type[set[t.Any]] = set
    """The set class to use for tracking connected receivers and senders.
    Python's ``set`` is unordered. If receivers must be dispatched in the order
    they were connected, an ordered set implementation can be used.

    .. versionadded:: 1.7
    """

    @cached_property
    def receiver_connected(self) -> Signal:
        """Emitted at the end of each :meth:`connect` call.

        The signal sender is the signal instance, and the :meth:`connect`
        arguments are passed through: ``receiver``, ``sender``, and ``weak``.

        .. versionadded:: 1.2
        """
        return Signal(doc="Emitted after a receiver connects.")

    @cached_property
    def receiver_disconnected(self) -> Signal:
        """Emitted at the end of each :meth:`disconnect` call.

        The sender is the signal instance, and the :meth:`disconnect` arguments
        are passed through: ``receiver`` and ``sender``.

        This signal is emitted **only** when :meth:`disconnect` is called
        explicitly. This signal cannot be emitted by an automatic disconnect
        when a weakly referenced receiver or sender goes out of scope, as the
        instance is no longer be available to be used as the sender for this
        signal.

        An alternative approach is available by subscribing to
        :attr:`receiver_connected` and setting up a custom weakref cleanup
        callback on weak receivers and senders.

        .. versionadded:: 1.2
        """
        return Signal(doc="Emitted after a receiver disconnects.")

    @cached_property
    def subscription_changed(self) -> Signal:
        """Emitted after every change to the set of subscriptions.

        The sender is the :class:`Signal` instance. The single keyword
        argument ``change`` is a :class:`SubscriptionChange`, which contains
        identifiers and short descriptions only. It can be connected with a
        :class:`~weakref.WeakSet` to keep every record without retaining any
        receiver or sender objects.

        The change is always added to :attr:`subscription_log` before this
        signal is sent. If a receiver raises, its exception is kept in
        :attr:`subscription_failures` and the subscription state is left
        unchanged, so a failed audit receiver cannot undo a connection or
        bring back a disconnected relation.

        .. versionadded:: 1.10
        """
        return Signal(doc="Emitted after a subscription change is recorded.")

    def __init__(self, doc: str | None = None) -> None:
        if doc:
            self.__doc__ = doc

        self.receivers: dict[
            t.Any, weakref.ref[c.Callable[..., t.Any]] | c.Callable[..., t.Any]
        ] = {}
        """The map of connected receivers. Useful to quickly check if any
        receivers are connected to the signal: ``if s.receivers:``. The
        structure and data is not part of the public API, but checking its
        boolean value is.
        """

        self.is_muted: bool = False
        self._by_receiver: dict[t.Any, set[t.Any]] = defaultdict(self.set_class)
        self._by_sender: dict[t.Any, set[t.Any]] = defaultdict(self.set_class)
        self._weak_senders: dict[t.Any, weakref.ref[t.Any]] = {}
        self._subscription_sequence: int = 0
        self._subscription_log: list[SubscriptionChange] = []
        self._subscription_failures: list[SubscriptionAuditFailure] = []
        self._receiver_labels: dict[c.Hashable, tuple[str, str]] = {}
        self._sender_labels: dict[c.Hashable, tuple[str, str]] = {}
        self._weak_receivers: dict[c.Hashable, bool] = {}

    @property
    def subscription_log(self) -> tuple[SubscriptionChange, ...]:
        """Every relationship change recorded by this signal, in sequence
        order. The log does not hold strong references to receivers or
        senders. It is cleared by :meth:`_clear_state`.

        .. versionadded:: 1.10
        """
        return tuple(self._subscription_log)

    @property
    def subscription_failures(self) -> tuple[SubscriptionAuditFailure, ...]:
        """Records that could not be delivered to
        :attr:`subscription_changed` because an audit receiver raised.

        .. versionadded:: 1.10
        """
        return tuple(self._subscription_failures)

    def check_subscriptions(self) -> SubscriptionAuditReport:
        """Compare :attr:`subscription_log` with the real subscription state.

        Every record is replayed in sequence order to build the relation set
        implied by the log. That set is then compared with the receiver and
        sender bookkeeping actually in use. Records that an audit receiver
        failed to receive are listed in ``missing_evidence``, as are
        relations that vanished without a closing record. Any other
        difference between the log and the live state is reported too.

        .. versionadded:: 1.10
        """
        model: set[tuple[c.Hashable, c.Hashable]] = set()
        closers: dict[tuple[c.Hashable, c.Hashable], int] = {}
        connects: dict[tuple[c.Hashable, c.Hashable], int] = {}

        for record in self._subscription_log:
            key = (record.receiver_id, record.sender_id)

            if record.action in (
                SUBSCRIPTION_CONNECTED,
                SUBSCRIPTION_CONNECTED_ROLLED_BACK,
            ):
                if record.action == SUBSCRIPTION_CONNECTED:
                    model.add(key)
                    connects[key] = record.sequence
                else:
                    model.discard(key)
                    closers[key] = record.sequence
            else:
                model.discard(key)
                closers[key] = record.sequence

        live = self._live_subscriptions()
        unexpected = set(model - live)
        missing_close = tuple(
            connects[key]
            for key in sorted(unexpected, key=repr)
            if key not in closers
        )

        evidence = {failure.record.sequence for failure in self._subscription_failures}
        evidence.update(missing_close)

        return SubscriptionAuditReport(
            records=self.subscription_log,
            live=tuple(sorted(live, key=repr)),
            missing_evidence=tuple(sorted(evidence)),
            unrecorded_live=tuple(sorted(live - model, key=repr)),
            unexpected_connections=tuple(sorted(unexpected, key=repr)),
        )

    def _live_subscriptions(self) -> set[tuple[c.Hashable, c.Hashable]]:
        """Return the receiver/sender pairs currently held in bookkeeping.

        Empty buckets left behind by partial disconnects are ignored, and
        weak references that are already dead count as disconnected.
        """
        live = set()

        for receiver_id, sender_ids in self._by_receiver.items():
            receiver = self.receivers.get(receiver_id)

            if receiver is None or (
                isinstance(receiver, weakref.ref) and receiver() is None
            ):
                continue

            for sender_id in sender_ids:
                live.add((receiver_id, sender_id))

        return live

    def _notify_subscription(self, change: SubscriptionChange) -> None:
        """Deliver *change* to :attr:`subscription_changed`, if connected.

        The record is logged before this is called. A failing audit receiver
        must not change or undo the subscription state, so its exception is
        kept as a :class:`SubscriptionAuditFailure` instead of propagating.
        """
        audit_signal = self.__dict__.get("subscription_changed")

        if audit_signal is None or not audit_signal.receivers:
            return

        try:
            audit_signal.send(self, change=change)
        except Exception as error:
            self._subscription_failures.append(
                SubscriptionAuditFailure(
                    record=change,
                    exception_type=_exception_name(error),
                    exception_message=str(error),
                )
            )

    def _record_subscription(
        self,
        action: str,
        receiver_id: c.Hashable,
        sender_id: c.Hashable,
        *,
        receiver_label: tuple[str, str] | None = None,
        sender_label: tuple[str, str] | None = None,
        weak: bool = False,
        reason: str | None = None,
    ) -> SubscriptionChange:
        """Build and log a relation change.

        Labels are looked up by identifier rather than by object, so a
        collection callback can log a relation whose receiver has already
        been released. If no label was saved, the record only says that the
        object is unavailable.
        """
        if receiver_label is None:
            receiver_label = self._receiver_labels.get(
                receiver_id, ("unavailable", "unavailable")
            )
            weak = self._weak_receivers.get(receiver_id, weak)

        if sender_label is None:
            if sender_id == ANY_ID:
                sender_label = ("any", "ANY")
            else:
                sender_label = self._sender_labels.get(
                    sender_id, ("unavailable", "unavailable")
                )

        self._subscription_sequence += 1
        change = SubscriptionChange(
            sequence=self._subscription_sequence,
            action=action,
            receiver_id=receiver_id,
            sender_id=sender_id,
            receiver_kind=receiver_label[0],
            receiver_name=receiver_label[1],
            sender_kind=sender_label[0],
            sender_name=sender_label[1],
            weak=weak,
            reason=reason,
            timestamp=time.monotonic(),
        )
        self._subscription_log.append(change)
        self._notify_subscription(change)
        return change

    def connect(self, receiver: F, sender: t.Any = ANY, weak: bool = True) -> F:
        """Connect ``receiver`` to be called when the signal is sent by
        ``sender``.

        :param receiver: The callable to call when :meth:`send` is called with
            the given ``sender``, passing ``sender`` as a positional argument
            along with any extra keyword arguments.
        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender. A receiver may be connected
            to multiple senders by calling :meth:`connect` multiple times.
        :param weak: Track the receiver with a :mod:`weakref`. The receiver will
            be automatically disconnected when it is garbage collected. When
            connecting a receiver defined within a function, set to ``False``,
            otherwise it will be disconnected when the function scope ends.
        """
        receiver_id = make_id(receiver)
        sender_id = ANY_ID if sender is ANY else make_id(sender)

        if weak:
            self.receivers[receiver_id] = make_ref(
                receiver, self._make_cleanup_receiver(receiver_id)
            )
        else:
            self.receivers[receiver_id] = receiver

        self._by_sender[sender_id].add(receiver_id)
        self._by_receiver[receiver_id].add(sender_id)

        if sender is not ANY and sender_id not in self._weak_senders:
            # store a cleanup for weakref-able senders
            try:
                self._weak_senders[sender_id] = make_ref(
                    sender, self._make_cleanup_sender(sender_id)
                )
            except TypeError:
                pass

        receiver_label = _describe(receiver)
        sender_label = _describe(sender)
        self._receiver_labels[receiver_id] = receiver_label
        self._sender_labels[sender_id] = sender_label
        self._weak_receivers[receiver_id] = weak
        self._record_subscription(
            SUBSCRIPTION_CONNECTED,
            receiver_id,
            sender_id,
            receiver_label=receiver_label,
            sender_label=sender_label,
            weak=weak,
        )

        if "receiver_connected" in self.__dict__ and self.receiver_connected.receivers:
            try:
                self.receiver_connected.send(
                    self, receiver=receiver, sender=sender, weak=weak
                )
            except TypeError:
                # TODO no explanation or test for this
                self._disconnect(
                    receiver_id,
                    sender_id,
                    action=SUBSCRIPTION_CONNECTED_ROLLED_BACK,
                )
                raise

        return receiver

    def connect_via(self, sender: t.Any, weak: bool = False) -> c.Callable[[F], F]:
        """Connect the decorated function to be called when the signal is sent
        by ``sender``.

        The decorated function will be called when :meth:`send` is called with
        the given ``sender``, passing ``sender`` as a positional argument along
        with any extra keyword arguments.

        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender. A receiver may be connected
            to multiple senders by calling :meth:`connect` multiple times.
        :param weak: Track the receiver with a :mod:`weakref`. The receiver will
            be automatically disconnected when it is garbage collected. When
            connecting a receiver defined within a function, set to ``False``,
            otherwise it will be disconnected when the function scope ends.=

        .. versionadded:: 1.1
        """

        def decorator(fn: F) -> F:
            self.connect(fn, sender, weak)
            return fn

        return decorator

    @contextmanager
    def connected_to(
        self, receiver: c.Callable[..., t.Any], sender: t.Any = ANY
    ) -> c.Generator[None, None, None]:
        """A context manager that temporarily connects ``receiver`` to the
        signal while a ``with`` block executes. When the block exits, the
        receiver is disconnected. Useful for tests.

        :param receiver: The callable to call when :meth:`send` is called with
            the given ``sender``, passing ``sender`` as a positional argument
            along with any extra keyword arguments.
        :param sender: Any object or :data:`ANY`. ``receiver`` will only be
            called when :meth:`send` is called with this sender. If ``ANY``, the
            receiver will be called for any sender.

        .. versionadded:: 1.1
        """
        self.connect(receiver, sender=sender, weak=False)

        try:
            yield None
        finally:
            self.disconnect(receiver)

    @contextmanager
    def muted(self) -> c.Generator[None, None, None]:
        """A context manager that temporarily disables the signal. No receivers
        will be called if the signal is sent, until the ``with`` block exits.
        Useful for tests.
        """
        self.is_muted = True

        try:
            yield None
        finally:
            self.is_muted = False

    def send(
        self,
        sender: t.Any | None = None,
        /,
        *,
        _async_wrapper: c.Callable[
            [c.Callable[..., c.Coroutine[t.Any, t.Any, t.Any]]], c.Callable[..., t.Any]
        ]
        | None = None,
        **kwargs: t.Any,
    ) -> list[tuple[c.Callable[..., t.Any], t.Any]]:
        """Call all receivers that are connected to the given ``sender``
        or :data:`ANY`. Each receiver is called with ``sender`` as a positional
        argument along with any extra keyword arguments. Return a list of
        ``(receiver, return value)`` tuples.

        The order receivers are called is undefined, but can be influenced by
        setting :attr:`set_class`.

        If a receiver raises an exception, that exception will propagate up.
        This makes debugging straightforward, with an assumption that correctly
        implemented receivers will not raise.

        :param sender: Call receivers connected to this sender, in addition to
            those connected to :data:`ANY`.
        :param _async_wrapper: Will be called on any receivers that are async
            coroutines to turn them into sync callables. For example, could run
            the receiver with an event loop.
        :param kwargs: Extra keyword arguments to pass to each receiver.

        .. versionchanged:: 1.7
            Added the ``_async_wrapper`` argument.
        """
        if self.is_muted:
            return []

        results = []

        for receiver in self.receivers_for(sender):
            if iscoroutinefunction(receiver):
                if _async_wrapper is None:
                    raise RuntimeError("Cannot send to a coroutine function.")

                result = _async_wrapper(receiver)(sender, **kwargs)
            else:
                result = receiver(sender, **kwargs)

            results.append((receiver, result))

        return results

    async def send_async(
        self,
        sender: t.Any | None = None,
        /,
        *,
        _sync_wrapper: c.Callable[
            [c.Callable[..., t.Any]], c.Callable[..., c.Coroutine[t.Any, t.Any, t.Any]]
        ]
        | None = None,
        **kwargs: t.Any,
    ) -> list[tuple[c.Callable[..., t.Any], t.Any]]:
        """Await all receivers that are connected to the given ``sender``
        or :data:`ANY`. Each receiver is called with ``sender`` as a positional
        argument along with any extra keyword arguments. Return a list of
        ``(receiver, return value)`` tuples.

        The order receivers are called is undefined, but can be influenced by
        setting :attr:`set_class`.

        If a receiver raises an exception, that exception will propagate up.
        This makes debugging straightforward, with an assumption that correctly
        implemented receivers will not raise.

        :param sender: Call receivers connected to this sender, in addition to
            those connected to :data:`ANY`.
        :param _sync_wrapper: Will be called on any receivers that are sync
            callables to turn them into async coroutines. For example,
            could call the receiver in a thread.
        :param kwargs: Extra keyword arguments to pass to each receiver.

        .. versionadded:: 1.7
        """
        if self.is_muted:
            return []

        results = []

        for receiver in self.receivers_for(sender):
            if not iscoroutinefunction(receiver):
                if _sync_wrapper is None:
                    raise RuntimeError("Cannot send to a non-coroutine function.")

                result = await _sync_wrapper(receiver)(sender, **kwargs)
            else:
                result = await receiver(sender, **kwargs)

            results.append((receiver, result))

        return results

    def has_receivers_for(self, sender: t.Any) -> bool:
        """Check if there is at least one receiver that will be called with the
        given ``sender``. A receiver connected to :data:`ANY` will always be
        called, regardless of sender. Does not check if weakly referenced
        receivers are still live. See :meth:`receivers_for` for a stronger
        search.

        :param sender: Check for receivers connected to this sender, in addition
            to those connected to :data:`ANY`.
        """
        if not self.receivers:
            return False

        if self._by_sender[ANY_ID]:
            return True

        if sender is ANY:
            return False

        return make_id(sender) in self._by_sender

    def receivers_for(
        self, sender: t.Any
    ) -> c.Generator[c.Callable[..., t.Any], None, None]:
        """Yield each receiver to be called for ``sender``, in addition to those
        to be called for :data:`ANY`. Weakly referenced receivers that are not
        live will be disconnected and skipped.

        :param sender: Yield receivers connected to this sender, in addition
            to those connected to :data:`ANY`.
        """
        # TODO: test receivers_for(ANY)
        if not self.receivers:
            return

        sender_id = make_id(sender)

        if sender_id in self._by_sender:
            ids = self._by_sender[ANY_ID] | self._by_sender[sender_id]
        else:
            ids = self._by_sender[ANY_ID].copy()

        for receiver_id in ids:
            receiver = self.receivers.get(receiver_id)

            if receiver is None:
                continue

            if isinstance(receiver, weakref.ref):
                strong = receiver()

                if strong is None:
                    self._disconnect(
                        receiver_id,
                        ANY_ID,
                        action=SUBSCRIPTION_RECEIVER_COLLECTED,
                        reason=REASON_WEAK_RECEIVER,
                    )
                    continue

                yield strong
            else:
                yield receiver

    def disconnect(self, receiver: c.Callable[..., t.Any], sender: t.Any = ANY) -> None:
        """Disconnect ``receiver`` from being called when the signal is sent by
        ``sender``.

        :param receiver: A connected receiver callable.
        :param sender: Disconnect from only this sender. By default, disconnect
            from all senders.
        """
        sender_id: c.Hashable

        if sender is ANY:
            sender_id = ANY_ID
        else:
            sender_id = make_id(sender)

        receiver_id = make_id(receiver)
        self._disconnect(receiver_id, sender_id)

        if (
            "receiver_disconnected" in self.__dict__
            and self.receiver_disconnected.receivers
        ):
            self.receiver_disconnected.send(self, receiver=receiver, sender=sender)

    def _disconnect(
        self,
        receiver_id: c.Hashable,
        sender_id: c.Hashable,
        *,
        action: str = SUBSCRIPTION_DISCONNECTED,
        reason: str | None = None,
    ) -> bool:
        removed = False

        if sender_id == ANY_ID:
            sender_ids = set(self._by_receiver.get(receiver_id, ()))

            if self._by_receiver.pop(receiver_id, None) is not None:
                for bucket in self._by_sender.values():
                    bucket.discard(receiver_id)

            self.receivers.pop(receiver_id, None)

            for recorded_sender_id in sender_ids:
                self._record_subscription(
                    action,
                    receiver_id,
                    recorded_sender_id,
                    reason=reason,
                )
                removed = True

        else:
            if receiver_id not in self._by_sender.get(sender_id, ()):
                return False

            self._by_sender[sender_id].discard(receiver_id)
            self._by_receiver[receiver_id].discard(sender_id)
            self._record_subscription(
                action,
                receiver_id,
                sender_id,
                reason=reason,
            )
            if not self._by_receiver.get(receiver_id):
                self._receiver_labels.pop(receiver_id, None)
                self._weak_receivers.pop(receiver_id, None)

            if not self._by_sender.get(sender_id):
                self._sender_labels.pop(sender_id, None)

            removed = True

        if removed and sender_id == ANY_ID:
            self._receiver_labels.pop(receiver_id, None)
            self._weak_receivers.pop(receiver_id, None)

            for recorded_sender_id in sender_ids:
                if not self._by_sender.get(recorded_sender_id):
                    self._sender_labels.pop(recorded_sender_id, None)

        return removed

    def _make_cleanup_receiver(
        self, receiver_id: c.Hashable
    ) -> c.Callable[[weakref.ref[c.Callable[..., t.Any]]], None]:
        """Create a callback function to disconnect a weakly referenced
        receiver when it is garbage collected.
        """

        def cleanup(ref: weakref.ref[c.Callable[..., t.Any]]) -> None:
            # If the interpreter is shutting down, disconnecting can result in a
            # weird ignored exception. Don't call it in that case.
            if not sys.is_finalizing():
                self._disconnect(
                    receiver_id,
                    ANY_ID,
                    action=SUBSCRIPTION_RECEIVER_COLLECTED,
                    reason=REASON_WEAK_RECEIVER,
                )

        return cleanup

    def _make_cleanup_sender(
        self, sender_id: c.Hashable
    ) -> c.Callable[[weakref.ref[t.Any]], None]:
        """Create a callback function to disconnect all receivers for a weakly
        referenced sender when it is garbage collected.
        """
        assert sender_id != ANY_ID

        def cleanup(ref: weakref.ref[t.Any]) -> None:
            self._weak_senders.pop(sender_id, None)

            if sys.is_finalizing():
                for receiver_id in self._by_sender.pop(sender_id, ()):
                    self._by_receiver[receiver_id].discard(sender_id)

                return

            for receiver_id in self._by_sender.pop(sender_id, ()):
                self._by_receiver[receiver_id].discard(sender_id)
                self._record_subscription(
                    SUBSCRIPTION_SENDER_COLLECTED,
                    receiver_id,
                    sender_id,
                    reason=REASON_WEAK_SENDER,
                )

        return cleanup

    def _cleanup_bookkeeping(self) -> None:
        """Prune unused sender/receiver bookkeeping. Not threadsafe.

        Connecting & disconnecting leaves behind a small amount of bookkeeping
        data. Typical workloads using Blinker, for example in most web apps,
        Flask, CLI scripts, etc., are not adversely affected by this
        bookkeeping.

        With a long-running process performing dynamic signal routing with high
        volume, e.g. connecting to function closures, senders are all unique
        object instances. Doing all of this over and over may cause memory usage
        to grow due to extraneous bookkeeping. (An empty ``set`` for each stale
        sender/receiver pair.)

        This method will prune that bookkeeping away, with the caveat that such
        pruning is not threadsafe. The risk is that cleanup of a fully
        disconnected receiver/sender pair occurs while another thread is
        connecting that same pair. If you are in the highly dynamic, unique
        receiver/sender situation that has lead you to this method, that failure
        mode is perhaps not a big deal for you.
        """
        for mapping in (self._by_sender, self._by_receiver):
            for ident, bucket in list(mapping.items()):
                if not bucket:
                    mapping.pop(ident, None)

    def _clear_state(self) -> None:
        """Disconnect all receivers and senders. Useful for tests."""
        self._weak_senders.clear()
        self.receivers.clear()
        self._by_sender.clear()
        self._by_receiver.clear()
        self._receiver_labels.clear()
        self._sender_labels.clear()
        self._weak_receivers.clear()
        self._subscription_log.clear()
        self._subscription_failures.clear()
        self._subscription_sequence = 0


class NamedSignal(Signal):
    """A named generic notification emitter. The name is not used by the signal
    itself, but matches the key in the :class:`Namespace` that it belongs to.

    :param name: The name of the signal within the namespace.
    :param doc: The docstring for the signal.
    """

    def __init__(self, name: str, doc: str | None = None) -> None:
        super().__init__(doc)

        #: The name of this signal.
        self.name: str = name

    def __repr__(self) -> str:
        base = super().__repr__()
        return f"{base[:-1]}; {self.name!r}>"  # noqa: E702


class Namespace(dict[str, NamedSignal]):
    """A dict mapping names to signals."""

    def signal(self, name: str, doc: str | None = None) -> NamedSignal:
        """Return the :class:`NamedSignal` for the given ``name``, creating it
        if required. Repeated calls with the same name return the same signal.

        :param name: The name of the signal.
        :param doc: The docstring of the signal.
        """
        if name not in self:
            self[name] = NamedSignal(name, doc)

        return self[name]


class _PNamespaceSignal(t.Protocol):
    def __call__(self, name: str, doc: str | None = None) -> NamedSignal: ...


default_namespace: Namespace = Namespace()
"""A default :class:`Namespace` for creating named signals. :func:`signal`
creates a :class:`NamedSignal` in this namespace.
"""

signal: _PNamespaceSignal = default_namespace.signal
"""Return a :class:`NamedSignal` in :data:`default_namespace` with the given
``name``, creating it if required. Repeated calls with the same name return the
same signal.
"""
