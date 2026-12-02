# Licensed under the LGPL: https://www.gnu.org/licenses/old-licenses/lgpl-2.1.en.html
# For details: https://github.com/pylint-dev/astroid/blob/main/LICENSE
# Copyright (c) https://github.com/pylint-dev/astroid/blob/main/CONTRIBUTORS.txt

"""Various context related utilities, including inference and call contexts."""

from __future__ import annotations

import contextlib
import itertools
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

from astroid.typing import InferenceResult, SuccessfulInferenceResult
from astroid.util import UninferableBase

if TYPE_CHECKING:
    from astroid import constraint, nodes

_InferenceCache = dict[
    tuple["nodes.NodeNG", str | None, str | None, str | None], Sequence["nodes.NodeNG"]
]

_INFERENCE_CACHE: _InferenceCache = {}

_InferenceCacheKey = tuple["nodes.NodeNG", str | None, str | None, str | None]


class InferenceOutcome(Enum):
    """How a bounded inference request ended.

    ``PROVEN`` means that at least one concrete result was produced and the
    request did not run out of budget.  ``BUDGET_EXHAUSTED`` means that the
    request stopped because the work budget was spent; concrete results seen
    before that point are still available on the report.  ``UNINFERABLE``
    means the request finished without proving any concrete value, either
    because inference failed or because every branch was unknown.
    """

    PROVEN = "proven"
    BUDGET_EXHAUSTED = "budget-exhausted"
    UNINFERABLE = "uninferable"


class InferenceBudget:
    """Work allowance declared by the outermost inference request.

    The budget is shared by every context clone created while serving the
    request.  Work is charged according to one rule, independently of the
    order in which branches happen to be visited:

    * entering an inference call costs one unit for the cache probe;
    * every inferred result costs one unit, whether it was computed or read
      from the inference cache;
    * a completed cache hit therefore costs ``1 + number of cached results``.

    A fresh request gets a fresh budget.  The inference cache itself is global
    and may be reused, but a cached result is still charged to the request
    that reads it, so a later request never inherits an earlier request's
    spent allowance.
    """

    _ids = itertools.count()

    def __init__(self, max_work: int | None = None, *, name: str | None = None) -> None:
        if max_work is not None and max_work < 0:
            raise ValueError("max_work must be non-negative or None")
        self.max_work = max_work
        """Maximum number of work units, or ``None`` for no limit."""
        self.name = name
        self.request_id = next(InferenceBudget._ids)
        self._work = 0
        self._exhausted = False
        self.outcome: InferenceOutcome | None = None
        self.nodes_entered = 0
        self.results_yielded = 0
        self.cache_probes = 0
        self.cache_hits = 0
        self.cached_results = 0

    @property
    def limit(self) -> int | None:
        """Alias for :attr:`max_work`."""
        return self.max_work

    @property
    def work(self) -> int:
        """Number of work units charged so far."""
        return self._work

    @property
    def work_units(self) -> int:
        """Number of work units charged so far."""
        return self._work

    @property
    def remaining(self) -> int | None:
        """Remaining work units, or ``None`` when unlimited."""
        if self.max_work is None:
            return None
        return max(self.max_work - self._work, 0)

    @property
    def exhausted(self) -> bool:
        """Whether this budget ran out."""
        return self._exhausted

    def charge(self, units: int = 1) -> bool:
        """Try to charge *units* work.

        Return ``False`` and mark the budget exhausted when the charge would
        exceed the limit.  Nothing is charged in that case.  Once exhausted
        the budget stays exhausted, so further charging also returns
        ``False``.
        """
        if units < 0:
            raise ValueError("units must be non-negative")
        if units == 0:
            return not self._exhausted
        if self._exhausted:
            return False
        if self.max_work is not None and self._work + units > self.max_work:
            self._exhausted = True
            return False
        self._work += units
        return True

    # ``reserve`` is an explicit all-or-nothing name for callers that serve a
    # group of cached results as one unit.
    reserve = charge

    def exhaust(self) -> None:
        """Mark the budget exhausted without charging anything."""
        self._exhausted = True

    def mark_outcome(self, outcome: InferenceOutcome) -> None:
        """Record the final outcome of the request that owns this budget."""
        self.outcome = outcome

    def snapshot(self) -> dict[str, Any]:
        """Return a JSON-friendly view of the budget counters."""
        return {
            "request_id": self.request_id,
            "name": self.name,
            "max_work": self.max_work,
            "work_units": self.work_units,
            "remaining": self.remaining,
            "exhausted": self.exhausted,
            "outcome": self.outcome.value if self.outcome else None,
            "nodes_entered": self.nodes_entered,
            "results_yielded": self.results_yielded,
            "cache_probes": self.cache_probes,
            "cache_hits": self.cache_hits,
            "cached_results": self.cached_results,
        }

    def __repr__(self) -> str:
        return (
            f"InferenceBudget(request_id={self.request_id}, "
            f"max_work={self.max_work}, work_units={self.work_units})"
        )


@dataclass(frozen=True)
class InferenceEvent:
    """One observable step of a bounded inference request."""

    kind: str
    """``cache-miss``, ``cache-hit``, ``cache-stale``, ``path-blocked``,
    ``budget-exhausted`` or ``inference-error``."""
    node: object | None = None
    lookupname: str | None = None
    depth: int = 0
    results: int = 0
    cost: int = 0
    remaining: int | None = None
    source: str | None = None
    detail: str | None = None


class InferenceRecorder:
    """Collect :class:`InferenceEvent` objects for one request.

    A recorder attached to the outermost context is shared by all context
    clones, so the event stream covers the entire request.  It is deliberately
    passive: recording never changes which branch is taken.
    """

    __slots__ = ("events",)

    def __init__(self) -> None:
        self.events: list[InferenceEvent] = []

    def record(
        self,
        kind: str,
        *,
        node: object | None = None,
        lookupname: str | None = None,
        depth: int = 0,
        results: int = 0,
        cost: int = 0,
        remaining: int | None = None,
        source: str | None = None,
        detail: str | None = None,
    ) -> InferenceEvent:
        """Append an event and return it.

        Recording is passive: events never influence inference and the
        recorder does not consume work budget.
        """
        event = InferenceEvent(
            kind=kind,
            node=node,
            lookupname=lookupname,
            depth=depth,
            results=results,
            cost=cost,
            remaining=remaining,
            source=source,
            detail=detail,
        )
        self.events.append(event)
        return event

    def clear(self) -> None:
        """Forget all recorded events."""
        self.events.clear()

    def kinds(self) -> tuple[str, ...]:
        """Return the recorded event kinds in order."""
        return tuple(event.kind for event in self.events)

    def nodes(self) -> tuple[object, ...]:
        """Return the distinct nodes that produced an entry event."""
        seen: dict[int, object] = {}
        for event in self.events:
            if event.kind in {"cache-miss", "cache-hit", "cache-stale"}:
                if event.node is not None:
                    seen.setdefault(id(event.node), event.node)
        return tuple(seen.values())

    def __iter__(self) -> Iterator[InferenceEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def __bool__(self) -> bool:
        # An empty recorder is still a recorder.  Without this, ``recorder or
        # fallback`` would silently swap it for a fresh one.
        return True


@dataclass(frozen=True)
class InferenceCacheRecord:
    """Provenance stored next to a global inference-cache entry."""

    results: tuple[InferenceResult, ...]
    complete: bool
    outcome: InferenceOutcome
    work_units: int
    request_id: int | None


_INFERENCE_PROVENANCE: dict[_InferenceCacheKey, InferenceCacheRecord] = {}


def _invalidate_cache() -> None:
    _INFERENCE_CACHE.clear()
    _INFERENCE_PROVENANCE.clear()


def _result_outcome(
    results: Sequence[InferenceResult],
    *,
    exhausted: bool,
    error: BaseException | None = None,
) -> InferenceOutcome:
    if exhausted:
        return InferenceOutcome.BUDGET_EXHAUSTED
    if any(not isinstance(result, UninferableBase) for result in results):
        return InferenceOutcome.PROVEN
    return InferenceOutcome.UNINFERABLE


def _describe_cache_record(record: InferenceCacheRecord | None) -> str | None:
    if record is None:
        return None
    return (
        f"complete={record.complete} outcome={record.outcome.value} "
        f"work_units={record.work_units} request_id={record.request_id}"
    )


@dataclass(frozen=True)
class InferenceReport:
    """The conclusion of one bounded inference request."""

    node: object
    results: tuple[InferenceResult, ...]
    outcome: InferenceOutcome
    budget: InferenceBudget
    events: tuple[InferenceEvent, ...] = ()
    error: BaseException | None = None

    @property
    def proven_results(self) -> tuple[InferenceResult, ...]:
        """Concrete results proven before inference stopped."""
        return tuple(
            result
            for result in self.results
            if not isinstance(result, UninferableBase)
        )

    @property
    def uninferable_results(self) -> tuple[InferenceResult, ...]:
        """Unknown results yielded before inference stopped."""
        return tuple(
            result for result in self.results if isinstance(result, UninferableBase)
        )

    @property
    def work_units(self) -> int:
        """Work charged to this request."""
        return self.budget.work_units

    @property
    def cache_hits(self) -> int:
        """Number of completed cache hits served to this request."""
        return self.budget.cache_hits

    @property
    def exhausted(self) -> bool:
        """Whether the request ran out of budget."""
        return self.budget.exhausted

    @property
    def complete(self) -> bool:
        """Whether inference finished without error or unknown branches."""
        return (
            self.error is None
            and not self.exhausted
            and not self.uninferable_results
        )

    @property
    def evidence(self) -> tuple[InferenceEvent, ...]:
        """Alias for :attr:`events`."""
        return self.events


class InferenceContext:
    """Provide context for inference.

    Store already inferred nodes to save time
    Account for already visited nodes to stop infinite recursion
    """

    __slots__ = (
        "_budget",
        "_nodes_inferred",
        "_recorder",
        "boundnode",
        "callcontext",
        "constraints",
        "extra_context",
        "lookupname",
        "path",
    )

    max_inferred = 100

    def __init__(
        self,
        path: set[tuple[nodes.NodeNG, str | None]] | None = None,
        nodes_inferred: list[int] | None = None,
        budget: InferenceBudget | None = None,
        recorder: InferenceRecorder | None = None,
    ) -> None:
        if nodes_inferred is None:
            self._nodes_inferred = [0]
        else:
            self._nodes_inferred = nodes_inferred

        self._budget = budget
        self._recorder = recorder

        self.path = path or set()
        """Path of visited nodes and their lookupname.

        Currently this key is ``(node, context.lookupname)``
        """
        self.lookupname: str | None = None
        """The original name of the node.

        e.g.
        foo = 1
        The inference of 'foo' is nodes.Const(1) but the lookup name is 'foo'
        """
        self.callcontext: CallContext | None = None
        """The call arguments and keywords for the given context."""
        self.boundnode: SuccessfulInferenceResult | None = None
        """The bound node of the given context.

        e.g. the bound node of object.__new__(cls) is the object node
        """
        self.extra_context: dict[SuccessfulInferenceResult, InferenceContext] = {}
        """Context that needs to be passed down through call stacks for call arguments."""

        self.constraints: dict[str, dict[nodes.NodeNG, set[constraint.Constraint]]] = {}
        """The constraints on nodes."""

    @property
    def nodes_inferred(self) -> int:
        """
        Number of nodes inferred in this context and all its clones/descendents.

        Wrap inner value in a mutable cell to allow for mutating a class
        variable in the presence of __slots__
        """
        return self._nodes_inferred[0]

    @nodes_inferred.setter
    def nodes_inferred(self, value: int) -> None:
        self._nodes_inferred[0] = value

    @property
    def inferred(self) -> _InferenceCache:
        """
        Inferred node contexts to their mapped results.

        Currently the key is ``(node, lookupname, callcontext, boundnode)``
        and the value is tuple of the inferred results
        """
        return _INFERENCE_CACHE

    @property
    def budget(self) -> InferenceBudget | None:
        """The work budget declared by the outermost request, if any."""
        return self._budget

    @property
    def recorder(self) -> InferenceRecorder | None:
        """The event recorder shared by the request, if any."""
        return self._recorder

    def begin_request(
        self,
        max_work: int | None = None,
        *,
        recorder: InferenceRecorder | None = None,
        name: str | None = None,
    ) -> InferenceBudget:
        """Declare a fresh budget for this context and its clones.

        A fresh :class:`InferenceBudget` is always created, so calling this
        again starts an independent request that does not inherit work already
        charged to the previous one.
        """
        budget = InferenceBudget(max_work, name=name)
        self._budget = budget
        count_cell = self._nodes_inferred
        count_cell[0] = 0
        self._recorder = recorder
        self.path.clear()
        return budget

    def make_report(
        self,
        node: object,
        results: Sequence[InferenceResult],
        *,
        outcome: InferenceOutcome | None = None,
        error: BaseException | None = None,
        events: Sequence[InferenceEvent] | None = None,
    ) -> InferenceReport:
        """Build an :class:`InferenceReport` from results produced here.

        *events* defaults to everything the attached recorder saw.  Pass a
        slice to report on a single request when the recorder is reused.
        """
        budget = self._budget
        if budget is None:
            budget = InferenceBudget(None)
            self._budget = budget
        final = outcome
        if final is None:
            final = _result_outcome(results, exhausted=budget.exhausted, error=error)
        budget.mark_outcome(final)
        if events is None:
            events = self._recorder.events if self._recorder else ()
        return InferenceReport(
            node=node,
            results=tuple(results),
            outcome=final,
            budget=budget,
            events=tuple(events),
            error=error,
        )

    def push(self, node: nodes.NodeNG) -> bool:
        """Push node into inference path.

        Allows one to see if the given node has already
        been looked at for this inference context
        """
        name = self.lookupname
        if (node, name) in self.path:
            return True

        self.path.add((node, name))
        return False

    def clone(self) -> InferenceContext:
        """Clone inference path.

        For example, each side of a binary operation (BinOp)
        starts with the same context but diverge as each side is inferred
        so the InferenceContext will need be cloned
        """
        # XXX copy lookupname/callcontext ?
        # Bypass __init__: with __slots__ all attributes are written directly
        # below, so the conditionals/defaults in __init__ would be wasted work
        # on what is the hottest constructor in inference (~85k calls per
        # pandas/frame run, see #1115).
        clone = InferenceContext.__new__(InferenceContext)
        clone._nodes_inferred = self._nodes_inferred
        clone._budget = self._budget
        clone._recorder = self._recorder
        clone.path = self.path.copy()
        clone.lookupname = None
        clone.callcontext = self.callcontext
        clone.boundnode = self.boundnode
        clone.extra_context = self.extra_context
        clone.constraints = self.constraints.copy()
        return clone

    @contextlib.contextmanager
    def restore_path(self) -> Iterator[None]:
        path = set(self.path)
        yield
        self.path = path

    def is_empty(self) -> bool:
        return (
            not self.path
            and not self.nodes_inferred
            and not self.callcontext
            and not self.boundnode
            and not self.lookupname
            and not self.callcontext
            and not self.extra_context
            and not self.constraints
        )

    def __str__(self) -> str:
        import pprint  # pylint: disable=import-outside-toplevel

        state = (
            f"{field}={pprint.pformat(getattr(self, field), width=80 - len(field))}"
            for field in self.__slots__
        )
        return "{}({})".format(type(self).__name__, ",\n    ".join(state))


class CallContext:
    """Holds information for a call site."""

    __slots__ = ("args", "callee", "keywords")

    def __init__(
        self,
        args: list[nodes.NodeNG],
        keywords: list[nodes.Keyword] | None = None,
        callee: InferenceResult | None = None,
    ):
        self.args = args  # Call positional arguments
        if keywords:
            arg_value_pairs = [(arg.arg, arg.value) for arg in keywords]
        else:
            arg_value_pairs = []
        self.keywords = arg_value_pairs  # Call keyword arguments
        self.callee = callee  # Function being called


def copy_context(context: InferenceContext | None) -> InferenceContext:
    """Clone a context if given, or return a fresh context."""
    if context is not None:
        return context.clone()

    return InferenceContext()


def bind_context_to_node(
    context: InferenceContext | None, node: SuccessfulInferenceResult
) -> InferenceContext:
    """Give a context a boundnode
    to retrieve the correct function name or attribute value
    with from further inference.

    Do not use an existing context since the boundnode could then
    be incorrectly propagated higher up in the call stack.
    """
    context = copy_context(context)
    context.boundnode = node
    return context
