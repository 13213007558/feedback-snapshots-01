import ctypes
import gc
import math
import os
import sys
from threading import Lock, Thread
import time
import types
import weakref
from typing import (
    Any, Callable, Dict, Iterable, List, Literal, Optional, Sequence, Tuple,
    Type, TypeVar, Union,
)
import warnings

from . import values  # retain this import style for testability
from .context_managers import ExceptionCounter, InprogressTracker, Timer
from .metrics_core import Metric
from .registry import Collector, CollectorRegistry, REGISTRY
from .samples import Exemplar, Sample
from .utils import floatToGoString, INF
from .validation import (
    _validate_exemplar, _validate_labelnames, _validate_metric_name,
)

T = TypeVar('T', bound='MetricWrapperBase')
F = TypeVar("F", bound=Callable[..., Any])


def _build_full_name(metric_type, name, namespace, subsystem, unit):
    if not name:
        raise ValueError('Metric name should not be empty')
    full_name = ''
    if namespace:
        full_name += namespace + '_'
    if subsystem:
        full_name += subsystem + '_'
    full_name += name
    if metric_type == 'counter' and full_name.endswith('_total'):
        full_name = full_name[:-6]  # Munge to OpenMetrics.
    if unit and not full_name.endswith("_" + unit):
        full_name += "_" + unit
    if unit and metric_type in ('info', 'stateset'):
        raise ValueError('Metric name is of a type that cannot have a unit: ' + full_name)
    return full_name



def _get_use_created() -> bool:
    return os.environ.get("PROMETHEUS_DISABLE_CREATED_SERIES", 'False').lower() not in ('true', '1', 't')


_use_created = _get_use_created()


def disable_created_metrics():
    """Disable exporting _created metrics on counters, histograms, and summaries."""
    global _use_created
    _use_created = False


def enable_created_metrics():
    """Enable exporting _created metrics on counters, histograms, and summaries."""
    global _use_created
    _use_created = True


# Generation-safe lifecycle for labelled children.
#
# A labelled metric owns one child object per labelset in ``_metrics``.  When a
# label owner (for example a device in a rolling rollout) retires,
# :meth:`MetricWrapperBase.retire` detaches the labelset from the active map
# immediately so new scrapes never emit it, while keeping the child for a short
# retention window.  Re-registering the same labelset inside that window
# revives the *same* child, which keeps cumulative counts continuous and keeps
# updates through references the caller still holds.  Expired retired entries
# are reclaimed by a daemon sweeper or by :meth:`MetricWrapperBase.reclaim_retired`.
# A slow scrape that pinned the children through
# :meth:`MetricWrapperBase.label_snapshot` keeps its own references, so a
# collection in flight across a cutover renders one consistent generation.
DEFAULT_LABEL_RETIRE_GRACE = 0.75
LABEL_REAP_INTERVAL = 0.1


def _label_retire_grace_default() -> float:
    raw = os.environ.get('PROMETHEUS_LABEL_RETIRE_GRACE')
    if raw is None:
        return DEFAULT_LABEL_RETIRE_GRACE
    try:
        return max(0.0, float(raw))
    except ValueError:
        return DEFAULT_LABEL_RETIRE_GRACE


def _release_libc_heap() -> None:
    """Return freed glibc heap pages to the operating system on Linux.

    Refcounting and cyclic-GC already drop the Python objects; ``malloc_trim``
    additionally lets glibc hand free heap pages back so process RSS converges
    after a label-churn wave.  It is a no-op off Linux and never raises.
    """
    if not sys.platform.startswith('linux'):
        return
    try:
        libc = ctypes.CDLL('libc.so.6', use_errno=True)
        libc.malloc_trim(0)
    except Exception:
        pass


class _RetiredLabel:
    """A labelset that was gracefully retired and awaits reclamation."""

    __slots__ = ('key', 'child', 'retired_at', 'grace')

    def __init__(self, key: Tuple[str, ...], child: Any, grace: float) -> None:
        self.key = key
        self.child = child
        self.retired_at = time.monotonic()
        self.grace = grace

    def expired(self, now: Optional[float] = None) -> bool:
        if self.grace <= 0:
            return True
        if now is None:
            now = time.monotonic()
        return now - self.retired_at >= self.grace


class LabelGenerationSnapshot(Collector):
    """An immutable pin of a parent metric's active label children.

    The snapshot copies the ``(labelset, child)`` entries under the parent
    lock and then holds the child objects for as long as the snapshot exists.
    A slow collector or scrape can therefore render the generation it started
    with even while labels are retired and same-named labelsets are
    re-registered concurrently.  ``collect`` renders the pinned generation
    through the regular sample path, so the output is an ordinary
    :class:`~prometheus_client.metrics_core.Metric` family.
    """

    def __init__(self,
                 parent: 'MetricWrapperBase',
                 generation: int,
                 items: Tuple[Tuple[Tuple[str, ...], 'MetricWrapperBase'], ...]) -> None:
        self._parent = parent
        self.generation = generation
        self._items = items

    def labelsets(self) -> Tuple[Tuple[str, ...], ...]:
        """Return the label tuples captured by this generation."""
        return tuple(key for key, _ in self._items)

    def items(self) -> Tuple[Tuple[Tuple[str, ...], 'MetricWrapperBase'], ...]:
        """Return the captured ``(label tuple, child)`` pairs."""
        return self._items

    def collect(self) -> Iterable[Metric]:
        metric = self._parent._get_metric()
        labelnames = self._parent._labelnames
        for labels, child in self._items:
            series_labels = list(zip(labelnames, labels))
            for suffix, sample_labels, value, timestamp, exemplar, native_histogram_value in child._samples():
                metric.add_sample(
                    self._parent._name + suffix,
                    dict(series_labels + list(sample_labels.items())),
                    value,
                    timestamp,
                    exemplar,
                    native_histogram_value,
                )
        return [metric]


_label_parents: weakref.WeakSet = weakref.WeakSet()
_label_reaper_started = False
_label_reaper_start_lock = Lock()


def _sweep_label_parents() -> int:
    """Sweep expired retired labels across every live labelled parent."""
    purged = 0
    for parent in list(_label_parents):
        try:
            purged += parent._sweep_retired()
        except Exception:
            # The reaper must never perturb a serving process.
            pass
    if purged:
        gc.collect()
        _release_libc_heap()
    return purged


def _label_reaper_loop() -> None:
    while True:
        time.sleep(LABEL_REAP_INTERVAL)
        try:
            _sweep_label_parents()
        except Exception:
            pass


def _ensure_label_reaper() -> None:
    """Start the single process-wide daemon reaper on first labelled parent."""
    global _label_reaper_started
    if _label_reaper_started:
        return
    with _label_reaper_start_lock:
        if not _label_reaper_started:
            Thread(target=_label_reaper_loop, name='prometheus-label-reaper', daemon=True).start()
            _label_reaper_started = True


class MetricWrapperBase(Collector):
    _type: Optional[str] = None
    _reserved_labelnames: Sequence[str] = ()

    def _is_observable(self):
        # Whether this metric is observable, i.e.
        # * a metric without label names and values, or
        # * the child of a labelled metric.
        return not self._labelnames or (self._labelnames and self._labelvalues)

    def _raise_if_not_observable(self):
        # Functions that mutate the state of the metric, for example incrementing
        # a counter, will fail if the metric is not observable, because only if a
        # metric is observable will the value be initialized.
        if not self._is_observable():
            raise ValueError('%s metric is missing label values' % str(self._type))

    def _is_parent(self):
        return self._labelnames and not self._labelvalues

    def _get_metric(self):
        return Metric(self._name, self._documentation, self._type, self._unit)

    def describe(self) -> Iterable[Metric]:
        return [self._get_metric()]

    def collect(self) -> Iterable[Metric]:
        metric = self._get_metric()
        for suffix, labels, value, timestamp, exemplar, native_histogram_value in self._samples():
            metric.add_sample(self._name + suffix, labels, value, timestamp, exemplar, native_histogram_value)
        return [metric]

    def __str__(self) -> str:
        return f"{self._type}:{self._name}"

    def __repr__(self) -> str:
        metric_type = type(self)
        return f"{metric_type.__module__}.{metric_type.__name__}({self._name})"

    def __init__(self: T,
                 name: str,
                 documentation: str,
                 labelnames: Iterable[str] = (),
                 namespace: str = '',
                 subsystem: str = '',
                 unit: str = '',
                 registry: Optional[CollectorRegistry] = REGISTRY,
                 _labelvalues: Optional[Sequence[str]] = None,
                 ) -> None:

        self._original_name = name
        self._namespace = namespace
        self._subsystem = subsystem
        self._name = _build_full_name(self._type, name, namespace, subsystem, unit)
        self._labelnames = _validate_labelnames(self, labelnames)
        self._labelvalues = tuple(_labelvalues or ())
        self._kwargs: Dict[str, Any] = {}
        self._documentation = documentation
        self._unit = unit

        _validate_metric_name(self._name)

        if self._is_parent():
            # Prepare the fields needed for child metrics.
            self._lock = Lock()
            self._metrics: Dict[Sequence[str], T] = {}
            # Gracefully retired labelsets awaiting safe reclamation; see
            # retire()/labels()/reclaim_retired().
            self._retired: Dict[Tuple[str, ...], _RetiredLabel] = {}
            self._lifecycle_generation = 0
            _label_parents.add(self)
            _ensure_label_reaper()

        if self._is_observable():
            self._metric_init()

        if not self._labelvalues:
            # Register the multi-wrapper parent metric, or if a label-less metric, the whole shebang.
            if registry:
                registry.register(self)

    def labels(self: T, *labelvalues: object, **labelkwargs: object) -> T:
        """Return the child for the given labelset.

        All metrics can have labels, allowing grouping of related time series.
        Taking a counter as an example:

            from prometheus_client import Counter

            c = Counter('my_requests_total', 'HTTP Failures', ['method', 'endpoint'])
            c.labels('get', '/').inc()
            c.labels('post', '/submit').inc()

        Labels can also be provided as keyword arguments:

            from prometheus_client import Counter

            c = Counter('my_requests_total', 'HTTP Failures', ['method', 'endpoint'])
            c.labels(method='get', endpoint='/').inc()
            c.labels(method='post', endpoint='/submit').inc()

        See the best practices on [naming](http://prometheus.io/docs/practices/naming/)
        and [labels](http://prometheus.io/docs/practices/instrumentation/#use-labels).
        """
        if not self._labelnames:
            raise ValueError('No label names were set when constructing %s' % self)

        if self._labelvalues:
            raise ValueError('{} already has labels set ({}); can not chain calls to .labels()'.format(
                self,
                dict(zip(self._labelnames, self._labelvalues))
            ))

        if labelvalues and labelkwargs:
            raise ValueError("Can't pass both *args and **kwargs")

        if labelkwargs:
            if sorted(labelkwargs) != sorted(self._labelnames):
                raise ValueError('Incorrect label names')
            str_labelvalues = tuple(str(labelkwargs[l]) for l in self._labelnames)
        else:
            if len(labelvalues) != len(self._labelnames):
                raise ValueError('Incorrect label count')
            str_labelvalues = tuple(str(l) for l in labelvalues)

        # Lock-free fast path for existing active children; a miss re-checks
        # under the lock and may revive a labelset retired within its grace
        # window (same child object, so counts stay continuous).
        try:
            return self._metrics[str_labelvalues]
        except KeyError:
            pass

        now = time.monotonic()
        with self._lock:
            existing = self._metrics.get(str_labelvalues)
            if existing is not None:
                return existing

            retired = self._retired.pop(str_labelvalues, None)
            if retired is not None and not self._retired:
                # Release the retired map's (possibly large) hash table when
                # the last entry is revived instead of keeping it resident.
                self._retired = {}
            if retired is not None and not retired.expired(now):
                self._metrics[str_labelvalues] = retired.child
                self._lifecycle_generation += 1
                return retired.child

            if str_labelvalues not in self._metrics:

                original_name = getattr(self, '_original_name', self._name)
                namespace = getattr(self, '_namespace', '')
                subsystem = getattr(self, '_subsystem', '')
                unit = getattr(self, '_unit', '')

                child_kwargs = dict(self._kwargs) if self._kwargs else {}
                for k in ('namespace', 'subsystem', 'unit'):
                    child_kwargs.pop(k, None)

                self._metrics[str_labelvalues] = self.__class__(
                    original_name,
                    documentation=self._documentation,
                    labelnames=self._labelnames,
                    namespace=namespace,
                    subsystem=subsystem,
                    unit=unit,
                    _labelvalues=str_labelvalues,
                    **child_kwargs
                )
                self._lifecycle_generation += 1
            return self._metrics[str_labelvalues]

    def _validate_label_values(self, labelvalues: Tuple[Any, ...]) -> Tuple[str, ...]:
        if not self._labelnames:
            raise ValueError('No label names were set when constructing %s' % self)
        if len(labelvalues) != len(self._labelnames):
            raise ValueError('Incorrect label count (expected %d, got %s)' % (len(self._labelnames), labelvalues))
        return tuple(str(l) for l in labelvalues)

    def remove(self, *labelvalues: Any) -> None:
        """Remove the given labelset from the metric.

        This is a hard removal: the child is detached and dropped immediately,
        matching the historical contract (re-registering the same labelset
        starts a fresh zero-valued child).  For overlap-safe rollover with
        count continuity use :meth:`retire` instead.
        """
        if 'prometheus_multiproc_dir' in os.environ or 'PROMETHEUS_MULTIPROC_DIR' in os.environ:
            warnings.warn(
                "Removal of labels has not been implemented in  multi-process mode yet.",
                UserWarning)

        key = self._validate_label_values(labelvalues)
        with self._lock:
            self._metrics.pop(key, None)
            # A hard removal is absolute: cancel any pending graceful
            # retirement so the labelset cannot be revived afterwards.
            self._retired.pop(key, None)
            if not self._metrics:
                self._metrics = {}
            if not self._retired:
                self._retired = {}
            self._lifecycle_generation += 1

    def remove_by_labels(self, labels: dict[str, str]) -> None:
        """Remove all series whose labelset partially matches the given labels."""
        if 'prometheus_multiproc_dir' in os.environ or 'PROMETHEUS_MULTIPROC_DIR' in os.environ:
            warnings.warn(
                "Removal of labels has not been implemented in  multi-process mode yet.",
                UserWarning
            )

        if not self._labelnames:
            raise ValueError('No label names were set when constructing %s' % self)
        
        if not isinstance(labels, dict):
            raise TypeError("labels must be a dict of {label_name: label_value}")
    
        if not labels:
            return  # no operation
    
        invalid = [k for k in labels.keys() if k not in self._labelnames]
        if invalid:
            raise ValueError(
                'Unknown label names: %s; expected %s' % (invalid, self._labelnames)
            )
        
        pos_filter = {self._labelnames.index(k): str(v) for k, v in labels.items()}

        with self._lock:
            # list(...) to avoid "dictionary changed size during iteration"
            for lv in list(self._metrics.keys()):
                if all(lv[pos] == want for pos, want in pos_filter.items()):
                    # pop with default avoids KeyError if concurrently removed
                    self._metrics.pop(lv, None)
            for lv in list(self._retired.keys()):
                if all(lv[pos] == want for pos, want in pos_filter.items()):
                    self._retired.pop(lv, None)
            if not self._metrics:
                self._metrics = {}
            if not self._retired:
                self._retired = {}
            self._lifecycle_generation += 1
        

    def clear(self) -> None:
        """Remove all labelsets from the metric"""
        if not self._labelnames:
            return
        if 'prometheus_multiproc_dir' in os.environ or 'PROMETHEUS_MULTIPROC_DIR' in os.environ:
            warnings.warn(
                "Clearing labels has not been implemented in multi-process mode yet",
                UserWarning)
        with self._lock:
            self._metrics = {}
            self._retired = {}
            self._lifecycle_generation += 1

    def retire(self, *labelvalues: Any, grace: Optional[float] = None) -> T:
        """Gracefully retire the given labelset while the process keeps serving.

        The labelset is detached from the active child map immediately, so
        every collection that starts afterwards excludes it (retired labels
        never leak into new scrapes).  The child object is retained for
        ``grace`` seconds (defaults to ``PROMETHEUS_LABEL_RETIRE_GRACE`` or
        :data:`DEFAULT_LABEL_RETIRE_GRACE`).  Calling :meth:`labels` with the
        same values inside that window revives the *same* child: cumulative
        values are continuous across a same-name device cutover and increments
        applied through references the caller already holds are not lost.

        Expired entries are dropped by the process-wide reaper thread or by
        :meth:`reclaim_retired`; a slow scrape that pinned the child via
        :meth:`label_snapshot` keeps its own reference until it finishes.

        Returns the retired child.  Retiring an unknown labelset raises
        ``KeyError``; retiring an already retired labelset is idempotent.
        """
        if 'prometheus_multiproc_dir' in os.environ or 'PROMETHEUS_MULTIPROC_DIR' in os.environ:
            warnings.warn(
                "Retirement of labels has not been implemented in multi-process mode yet.",
                UserWarning)

        key = self._validate_label_values(labelvalues)
        grace_value = self._retire_grace(grace)
        with self._lock:
            child = self._metrics.pop(key, None)
            if child is None:
                existing = self._retired.get(key)
                if existing is not None:
                    return existing.child
                raise KeyError('Labelset %r is not registered on %s' % (key, self._name))
            self._retired[key] = _RetiredLabel(key, child, grace_value)
            self._lifecycle_generation += 1
            return child

    def retire_by_labels(self, labels: Dict[str, str], grace: Optional[float] = None) -> None:
        """Gracefully retire all active series partially matching ``labels``.

        Matching labelsets move to the retired set with the same retention
        window semantics as :meth:`retire`.
        """
        if 'prometheus_multiproc_dir' in os.environ or 'PROMETHEUS_MULTIPROC_DIR' in os.environ:
            warnings.warn(
                "Retirement of labels has not been implemented in multi-process mode yet.",
                UserWarning)

        if not self._labelnames:
            raise ValueError('No label names were set when constructing %s' % self)

        if not isinstance(labels, dict):
            raise TypeError("labels must be a dict of {label_name: label_value}")

        if not labels:
            return  # no operation

        invalid = [k for k in labels.keys() if k not in self._labelnames]
        if invalid:
            raise ValueError(
                'Unknown label names: %s; expected %s' % (invalid, self._labelnames)
            )

        pos_filter = {self._labelnames.index(k): str(v) for k, v in labels.items()}
        grace_value = self._retire_grace(grace)

        def matches(labelvalues: Sequence[str]) -> bool:
            return all(labelvalues[pos] == want for pos, want in pos_filter.items())

        with self._lock:
            for lv in list(self._metrics.keys()):
                if matches(lv):
                    child = self._metrics.pop(lv)
                    self._retired[lv] = _RetiredLabel(lv, child, grace_value)
            if not self._metrics:
                self._metrics = {}
            self._lifecycle_generation += 1

    def _retire_grace(self, grace: Optional[float]) -> float:
        if grace is None:
            return _label_retire_grace_default()
        return max(0.0, float(grace))

    def reclaim_retired(self, *, force: bool = False) -> int:
        """Reclaim retired label children and release their memory.

        Expired retired entries are dropped (``force=True`` drops every
        retired entry immediately).  Returns the number of entries reclaimed.
        When entries were freed this runs a cyclic-GC pass and, on Linux,
        ``malloc_trim(0)`` so resident memory returns towards the baseline.
        """
        now = time.monotonic()
        purged = 0
        with self._lock:
            for key in list(self._retired.keys()):
                entry = self._retired[key]
                if force or entry.expired(now):
                    del self._retired[key]
                    purged += 1
            if purged and not self._retired:
                # A drained dictionary still retains its (possibly very large)
                # hash table; replace it so the allocator can return those
                # pages instead of keeping them resident for the process life.
                self._retired = {}
            if purged:
                self._lifecycle_generation += 1
        if purged:
            gc.collect()
            _release_libc_heap()
        return purged

    def _sweep_retired(self) -> int:
        return self.reclaim_retired(force=False)

    def label_snapshot(self) -> LabelGenerationSnapshot:
        """Pin the current active label children as one consistent generation.

        The returned :class:`LabelGenerationSnapshot` is itself a collector
        and can be passed to :func:`prometheus_client.generate_latest` or
        iterated with ``collect()`` by a slow scrape.  It keeps the captured
        child objects alive until the snapshot is released, so a collection
        overlapping a retire/re-register cutover renders the generation it
        started from instead of mixing label generations.
        """
        if not self._labelnames or self._labelvalues:
            raise ValueError(
                'label_snapshot() is only available on a labelled metric parent: %s' % self)
        with self._lock:
            items = tuple((key, child) for key, child in self._metrics.items())
            generation = self._lifecycle_generation
        return LabelGenerationSnapshot(self, generation, items)

    def _samples(self) -> Iterable[Sample]:
        if self._is_parent():
            return self._multi_samples()
        else:
            return self._child_samples()

    def _multi_samples(self) -> Iterable[Sample]:
        with self._lock:
            metrics = self._metrics.copy()
        for labels, metric in metrics.items():
            series_labels = list(zip(self._labelnames, labels))
            for suffix, sample_labels, value, timestamp, exemplar, native_histogram_value in metric._samples():
                yield Sample(suffix, dict(series_labels + list(sample_labels.items())), value, timestamp, exemplar, native_histogram_value)

    def _child_samples(self) -> Iterable[Sample]:  # pragma: no cover
        raise NotImplementedError('_child_samples() must be implemented by %r' % self)

    def _metric_init(self):  # pragma: no cover
        """
        Initialize the metric object as a child, i.e. when it has labels (if any) set.

        This is factored as a separate function to allow for deferred initialization.
        """
        raise NotImplementedError('_metric_init() must be implemented by %r' % self)


class Counter(MetricWrapperBase):
    """A Counter tracks counts of events or running totals.

    Example use cases for Counters:
    - Number of requests processed
    - Number of items that were inserted into a queue
    - Total amount of data that a system has processed

    Counters can only go up (and be reset when the process restarts). If your use case can go down,
    you should use a Gauge instead.

    An example for a Counter:

        from prometheus_client import Counter

        c = Counter('my_failures_total', 'Description of counter')
        c.inc()     # Increment by 1
        c.inc(1.6)  # Increment by given value

    There are utilities to count exceptions raised:

        @c.count_exceptions()
        def f():
            pass

        with c.count_exceptions():
            pass

        # Count only one type of exception
        with c.count_exceptions(ValueError):
            pass
            
    You can also reset the counter to zero in case your logical "process" restarts
    without restarting the actual python process.

       c.reset()

    """
    _type = 'counter'

    def _metric_init(self) -> None:
        self._value = values.ValueClass(self._type, self._name, self._name + '_total', self._labelnames,
                                        self._labelvalues, self._documentation)
        self._created = time.time()

    def inc(self, amount: float = 1, exemplar: Optional[Dict[str, str]] = None) -> None:
        """Increment counter by the given amount."""
        self._raise_if_not_observable()
        if amount < 0:
            raise ValueError('Counters can only be incremented by non-negative amounts.')
        self._value.inc(amount)
        if exemplar:
            _validate_exemplar(exemplar)
            self._value.set_exemplar(Exemplar(exemplar, amount, time.time()))

    def reset(self) -> None:
        """Reset the counter to zero. Use this when a logical process restarts without restarting the actual python process."""
        self._value.set(0)
        self._created = time.time()

    def count_exceptions(self, exception: Union[Type[BaseException], Tuple[Type[BaseException], ...]] = Exception) -> ExceptionCounter:
        """Count exceptions in a block of code or function.

        Can be used as a function decorator or context manager.
        Increments the counter when an exception of the given
        type is raised up out of the code.
        """
        self._raise_if_not_observable()
        return ExceptionCounter(self, exception)

    def _child_samples(self) -> Iterable[Sample]:
        sample = Sample('_total', {}, self._value.get(), None, self._value.get_exemplar())
        if _use_created:
            return (
                sample,
                Sample('_created', {}, self._created, None, None)
            )
        return (sample,)


class Gauge(MetricWrapperBase):
    """Gauge metric, to report instantaneous values.

     Examples of Gauges include:
        - Inprogress requests
        - Number of items in a queue
        - Free memory
        - Total memory
        - Temperature

     Gauges can go both up and down.

        from prometheus_client import Gauge

        g = Gauge('my_inprogress_requests', 'Description of gauge')
        g.inc()      # Increment by 1
        g.dec(10)    # Decrement by given value
        g.set(4.2)   # Set to a given value

     There are utilities for common use cases:

        g.set_to_current_time()   # Set to current unixtime

        # Increment when entered, decrement when exited.
        @g.track_inprogress()
        def f():
            pass

        with g.track_inprogress():
            pass

     A Gauge can also take its value from a callback:

        d = Gauge('data_objects', 'Number of objects')
        my_dict = {}
        d.set_function(lambda: len(my_dict))
    """
    _type = 'gauge'
    _MULTIPROC_MODES = frozenset(('all', 'liveall', 'min', 'livemin', 'max', 'livemax', 'sum', 'livesum', 'mostrecent', 'livemostrecent'))
    _MOST_RECENT_MODES = frozenset(('mostrecent', 'livemostrecent'))

    def __init__(self,
                 name: str,
                 documentation: str,
                 labelnames: Iterable[str] = (),
                 namespace: str = '',
                 subsystem: str = '',
                 unit: str = '',
                 registry: Optional[CollectorRegistry] = REGISTRY,
                 _labelvalues: Optional[Sequence[str]] = None,
                 multiprocess_mode: Literal['all', 'liveall', 'min', 'livemin', 'max', 'livemax', 'sum', 'livesum', 'mostrecent', 'livemostrecent'] = 'all',
                 ):
        self._multiprocess_mode = multiprocess_mode
        if multiprocess_mode not in self._MULTIPROC_MODES:
            raise ValueError('Invalid multiprocess mode: ' + multiprocess_mode)
        super().__init__(
            name=name,
            documentation=documentation,
            labelnames=labelnames,
            namespace=namespace,
            subsystem=subsystem,
            unit=unit,
            registry=registry,
            _labelvalues=_labelvalues,
        )
        self._kwargs['multiprocess_mode'] = self._multiprocess_mode
        self._is_most_recent = self._multiprocess_mode in self._MOST_RECENT_MODES

    def _metric_init(self) -> None:
        self._value = values.ValueClass(
            self._type, self._name, self._name, self._labelnames, self._labelvalues,
            self._documentation, multiprocess_mode=self._multiprocess_mode
        )

    def inc(self, amount: float = 1) -> None:
        """Increment gauge by the given amount."""
        if self._is_most_recent:
            raise RuntimeError("inc must not be used with the mostrecent mode")
        self._raise_if_not_observable()
        self._value.inc(amount)

    def dec(self, amount: float = 1) -> None:
        """Decrement gauge by the given amount."""
        if self._is_most_recent:
            raise RuntimeError("dec must not be used with the mostrecent mode")
        self._raise_if_not_observable()
        self._value.inc(-amount)

    def set(self, value: float) -> None:
        """Set gauge to the given value."""
        self._raise_if_not_observable()
        if self._is_most_recent:
            self._value.set(float(value), timestamp=time.time())
        else:
            self._value.set(float(value))

    def set_to_current_time(self) -> None:
        """Set gauge to the current unixtime."""
        self.set(time.time())

    def track_inprogress(self) -> InprogressTracker:
        """Track inprogress blocks of code or functions.

        Can be used as a function decorator or context manager.
        Increments the gauge when the code is entered,
        and decrements when it is exited.
        """
        self._raise_if_not_observable()
        return InprogressTracker(self)

    def time(self) -> Timer:
        """Time a block of code or function, and set the duration in seconds.

        Can be used as a function decorator or context manager.
        """
        return Timer(self, 'set')

    def set_function(self, f: Callable[[], float]) -> None:
        """Call the provided function to return the Gauge value.

        The function must return a float, and may be called from
        multiple threads. All other methods of the Gauge become NOOPs.
        """

        self._raise_if_not_observable()

        def samples(_: Gauge) -> Iterable[Sample]:
            return (Sample('', {}, float(f()), None, None),)

        self._child_samples = types.MethodType(samples, self)  # type: ignore

    def _child_samples(self) -> Iterable[Sample]:
        return (Sample('', {}, self._value.get(), None, None),)


class Summary(MetricWrapperBase):
    """A Summary tracks the size and number of events.

    Example use cases for Summaries:
    - Response latency
    - Request size

    Example for a Summary:

        from prometheus_client import Summary

        s = Summary('request_size_bytes', 'Request size (bytes)')
        s.observe(512)  # Observe 512 (bytes)

    Example for a Summary using time:

        from prometheus_client import Summary

        REQUEST_TIME = Summary('response_latency_seconds', 'Response latency (seconds)')

        @REQUEST_TIME.time()
        def create_response(request):
          '''A dummy function'''
          time.sleep(1)

    Example for using the same Summary object as a context manager:

        with REQUEST_TIME.time():
            pass  # Logic to be timed
    """
    _type = 'summary'
    _reserved_labelnames = ['quantile']

    def _metric_init(self) -> None:
        self._count = values.ValueClass(self._type, self._name, self._name + '_count', self._labelnames,
                                        self._labelvalues, self._documentation)
        self._sum = values.ValueClass(self._type, self._name, self._name + '_sum', self._labelnames, self._labelvalues, self._documentation)
        self._created = time.time()

    def observe(self, amount: float) -> None:
        """Observe the given amount.

        The amount is usually positive or zero. Negative values are
        accepted but prevent current versions of Prometheus from
        properly detecting counter resets in the sum of
        observations. See
        https://prometheus.io/docs/practices/histograms/#count-and-sum-of-observations
        for details.
        """
        self._raise_if_not_observable()
        self._count.inc(1)
        self._sum.inc(amount)

    def time(self) -> Timer:
        """Time a block of code or function, and observe the duration in seconds.

        Can be used as a function decorator or context manager.
        """
        return Timer(self, 'observe')

    def _child_samples(self) -> Iterable[Sample]:
        samples = [
            Sample('_count', {}, self._count.get(), None, None),
            Sample('_sum', {}, self._sum.get(), None, None),
        ]
        if _use_created:
            samples.append(Sample('_created', {}, self._created, None, None))
        return tuple(samples)


class Histogram(MetricWrapperBase):
    """A Histogram tracks the size and number of events in buckets.

    You can use Histograms for aggregatable calculation of quantiles.

    Example use cases:
    - Response latency
    - Request size

    Example for a Histogram:

        from prometheus_client import Histogram

        h = Histogram('request_size_bytes', 'Request size (bytes)')
        h.observe(512)  # Observe 512 (bytes)

    Example for a Histogram using time:

        from prometheus_client import Histogram

        REQUEST_TIME = Histogram('response_latency_seconds', 'Response latency (seconds)')

        @REQUEST_TIME.time()
        def create_response(request):
          '''A dummy function'''
          time.sleep(1)

    Example of using the same Histogram object as a context manager:

        with REQUEST_TIME.time():
            pass  # Logic to be timed

    The default buckets are intended to cover a typical web/rpc request from milliseconds to seconds.
    They can be overridden by passing `buckets` keyword argument to `Histogram`.
    """
    _type = 'histogram'
    _reserved_labelnames = ['le']
    DEFAULT_BUCKETS = (.005, .01, .025, .05, .075, .1, .25, .5, .75, 1.0, 2.5, 5.0, 7.5, 10.0, INF)

    def __init__(self,
                 name: str,
                 documentation: str,
                 labelnames: Iterable[str] = (),
                 namespace: str = '',
                 subsystem: str = '',
                 unit: str = '',
                 registry: Optional[CollectorRegistry] = REGISTRY,
                 _labelvalues: Optional[Sequence[str]] = None,
                 buckets: Sequence[Union[float, str]] = DEFAULT_BUCKETS,
                 ):
        self._prepare_buckets(buckets)
        super().__init__(
            name=name,
            documentation=documentation,
            labelnames=labelnames,
            namespace=namespace,
            subsystem=subsystem,
            unit=unit,
            registry=registry,
            _labelvalues=_labelvalues,
        )
        self._kwargs['buckets'] = buckets

    def _prepare_buckets(self, source_buckets: Sequence[Union[float, str]]) -> None:
        buckets = [float(b) for b in source_buckets]
        if any(math.isnan(b) for b in buckets):
            raise ValueError('Buckets must not contain NaN')
        if any(not lower < upper for lower, upper in zip(buckets, buckets[1:])):
            # This is probably an error on the part of the user,
            # so raise rather than sorting for them.
            raise ValueError('Buckets not in strictly increasing order')
        if buckets and buckets[-1] != INF:
            buckets.append(INF)
        if len(buckets) < 2:
            raise ValueError('Must have at least two buckets')
        self._upper_bounds = buckets

    def _metric_init(self) -> None:
        self._buckets: List[values.ValueClass] = []
        self._created = time.time()
        bucket_labelnames = self._labelnames + ('le',)
        self._sum = values.ValueClass(self._type, self._name, self._name + '_sum', self._labelnames, self._labelvalues, self._documentation)
        for b in self._upper_bounds:
            self._buckets.append(values.ValueClass(
                self._type,
                self._name,
                self._name + '_bucket',
                bucket_labelnames,
                self._labelvalues + (floatToGoString(b),),
                self._documentation)
            )

    def observe(self, amount: float, exemplar: Optional[Dict[str, str]] = None) -> None:
        """Observe the given amount.

        The amount is usually positive or zero. Negative values are
        accepted but prevent current versions of Prometheus from
        properly detecting counter resets in the sum of
        observations. See
        https://prometheus.io/docs/practices/histograms/#count-and-sum-of-observations
        for details.

        NaN observations are counted in the +Inf bucket and make the sum NaN.
        """
        self._raise_if_not_observable()
        self._sum.inc(amount)
        for i, bound in enumerate(self._upper_bounds):
            if amount <= bound:
                self._buckets[i].inc(1)
                if exemplar:
                    _validate_exemplar(exemplar)
                    self._buckets[i].set_exemplar(Exemplar(exemplar, amount, time.time()))
                break
        else:
            self._buckets[-1].inc(1)

    def time(self) -> Timer:
        """Time a block of code or function, and observe the duration in seconds.

        Can be used as a function decorator or context manager.
        """
        return Timer(self, 'observe')

    def _child_samples(self) -> Iterable[Sample]:
        samples = []
        acc = 0.0
        for i, bound in enumerate(self._upper_bounds):
            acc += self._buckets[i].get()
            samples.append(Sample('_bucket', {'le': floatToGoString(bound)}, acc, None, self._buckets[i].get_exemplar()))
        samples.append(Sample('_count', {}, acc, None, None))
        samples.append(Sample('_sum', {}, self._sum.get(), None, None))
        if _use_created:
            samples.append(Sample('_created', {}, self._created, None, None))
        return tuple(samples)


class Info(MetricWrapperBase):
    """Info metric, key-value pairs.

     Examples of Info include:
        - Build information
        - Version information
        - Potential target metadata

     Example usage:
        from prometheus_client import Info

        i = Info('my_build', 'Description of info')
        i.info({'version': '1.2.3', 'buildhost': 'foo@bar'})

     Info metrics do not work in multiprocess mode.
    """
    _type = 'info'

    def _metric_init(self):
        self._labelname_set = set(self._labelnames)
        self._lock = Lock()
        self._value = {}

    def info(self, val: Dict[str, str]) -> None:
        """Set info metric."""
        if self._labelname_set.intersection(val.keys()):
            raise ValueError('Overlapping labels for Info metric, metric: {} child: {}'.format(
                self._labelnames, val))
        if any(i is None for i in val.values()):
            raise ValueError('Label value cannot be None')
        with self._lock:
            self._value = dict(val)

    def _child_samples(self) -> Iterable[Sample]:
        with self._lock:
            return (Sample('_info', self._value, 1.0, None, None),)


class Enum(MetricWrapperBase):
    """Enum metric, which of a set of states is true.

     Example usage:
        from prometheus_client import Enum

        e = Enum('task_state', 'Description of enum',
          states=['starting', 'running', 'stopped'])
        e.state('running')

     The first listed state will be the default.
     Enum metrics do not work in multiprocess mode.
    """
    _type = 'stateset'

    def __init__(self,
                 name: str,
                 documentation: str,
                 labelnames: Sequence[str] = (),
                 namespace: str = '',
                 subsystem: str = '',
                 unit: str = '',
                 registry: Optional[CollectorRegistry] = REGISTRY,
                 _labelvalues: Optional[Sequence[str]] = None,
                 states: Optional[Sequence[str]] = None,
                 ):
        if name in labelnames:
            raise ValueError(f'Overlapping labels for Enum metric: {name}')
        if not states:
            raise ValueError(f'No states provided for Enum metric: {name}')
        super().__init__(
            name=name,
            documentation=documentation,
            labelnames=labelnames,
            namespace=namespace,
            subsystem=subsystem,
            unit=unit,
            registry=registry,
            _labelvalues=_labelvalues,
        )
        self._kwargs['states'] = self._states = states

    def _metric_init(self) -> None:
        self._value = 0
        self._lock = Lock()

    def state(self, state: str) -> None:
        """Set enum metric state."""
        self._raise_if_not_observable()
        with self._lock:
            self._value = self._states.index(state)

    def _child_samples(self) -> Iterable[Sample]:
        with self._lock:
            return [
                Sample('', {self._name: s}, 1 if i == self._value else 0, None, None)
                for i, s
                in enumerate(self._states)
            ]
