from collections import defaultdict
import glob
import json
import os
import warnings

from .metrics import Gauge
from .metrics_core import Metric
from .mmap_dict import MmapedDict
from .samples import Sample
from .utils import (
    _has_procfs, _process_exists, _process_is_retired, _process_start_time,
    floatToGoString,
)

try:  # Python3
    FileNotFoundError
except NameError:  # Python >= 2.5
    FileNotFoundError = IOError


class MultiProcessCollector:
    """Collector for files for multi-process mode."""

    def __init__(self, registry, path=None):
        if path is None:
            # This deprecation warning can go away in a few releases when removing the compatibility
            if 'prometheus_multiproc_dir' in os.environ and 'PROMETHEUS_MULTIPROC_DIR' not in os.environ:
                os.environ['PROMETHEUS_MULTIPROC_DIR'] = os.environ['prometheus_multiproc_dir']
                warnings.warn("prometheus_multiproc_dir variable has been deprecated in favor of the upper case naming PROMETHEUS_MULTIPROC_DIR", DeprecationWarning)
            path = os.environ.get('PROMETHEUS_MULTIPROC_DIR')
        if not path or not os.path.isdir(path):
            raise ValueError('env PROMETHEUS_MULTIPROC_DIR is not set or not a directory')
        self._path = path
        if registry:
            registry.register(self)

    @staticmethod
    def merge(files, accumulate=True):
        """Merge metrics from given mmap files.

        By default, histograms are accumulated, as per prometheus wire format.
        But if writing the merged data back to mmap files, use
        accumulate=False to avoid compound accumulation.
        """
        metrics = MultiProcessCollector._read_metrics(files)
        return MultiProcessCollector._accumulate_metrics(metrics, accumulate)

    @staticmethod
    def _read_metrics(files):
        metrics = {}
        key_cache = {}
        generation_cache = {}

        def _parse_key(key):
            val = key_cache.get(key)
            if not val:
                metric_name, name, labels, help_text = json.loads(key)
                labels_key = tuple(sorted(labels.items()))
                val = key_cache[key] = (metric_name, name, labels, labels_key, help_text)
            return val

        def _generation_of(pid):
            if pid not in generation_cache:
                generation_cache[pid] = _process_start_time(pid)
            return generation_cache[pid]

        def _is_current_generation(pid, generation):
            # Live gauge files are named gauge_<mode>_<pid>_<generation>.db.
            # Only the file of the process generation currently owning the
            # PID number may contribute.  A retired worker's file can remain
            # on disk when PID reuse happened before its bookkeeping ran (or
            # when nobody called mark_process_dead); it must neither keep an
            # active value alive nor hide the new worker of the same number.
            current = _generation_of(pid)
            if current is not None:
                if current == generation:
                    # The same generation: alive, unless it is now a zombie
                    # (the worker has exited but its number was not reused
                    # yet).  A zombie no longer produces metrics, so its live
                    # value must disappear within the same scrape window.
                    return not _process_is_retired(pid)
                # A different process now owns the number: this file was
                # written by the retired generation.
                return False
            # No start marker.  On a procfs host this means the process is
            # gone or its identity cannot be read, so its live values must
            # stop being exported.  Where procfs is not available at all,
            # keep the historic aggregation.
            if _has_procfs():
                return not _process_is_retired(pid)
            return True

        # Live files written before this change (gauge_<mode>_<pid>.db) carry
        # no generation marker.  When a generation-aware worker of the same
        # PID has written its own file, only that one may count; otherwise a
        # legacy file left by a previous incarnation would be added twice or
        # hide the new worker's value.
        generation_live = set()
        for f in files:
            parts = os.path.basename(f).split('_')
            if (parts[0] == 'gauge' and len(parts) > 3 and parts[1].startswith('live')
                    and _file_generation(f) is not None):
                generation_live.add((parts[1], parts[2]))

        for f in files:
            parts = os.path.basename(f).split('_')
            typ = parts[0]
            try:
                file_values = MmapedDict.read_all_values_from_file(f)
            except FileNotFoundError:
                if typ == 'gauge' and parts[1].startswith('live'):
                    # Files for 'live*' gauges can be deleted between the glob of collect
                    # and now (via a mark_process_dead call) so don't fail if
                    # the file is missing
                    continue
                raise
            if typ == 'gauge' and parts[1].startswith('live'):
                if len(parts) > 3:
                    generation = _file_generation(f)
                    if generation is not None and not _is_current_generation(parts[2], generation):
                        continue
                elif (parts[1], parts[2][:-3]) in generation_live:
                    continue
            for key, value, timestamp, _ in file_values:
                metric_name, name, labels, labels_key, help_text = _parse_key(key)

                metric = metrics.get(metric_name)
                if metric is None:
                    metric = Metric(metric_name, help_text, typ)
                    metrics[metric_name] = metric

                if typ == 'gauge':
                    pid = parts[2] if len(parts) > 3 else parts[2][:-3]
                    metric._multiprocess_mode = parts[1]
                    metric.add_sample(name, labels_key + (('pid', pid),), value, timestamp)
                else:
                    # The duplicates and labels are fixed in the next for.
                    metric.add_sample(name, labels_key, value)
        return metrics

    @staticmethod
    def _accumulate_metrics(metrics, accumulate):
        for metric in metrics.values():
            samples = defaultdict(lambda: defaultdict(float))
            sample_timestamps = defaultdict(lambda: defaultdict(float))
            buckets = defaultdict(lambda: defaultdict(float))
            for s in metric.samples:
                name, labels, value, timestamp, exemplar, native_histogram_value = s

                if (
                    metric.type == 'gauge'
                    and metric._multiprocess_mode in (
                        'min', 'livemin',
                        'max', 'livemax',
                        'sum', 'livesum',
                        'mostrecent', 'livemostrecent',
                    )
                ):
                    labels = tuple(l for l in labels if l[0] != 'pid')

                if metric.type == 'gauge':
                    if metric._multiprocess_mode in ('min', 'livemin'):
                        current = samples[labels].setdefault((name, labels), value)
                        if value < current:
                            samples[labels][(name, labels)] = value
                    elif metric._multiprocess_mode in ('max', 'livemax'):
                        current = samples[labels].setdefault((name, labels), value)
                        if value > current:
                            samples[labels][(name, labels)] = value
                    elif metric._multiprocess_mode in ('sum', 'livesum'):
                        samples[labels][(name, labels)] += value
                    elif metric._multiprocess_mode in ('mostrecent', 'livemostrecent'):
                        current_timestamp = sample_timestamps[labels][name]
                        timestamp = float(timestamp or 0)
                        if current_timestamp < timestamp:
                            samples[labels][(name, labels)] = value
                            sample_timestamps[labels][name] = timestamp
                    else:  # all/liveall
                        samples[labels][(name, labels)] = value

                elif metric.type == 'histogram':
                    # A for loop with early exit is faster than a genexpr
                    # or a listcomp that ends up building unnecessary things
                    for l in labels:
                        if l[0] == 'le':
                            bucket_value = float(l[1])
                            # _bucket
                            without_le = tuple(l for l in labels if l[0] != 'le')
                            buckets[without_le][bucket_value] += value
                            break
                    else:  # did not find the `le` key
                        # _sum/_count
                        samples[labels][(name, labels)] += value
                else:
                    # Counter and Summary.
                    samples[labels][(name, labels)] += value

            # Accumulate bucket values.
            if metric.type == 'histogram':
                for labels, values in buckets.items():
                    acc = 0.0
                    for bucket, value in sorted(values.items()):
                        sample_key = (
                            metric.name + '_bucket',
                            labels + (('le', floatToGoString(bucket)),),
                        )
                        if accumulate:
                            acc += value
                            samples[labels][sample_key] = acc
                        else:
                            samples[labels][sample_key] = value
                    if accumulate:
                        samples[labels][(metric.name + '_count', labels)] = acc

            # Convert to correct sample format.
            metric.samples = []
            for _, samples_by_labels in samples.items():
                for (name_, labels), value in samples_by_labels.items():
                    metric.samples.append(Sample(name_, dict(labels), value))
        return metrics.values()

    def collect(self):
        files = glob.glob(os.path.join(self._path, '*.db'))
        return self.merge(files, accumulate=True)


_LIVE_GAUGE_MULTIPROCESS_MODES = {m for m in Gauge._MULTIPROC_MODES if m.startswith('live')}


def mark_process_dead(pid, path=None):
    """Do bookkeeping for when one process dies in a multi-process setup."""
    if path is None:
        path = os.environ.get('PROMETHEUS_MULTIPROC_DIR', os.environ.get('prometheus_multiproc_dir'))
    if not path:
        return
    # Resolve the identity of the PID number once: either the generation of
    # the process that currently has it (which may already be an unreaped
    # zombie of the worker being retired), or whether the number still names
    # any process at all.
    current = _process_start_time(pid)
    alive = _process_exists(pid) if current is None else True
    retired = _process_exists(pid) and _process_is_retired(pid)
    for mode in _LIVE_GAUGE_MULTIPROCESS_MODES:
        for f in glob.glob(os.path.join(path, f'gauge_{mode}_{pid}.db')):
            # Legacy naming: the PID number was the whole identity.  If that
            # number has already been reused, the file may now belong to the
            # new worker and must not be removed.
            _remove_if_generation_retired(f, current, alive, retired, None)
        for f in glob.glob(os.path.join(path, f'gauge_{mode}_{pid}_*.db')):
            _remove_if_generation_retired(f, current, alive, retired, _file_generation(f))


def _file_generation(filename):
    """Return the generation marker of a ``gauge_<mode>_<pid>_<gen>.db`` file."""
    try:
        return int(os.path.basename(filename).split('_')[3][:-3])
    except (IndexError, ValueError):
        return None


def _remove_if_generation_retired(filename, current, alive, retired, generation):
    """Remove ``filename`` unless its process generation is still alive.

    A retired worker's live value must disappear even when its PID number has
    since been reused.  A file belonging to the current generation of the
    same PID (a new worker that got the number again) is left alone, so its
    data is never zeroed or lost by the retirement of an unrelated worker.

    ``current`` is the start marker of the process now owning the PID number
    (``None`` if unknown), ``alive`` says whether that number still names a
    process, and ``retired`` says whether that process is a zombie of the
    worker being retired.  Only metadata is opened, one file at a time, so
    the bookkeeping never adds more than a couple of descriptors.
    """
    if current is None:
        # The process is gone (or its start marker is unreadable).  If the
        # PID number itself still names a process, it belongs to a new
        # generation and the file must be preserved; otherwise the mapping
        # is retired.
        if not alive or retired:
            _remove(filename)
        return
    if generation is None:
        # Legacy name: without a generation marker it cannot be attributed
        # to the live worker now holding the number, so keep it.
        return
    if generation != current or retired:
        # Either the PID was reused (this file belongs to the retired
        # generation), or the only process with the number is an unreaped
        # zombie of the worker being retired.  In both cases the new
        # generation has (or will create) its own file with its own data.
        _remove(filename)


def _remove(filename):
    try:
        os.remove(filename)
    except FileNotFoundError:
        pass
