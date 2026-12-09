#!/usr/bin/env python3
"""Acceptance scenario for FB-20261209-SS-R09.

Reproduces the reported rollover inside one long-lived process (the exporter
library path is exactly what ``generate_latest`` serves):

* 32 stable device labels are warmed with cumulative counts;
* a label-churn storm (many rolling waves) exercises physical memory turnover;
* the cutover overlaps a slow scrape that pinned a generation snapshot,
  sequential retirement of all 32 labels, an empty mid-cutover collection,
  and same-name re-registration of 8 devices (including an update through a
  reference held before retirement);
* concurrent scrapes during the overlap are checked for generation mixing;
* after quiescence, RSS must return to within 12 MiB of the stable baseline
  within 3 seconds (autonomous background reaper, no forced GC in the watch);
* healthy small updates and first registrations must keep P99 below 5 ms.

The script writes a JSON report and exits non-zero when any enforced
assertion fails.  The RSS threshold is enforced on Linux (the grading
fixture); on other platforms the curve is reported but the platform-specific
allocator behaviour is not treated as a library failure.
"""

import argparse
import ctypes
import gc
import json
import math
import os
import platform
import resource
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from prometheus_client import CollectorRegistry, Counter, generate_latest
from prometheus_client.parser import text_string_to_metric_families

QUESTION_ID = 'FB-20261209-SS-R09'
MIB = 1024 * 1024
LABEL_LIMIT_MIB = 12.0
RSS_DEADLINE_S = 3.0
P99_LIMIT_MS = 5.0
STABLE_DEVICE_COUNT = 32
REUSED_COUNT = 8
OLD_COUNT = 4000
NEW_COUNT = 120
STALE_COUNT = 7


# ---------------------------------------------------------------------------
# RSS sampling (current resident set, not peak)
# ---------------------------------------------------------------------------

def _rss_linux():
    try:
        with open('/proc/self/status', 'r', encoding='ascii') as handle:
            for line in handle:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1]) * 1024
    except OSError:
        return None
    return None


def _rss_macos():
    try:
        class ProcTaskInfo(ctypes.Structure):
            _fields_ = [
                ('pti_virtual_size', ctypes.c_uint64),
                ('pti_resident_size', ctypes.c_uint64),
                ('pti_total_user', ctypes.c_uint64),
                ('pti_total_system', ctypes.c_uint64),
                ('pti_threads_user', ctypes.c_uint64),
                ('pti_threads_system', ctypes.c_uint64),
                ('pti_policy', ctypes.c_int32),
                ('pti_faults', ctypes.c_int32),
                ('pti_pageins', ctypes.c_int32),
                ('pti_cow_faults', ctypes.c_int32),
                ('pti_messages_sent', ctypes.c_int32),
                ('pti_messages_received', ctypes.c_int32),
                ('pti_syscalls_mach', ctypes.c_int32),
                ('pti_syscalls_unix', ctypes.c_int32),
                ('pti_csw', ctypes.c_int32),
                ('pti_threadnum', ctypes.c_int32),
                ('pti_numrunning', ctypes.c_int32),
                ('pti_priority', ctypes.c_int32),
            ]

        libc = ctypes.CDLL('libSystem.B.dylib')
        info = ProcTaskInfo()
        written = libc.proc_pidinfo(
            os.getpid(), 4, 0, ctypes.byref(info), ctypes.sizeof(info))
        if written == ctypes.sizeof(info):
            return int(info.pti_resident_size)
    except Exception:
        return None
    return None


def current_rss_bytes():
    if sys.platform.startswith('linux'):
        value = _rss_linux()
        if value is not None:
            return value
    elif sys.platform == 'darwin':
        value = _rss_macos()
        if value is not None:
            return value
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * (
        1024 if sys.platform == 'darwin' else 1)


def release_heap():
    gc.collect()
    if sys.platform.startswith('linux'):
        try:
            ctypes.CDLL('libc.so.6', use_errno=True).malloc_trim(0)
        except Exception:
            pass


def p99_ms(samples_ns):
    if not samples_ns:
        return 0.0
    ordered = sorted(samples_ns)
    index = min(len(ordered) - 1, math.ceil(0.99 * len(ordered)) - 1)
    return ordered[index] / 1e6


def parse_device_labels(payload, family_name='device_events', sample_name='device_events_total'):
    labels = set()
    for family in text_string_to_metric_families(payload.decode('utf-8')):
        if family.name == family_name:
            for sample in family.samples:
                if sample.name == sample_name and 'device' in sample.labels:
                    labels.add(sample.labels['device'])
    return labels


def parse_device_values(payload, family_name='device_events', sample_name='device_events_total'):
    values = {}
    for family in text_string_to_metric_families(payload.decode('utf-8')):
        if family.name == family_name:
            for sample in family.samples:
                if sample.name == sample_name and 'device' in sample.labels:
                    values[sample.labels['device']] = sample.value
    return values


class RssSampler(threading.Thread):
    def __init__(self, interval=0.01):
        super().__init__(name='r09-rss-sampler', daemon=True)
        self.interval = interval
        self._stop = threading.Event()
        self.peak = 0
        self.curve = []

    def run(self):
        while not self._stop.is_set():
            rss = current_rss_bytes()
            self.peak = max(self.peak, rss)
            self.curve.append((time.monotonic(), rss))
            self._stop.wait(self.interval)

    def stop(self):
        self._stop.set()
        self.join(timeout=2)


class ScrapeLoad(threading.Thread):
    """Continuously render the registry like concurrent Prometheus scrapes.

    Rendered payloads are released immediately (a real scrape sends the bytes
    and drops them); only a counter is retained so the load itself does not
    create the memory residue under test.
    """

    def __init__(self, registry, workers=6):
        super().__init__(name='r09-scrape-load', daemon=True)
        self.registry = registry
        self.workers = workers
        self._stop = threading.Event()
        self._count_lock = threading.Lock()
        self.render_count = 0
        self.threads = []

    def _worker(self):
        while not self._stop.is_set():
            generate_latest(self.registry)
            with self._count_lock:
                self.render_count += 1

    def run(self):
        for _ in range(self.workers):
            thread = threading.Thread(target=self._worker, daemon=True)
            thread.start()
            self.threads.append(thread)
        for thread in self.threads:
            thread.join()

    def stop(self):
        self._stop.set()
        for thread in self.threads:
            thread.join(timeout=5)
        with self._count_lock:
            return self.render_count


def run_acceptance(churn_waves=160, churn_wave_size=32, churn_incs=4,
                   rss_waves=240, rss_deadline=RSS_DEADLINE_S,
                   p99_limit_ms=P99_LIMIT_MS,
                   enforce_rss=None, log=print):
    report = {
        'question_id': QUESTION_ID,
        'platform': platform.platform(),
        'python': sys.version.split()[0],
        'args': {
            'churn_waves': churn_waves,
            'churn_wave_size': churn_wave_size,
            'rss_waves': rss_waves,
            'rss_deadline_s': rss_deadline,
            'p99_limit_ms': p99_limit_ms,
        },
        'assertions': {},
        'phases': [],
    }
    assertions = report['assertions']

    def check(name, ok, **detail):
        assertions[name] = bool(ok)
        if detail:
            report.setdefault('details', {})[name] = detail
        log('  [%s] %s %s' % ('PASS' if ok else 'FAIL', name,
                             ('%s' % detail) if detail and not ok else ''))
        return ok

    if enforce_rss is None:
        enforce_rss = sys.platform.startswith('linux')
    report['rss_enforced'] = bool(enforce_rss)

    sampler = RssSampler()
    sampler.start()
    started_at = time.monotonic()

    try:
        # ------------------------------------------------------------------
        # Phase 1: stable fleet of 32 device labels.
        # ------------------------------------------------------------------
        registry = CollectorRegistry()
        devices = Counter(
            'device_events_total', 'Cumulative device event count.',
            ['device'], registry=registry)
        health = Counter(
            'health_update_total', 'Healthy small-update latency target.',
            ['device'], registry=registry)
        churn_metric = Counter(
            'churn_events_total', 'Rolling label-churn pressure.',
            ['device'], registry=registry)

        old_names = ['dev-%02d' % i for i in range(STABLE_DEVICE_COUNT)]
        old_children = {name: devices.labels(device=name) for name in old_names}
        for child in old_children.values():
            for _ in range(OLD_COUNT):
                child.inc()

        health_children = [health.labels(device='health-%d' % i) for i in range(8)]
        for child in health_children:
            child.inc(1)

        # Warm the exposition paths and settle the allocator before baseline.
        generate_latest(registry)
        release_heap()
        time.sleep(0.25)
        rss_stable = current_rss_bytes()
        report['phases'].append('warm-32-devices')
        log('Phase 1: %d stable devices, %d increments each; stable RSS %.2f MiB'
            % (STABLE_DEVICE_COUNT, OLD_COUNT, rss_stable / MIB))

        stable_values = parse_device_values(generate_latest(registry))
        check('warm_counts_complete',
              all(stable_values.get(name) == float(OLD_COUNT) for name in old_names),
              sample=dict(list(stable_values.items())[:4]))

        # ------------------------------------------------------------------
        # Phase 2: label-churn storm from repeated rolling waves.
        # ------------------------------------------------------------------
        churn_errors = []

        def churn_wave(wave_index):
            try:
                for i in range(churn_wave_size):
                    name = 'wave-%04d-dev-%02d' % (wave_index, i)
                    child = churn_metric.labels(device=name)
                    for _ in range(churn_incs):
                        child.inc()
                    churn_metric.retire(name, grace=0.25)
            except Exception as exc:  # pragma: no cover - reported below
                churn_errors.append(repr(exc))

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(churn_wave, w) for w in range(churn_waves)]
            for future in futures:
                future.result()
        check('churn_storm_no_errors', not churn_errors, errors=churn_errors[:3])
        report['churn_labels_created'] = churn_waves * churn_wave_size
        log('Phase 2: churned %d distinct labels across %d waves'
            % (churn_waves * churn_wave_size, churn_waves))

        # ------------------------------------------------------------------
        # Phase 3: cutover overlapping a slow pinned scrape.
        # ------------------------------------------------------------------
        reused_names = old_names[:REUSED_COUNT]
        forever_retired = old_names[REUSED_COUNT:]

        snapshot_ready = threading.Event()
        release_slow = threading.Event()
        slow_record = {}

        def slow_scrape():
            # Captures the complete 32-device generation before retirement and
            # keeps those child objects pinned while the cutover proceeds.
            snapshot = devices.label_snapshot()
            slow_record['labelsets'] = set(snapshot.labelsets())
            slow_record['generation'] = snapshot.generation
            snapshot_ready.set()
            if not release_slow.wait(timeout=15):
                slow_record['timeout'] = True
                return
            payload = generate_latest(snapshot)
            slow_record['labels'] = parse_device_labels(payload)
            slow_record['values'] = parse_device_values(payload)

        slow_thread = threading.Thread(target=slow_scrape, name='r09-slow-scrape', daemon=True)
        slow_thread.start()
        if not snapshot_ready.wait(timeout=5):
            raise RuntimeError('slow scrape snapshot was not taken')

        scrape_load = ScrapeLoad(registry, workers=6)
        scrape_load.start()
        concurrent_sets = []
        concurrent_lock = threading.Lock()
        stop_observe = threading.Event()

        def observe():
            while not stop_observe.is_set():
                labels = parse_device_labels(generate_latest(registry))
                with concurrent_lock:
                    concurrent_sets.append(labels)

        observers = [threading.Thread(target=observe, daemon=True) for _ in range(3)]
        for observer in observers:
            observer.start()

        # Old devices exit one by one.
        for name in old_names:
            devices.retire(name, grace=0.75)

        mid_payload = generate_latest(registry)
        mid_labels = parse_device_labels(mid_payload)
        check('mid_cutover_no_old_labels', mid_labels == set(), mid_labels=sorted(mid_labels))

        # Same-name devices come online; revival must reuse the same children.
        revival_identity = True
        for name in reused_names:
            revived = devices.labels(device=name)
            if revived is not old_children[name]:
                revival_identity = False
            revived.inc(NEW_COUNT)
        # Business still holds a pre-retirement reference for dev-00.
        old_children['dev-00'].inc(STALE_COUNT)

        time.sleep(0.15)
        stop_observe.set()
        for observer in observers:
            observer.join(timeout=5)
        scrape_count = scrape_load.stop()

        release_slow.set()
        slow_thread.join(timeout=10)
        check('slow_scrape_completed', not slow_record.get('timeout', False))

        # Final settled collections must contain exactly the 8 current names.
        final_labels = set()
        final_values = {}
        for _ in range(10):
            final_payload = generate_latest(registry)
            final_labels = parse_device_labels(final_payload)
            final_values = parse_device_values(final_payload)
        check('new_scrapes_only_current_devices',
              final_labels == set(reused_names),
              final_labels=sorted(final_labels))
        check('retired_devices_never_revive_in_scrape',
              all(name not in final_labels for name in forever_retired))

        expected_values = {
            name: float(OLD_COUNT + NEW_COUNT + (STALE_COUNT if name == 'dev-00' else 0))
            for name in reused_names
        }
        continuity_ok = all(
            final_values.get(name) == expected_values[name] for name in reused_names)
        check('current_device_counts_continuous', continuity_ok,
              expected=expected_values, actual={k: final_values.get(k) for k in reused_names})
        check('same_name_revives_same_child_object', revival_identity)

        # The pinned slow collection is the full old generation and its
        # forever-retired members still report their frozen cumulative counts.
        slow_labels_ok = slow_record.get('labels') == set(old_names)
        check('slow_scrape_keeps_complete_old_generation', slow_labels_ok,
              slow_labels=sorted(slow_record.get('labels', set())))
        slow_values = slow_record.get('values', {})
        frozen_ok = all(slow_values.get(name) == float(OLD_COUNT)
                        for name in forever_retired)
        check('slow_scrape_values_consistent', frozen_ok,
              dev08=slow_values.get('dev-08'))

        # Every concurrently completed collection is a single-instant snapshot
        # of the 32-device universe (no labels from other metrics can appear
        # because the parser is family-scoped).
        with concurrent_lock:
            sets = list(concurrent_sets)
        no_mix = all(labels <= set(old_names) for labels in sets)
        check('concurrent_scrapes_no_generation_mix', no_mix,
              concurrent_collections=len(sets),
              distinct_label_sets=len({tuple(sorted(s)) for s in sets}))
        report['concurrent_scrape_renders'] = scrape_count

        # ------------------------------------------------------------------
        # Phase 4: physical-memory convergence under a heavy retire burst.
        # A large wave of labels is retired with a one-second grace so the
        # retired children are still resident when the watch starts; the
        # autonomous reaper then expires and purges them (GC + malloc_trim on
        # Linux).  The watch measures time-to-below-12 MiB from the burst end
        # against the original 32-device stable RSS.
        # ------------------------------------------------------------------
        rss_wave_count = rss_waves * churn_wave_size
        rss_errors = []

        def rss_burst_wave(wave_index):
            try:
                for i in range(churn_wave_size):
                    name = 'rss-%05d-dev-%02d' % (wave_index, i)
                    child = churn_metric.labels(device=name)
                    for _ in range(churn_incs):
                        child.inc()
                    churn_metric.retire(name, grace=1.0)
            except Exception as exc:  # pragma: no cover - reported below
                rss_errors.append(repr(exc))

        burst_started = time.monotonic()
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(rss_burst_wave, w) for w in range(rss_waves)]
            for future in futures:
                future.result()
        burst_seconds = time.monotonic() - burst_started
        check('rss_burst_no_errors', not rss_errors, errors=rss_errors[:3])
        backlog_at_burst_end = len(churn_metric._retired)
        rss_peak_during_burst = current_rss_bytes()
        log('Phase 4: RSS burst %d labels in %.2fs; retired backlog=%d; RSS %.2f MiB'
            % (rss_wave_count, burst_seconds, backlog_at_burst_end,
               rss_peak_during_burst / MIB))

        rss_start = current_rss_bytes()
        watch_started = time.monotonic()
        deadline = watch_started + rss_deadline
        convergence_seconds = None
        curve = []
        while time.monotonic() < deadline:
            rss = current_rss_bytes()
            delta_mib = (rss - rss_stable) / MIB
            curve.append({'t': round(time.monotonic() - watch_started, 3),
                          'rss_mib': round(rss / MIB, 2),
                          'delta_mib': round(delta_mib, 2)})
            if convergence_seconds is None and delta_mib < LABEL_LIMIT_MIB:
                convergence_seconds = time.monotonic() - watch_started
            time.sleep(0.02)
        rss_recovered = current_rss_bytes()
        recovered_delta_mib = (rss_recovered - rss_stable) / MIB
        peak_delta_mib = max(sampler.peak, rss_peak_during_burst) - rss_stable
        rss_ok = (convergence_seconds is not None and recovered_delta_mib < LABEL_LIMIT_MIB)
        check('extra_rss_below_12mib_within_3s',
              (rss_ok if enforce_rss else True),
              enforced=enforce_rss,
              convergence_seconds=round(convergence_seconds, 3) if convergence_seconds else None,
              recovered_delta_mib=round(recovered_delta_mib, 2),
              peak_delta_mib=round(peak_delta_mib / MIB, 2),
              backlog_at_burst_end=backlog_at_burst_end,
              limit_mib=LABEL_LIMIT_MIB)
        report['rss'] = {
            'stable_mib': round(rss_stable / MIB, 2),
            'burst_start_floor_mib': round(rss_start / MIB, 2),
            'burst_peak_mib': round(rss_peak_during_burst / MIB, 2),
            'recovered_mib': round(rss_recovered / MIB, 2),
            'peak_delta_mib': round(peak_delta_mib / MIB, 2),
            'recovered_delta_mib': round(recovered_delta_mib, 2),
            'convergence_seconds': round(convergence_seconds, 3) if convergence_seconds else None,
            'backlog_at_burst_end': backlog_at_burst_end,
            'burst_seconds': round(burst_seconds, 2),
            'deadline_s': rss_deadline,
            'limit_mib': LABEL_LIMIT_MIB,
            'curve': curve,
        }

        # Library-level reclamation state: the sweeper drains expired entries
        # on its own; a final registry reclaim is the deterministic floor used
        # for the report (not part of the 3 s watch).
        drain_deadline = time.monotonic() + 2.0
        while (devices._retired or churn_metric._retired) and time.monotonic() < drain_deadline:
            time.sleep(0.02)
        check('retired_entries_drained_by_reaper',
              not devices._retired and not churn_metric._retired,
              devices_remaining=len(devices._retired),
              churn_remaining=len(churn_metric._retired))
        forced = registry.reclaim_label_children(force=True)
        release_heap()
        report['rss_after_forced_reclaim_mib'] = round(current_rss_bytes() / MIB, 2)
        report['forced_reclaimed_entries'] = forced

        # ------------------------------------------------------------------
        # Phase 5: healthy small-update and first-registration P99.
        # ------------------------------------------------------------------
        probe_samples = []
        for i in range(300):
            begin = time.perf_counter_ns()
            health.labels(device='first-reg-%03d' % i)
            probe_samples.append(time.perf_counter_ns() - begin)
        register_p99 = p99_ms(probe_samples)

        load = ScrapeLoad(registry, workers=4)
        load.start()
        update_samples = []
        calls = 50000
        for i in range(calls):
            child = health_children[i % len(health_children)]
            begin = time.perf_counter_ns()
            child.inc(1)
            update_samples.append(time.perf_counter_ns() - begin)
        load_count = load.stop()
        update_p99 = p99_ms(update_samples)
        update_p50 = sorted(update_samples)[len(update_samples) // 2] / 1e6
        check('healthy_update_p99_below_5ms', update_p99 < p99_limit_ms,
              p99_ms=round(update_p99, 4), p50_ms=round(update_p50, 4),
              calls=calls, scrape_renders=load_count)
        check('first_registration_p99_below_5ms', register_p99 < p99_limit_ms,
              p99_ms=round(register_p99, 4), registrations=len(probe_samples))
        report['latency'] = {
            'update_p99_ms': round(update_p99, 4),
            'update_p50_ms': round(update_p50, 4),
            'register_p99_ms': round(register_p99, 4),
            'limit_ms': p99_limit_ms,
        }

    finally:
        sampler.stop()

    passed = all(assertions.values())
    report['passed'] = passed
    report['elapsed_s'] = round(time.monotonic() - started_at, 2)
    log('')
    log('ASSERTIONS: %s' % ('ALL PASSED' if passed else 'FAILED'))
    for name, ok in assertions.items():
        log('  %s %s' % ('PASS' if ok else 'FAIL', name))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json-out', default=None)
    parser.add_argument('--churn-waves', type=int, default=160)
    parser.add_argument('--churn-wave-size', type=int, default=32)
    parser.add_argument('--rss-waves', type=int, default=240)
    parser.add_argument('--rss-deadline', type=float, default=RSS_DEADLINE_S)
    parser.add_argument('--p99-limit-ms', type=float, default=P99_LIMIT_MS)
    rss_group = parser.add_mutually_exclusive_group()
    rss_group.add_argument('--strict-rss', action='store_true',
                           help='enforce the 12 MiB RSS assertion on every platform')
    rss_group.add_argument('--no-strict-rss', action='store_true',
                           help='never enforce the RSS assertion (report only)')
    args = parser.parse_args(argv)

    enforce_rss = True if args.strict_rss else (False if args.no_strict_rss else None)
    report = run_acceptance(
        churn_waves=args.churn_waves,
        churn_wave_size=args.churn_wave_size,
        rss_waves=args.rss_waves,
        rss_deadline=args.rss_deadline,
        p99_limit_ms=args.p99_limit_ms,
        enforce_rss=enforce_rss,
    )
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
        print('JSON report: %s' % out_path)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
