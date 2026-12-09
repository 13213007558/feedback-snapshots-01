"""Tests for generation-safe label-child retirement and reclamation.

These cover the rollover semantics behind FB-20261209-SS-R09: retired
labelsets disappear from new scrapes immediately, same-name re-registration
inside the retention window revives the same child (count continuity), slow
scrapes pinning a snapshot keep a consistent generation, and expired retired
children are reclaimed.
"""

import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from prometheus_client import CollectorRegistry, Counter, generate_latest
from prometheus_client.parser import text_string_to_metric_families


def device_counter(registry=None):
    return Counter(
        'device_events_total', 'Device event counter.', ['device'],
        registry=registry or CollectorRegistry(),
    )


def device_labels(output):
    """Return the set of device label values in a rendered exposition."""
    families = list(text_string_to_metric_families(output.decode('utf-8')))
    labels = set()
    for family in families:
        if family.name == 'device_events':
            for sample in family.samples:
                if sample.name == 'device_events_total':
                    labels.add(sample.labels['device'])
    return labels


def test_retire_detaches_labelset_from_new_collections():
    registry = CollectorRegistry()
    metric = device_counter(registry)
    metric.labels(device='dev-0').inc(3)
    metric.labels(device='dev-1').inc(4)

    retired = metric.retire('dev-0', grace=10)

    assert 'dev-0' not in metric._metrics
    assert ('dev-0',) in metric._retired
    assert metric._retired[('dev-0',)].child is retired

    output = generate_latest(registry)
    assert device_labels(output) == {'dev-1'}
    assert registry.get_sample_value(
        'device_events_total', {'device': 'dev-0'}) is None
    assert registry.get_sample_value(
        'device_events_total', {'device': 'dev-1'}) == 4


def test_retire_revives_same_child_and_keeps_count_continuous():
    registry = CollectorRegistry()
    metric = device_counter(registry)
    old_child = metric.labels(device='dev-7')
    old_child.inc(1000)

    # A slow scrape pins the old generation before the cutover.
    snapshot = metric.label_snapshot()
    assert snapshot.labelsets() == (('dev-7',),)

    metric.retire('dev-7', grace=10)
    assert device_labels(generate_latest(registry)) == set()

    # Same-name device comes online and the caller still holds the old ref.
    new_child = metric.labels(device='dev-7')
    assert new_child is old_child
    new_child.inc(120)
    old_child.inc(7)

    assert registry.get_sample_value(
        'device_events_total', {'device': 'dev-7'}) == 1127
    assert device_labels(generate_latest(registry)) == {'dev-7'}

    # The pinned slow scrape still renders the generation it started from.
    snapshot_output = generate_latest(snapshot)
    assert device_labels(snapshot_output) == {'dev-7'}
    snapshot_families = list(text_string_to_metric_families(
        snapshot_output.decode('utf-8')))
    values = {
        sample.labels['device']: sample.value
        for family in snapshot_families if family.name == 'device_events'
        for sample in family.samples if sample.name == 'device_events_total'
    }
    assert values['dev-7'] == 1127

    metric.reclaim_retired(force=True)
    assert metric._retired == {}


def test_recreate_after_grace_starts_fresh_child():
    metric = device_counter()
    original = metric.labels(device='dev-x')
    original.inc(9)
    metric.retire('dev-x', grace=0.02)

    time.sleep(0.08)
    replacement = metric.labels(device='dev-x')
    assert replacement is not original
    assert metric._retired == {}
    # The expired retired child is gone; the fresh child starts at zero.
    assert replacement._value.get() == 0.0


def test_reclaim_retired_force_and_background_sweeper():
    metric = device_counter()
    for name in ('a', 'b', 'c'):
        metric.labels(device=name).inc()
        metric.retire(name, grace=30)
    assert len(metric._retired) == 3

    assert metric.reclaim_retired(force=True) == 3
    assert metric._retired == {}

    metric.labels(device='d').inc()
    metric.retire('d', grace=0.05)
    deadline = time.monotonic() + 2.0
    while metric._retired and time.monotonic() < deadline:
        time.sleep(0.02)
    assert metric._retired == {}


def test_hard_remove_cancels_pending_retirement():
    metric = device_counter()
    original = metric.labels(device='dev-q')
    original.inc(5)
    metric.retire('dev-q', grace=30)

    metric.remove('dev-q')
    assert metric._retired == {}
    assert 'dev-q' not in metric._metrics

    replacement = metric.labels(device='dev-q')
    assert replacement is not original
    assert replacement._value.get() == 0.0


def test_clear_clears_retired_labels():
    metric = device_counter()
    metric.labels(device='a').inc()
    metric.retire('a', grace=30)
    metric.clear()
    assert metric._metrics == {}
    assert metric._retired == {}


def test_retire_by_labels_matching():
    registry = CollectorRegistry()
    metric = Counter(
        'jobs_total', 'jobs', ['tenant', 'endpoint'], registry=registry)
    metric.labels('acme', '/').inc()
    metric.labels('acme', '/checkout').inc()
    metric.labels('globex', '/').inc()

    metric.retire_by_labels({'tenant': 'acme'}, grace=30)

    assert set(metric._retired) == {('acme', '/'), ('acme', '/checkout')}
    assert list(metric._metrics) == [('globex', '/')]
    output = generate_latest(registry).decode('utf-8')
    assert 'acme' not in output
    assert 'globex' in output

    revived = metric.labels('acme', '/')
    assert ('acme', '/') in metric._metrics
    assert ('acme', '/checkout') in metric._retired
    assert revived._value.get() == 1.0


def test_retire_is_idempotent_and_rejects_unknown():
    metric = device_counter()
    child = metric.labels(device='dev-z')
    first = metric.retire('dev-z', grace=30)
    second = metric.retire('dev-z', grace=30)
    assert first is child and second is child
    with pytest.raises(KeyError):
        metric.retire('never-registered')
    with pytest.raises(ValueError):
        metric.retire('too', 'many')


def test_snapshot_keeps_old_generation_while_new_scrapes_cut_over():
    registry = CollectorRegistry()
    metric = device_counter(registry)
    old_names = [f'dev-{i:02d}' for i in range(32)]
    for name in old_names:
        metric.labels(device=name).inc(10)

    slow = metric.label_snapshot()
    assert len(slow.labelsets()) == 32

    for name in old_names:
        metric.retire(name, grace=30)
    # Mid-cutover scrape sees no device series.
    assert device_labels(generate_latest(registry)) == set()

    reused = old_names[:8]
    for name in reused:
        metric.labels(device=name).inc(1)

    # New collections contain exactly the same-name current devices.
    for _ in range(5):
        assert device_labels(generate_latest(registry)) == set(reused)

    # The slow scrape completed against the pinned 32-device generation.
    slow_labels = device_labels(generate_latest(slow))
    assert slow_labels == set(old_names)


def test_registry_reclaim_label_children():
    registry = CollectorRegistry()
    metric = device_counter(registry)
    metric.labels(device='a').inc()
    metric.retire('a', grace=30)
    assert registry.reclaim_label_children(force=True) == 1
    assert metric._retired == {}


def test_concurrent_retire_revive_preserves_counts():
    metric = device_counter()
    iterations = 200
    threads = 8
    expected = {}
    lock = threading.Lock()

    def worker(index):
        name = f'dev-{index % 4}'
        child = metric.labels(device=name)
        for _ in range(iterations):
            child.inc(1)
            metric.retire(name, grace=60)
            child = metric.labels(device=name)
        with lock:
            expected[name] = expected.get(name, 0) + iterations

    with ThreadPoolExecutor(max_workers=threads) as pool:
        list(pool.map(worker, range(threads)))

    metric.reclaim_retired(force=True)
    for name, total in expected.items():
        child = metric.labels(device=name)
        assert child._value.get() == float(total)


def test_concurrent_scrapes_during_cutover_never_mix_generations():
    registry = CollectorRegistry()
    metric = device_counter(registry)
    old_names = [f'dev-{i:02d}' for i in range(32)]
    for name in old_names:
        metric.labels(device=name).inc()
    old_set = set(old_names)
    reused = set(old_names[:8])
    stop = threading.Event()
    observed = []
    observe_lock = threading.Lock()

    def scrape():
        while not stop.is_set():
            labels = device_labels(generate_latest(registry))
            with observe_lock:
                observed.append(labels)

    scraper = threading.Thread(target=scrape, daemon=True)
    scraper.start()
    try:
        for name in old_names:
            metric.retire(name, grace=30)
        for name in reused:
            metric.labels(device=name).inc()
    finally:
        stop.set()
        scraper.join(timeout=5)

    assert observed, 'scraper recorded no collections'
    for labels in observed:
        # Every completed collection is a snapshot of one instant's active map:
        # it can only contain labels from the original 32-device universe.
        assert labels <= old_set
    for _ in range(10):
        assert device_labels(generate_latest(registry)) == reused
