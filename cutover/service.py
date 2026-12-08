"""Cutover service role (lab peer 0): old exclusive consumer -> new authority.

Protocol implemented here:

1. OLD side: one BlockingConnection/channel, ``basic_qos(prefetch_count=P_OLD)``
   and an ``exclusive=True`` consumer on the shared durable queue. The delivery
   callback only hands each message to a per-device serial worker; the broker
   therefore keeps up to P_OLD messages unacked, some in progress and some
   prefetched-but-not-started in the per-device queues.
2. Cutover: the consumer thread sends a waited ``Basic.Cancel`` (raw impl call
   with a CancelOk callback) and timestamps the CancelOk as the confirmation
   instant. Every delivery still reaching the callback (including the cancel
   window) is enqueued.
3. OLD drains every delivered message through its per-device workers to the
   terminal record and acks it; only then are the per-device drain gates set.
4. NEW side (warm connection, waiting at the gate) starts consuming with fence
   ``fence[device] = max dseq delivered to OLD``. Prefix messages
   (``dseq <= fence``) are dual-write copies already terminal on OLD and are
   acked inline as fence skips. Suffix messages run on the NEW per-device worker
   only after that device's OLD drain gate is set, so the first NEW task for a
   device starts after the last OLD-owned task finished: no overtaking.
"""
from __future__ import annotations

import hashlib
import json
import os
import queue
import threading
import time
import traceback
from typing import Any

import pika

from .broker import ManagementClient, broker_endpoints, connect_blocking, declare_queue, queue_metric_sample
from .model import DEVICES, QUEUE_NAME, analyze_run, render_report
from .runtime import (JsonlRecorder, RunPaths, hostname, read_json, read_jsonl,
                       wait_for_file, write_json_atomic)


def work_seconds(device: str, dseq: int, params: dict[str, Any]) -> float:
    digest = hashlib.sha256(f'{device}:{dseq}:t09'.encode('utf-8')).digest()
    jitter = int.from_bytes(digest[:4], 'big') / (2 ** 32)
    return params['work_base_s'] + jitter * params['work_jitter_s']


class WorkItem:
    __slots__ = ('tag', 'device', 'dseq', 'gseq', 'accept_wall', 'body', 'enq_mono')

    def __init__(self, tag: int, body: dict[str, Any], enq_mono: float):
        self.tag = tag
        self.device = str(body['device'])
        self.dseq = int(body['dseq'])
        self.gseq = int(body.get('gseq', -1))
        self.accept_wall = float(body['accept_wall'])
        self.body = body
        self.enq_mono = enq_mono


class DeviceWorker(threading.Thread):
    """Serial executor for one device on one broker side."""

    def __init__(self, device: str, side: 'ConsumerSide', params: dict[str, Any],
                 exec_recorder: JsonlRecorder, gate: threading.Event | None,
                 watermark: dict[str, int]):
        super().__init__(name=f'worker-{side.name}-{device}', daemon=True)
        self.device = device
        self.side = side
        self.params = params
        self.exec_recorder = exec_recorder
        # None for the OLD side: every delivered item is executed. For the NEW
        # side the gate is set only after OLD fully drains, and watermark carries
        # the per-device dseq OLD actually terminated, so the NEW worker skips the
        # exact old prefix and executes only the suffix.
        self.gate = gate
        self.watermark = watermark
        self.inbox: queue.Queue[WorkItem | None] = queue.Queue()
        self._seen: set[tuple[str, int]] = set()

    def run(self) -> None:
        while True:
            item = self.inbox.get()
            try:
                if item is None:
                    return
                self._process_item(item)
            except Exception:
                self.side.recorder.write('worker-error', side=self.side.name,
                                          device=self.device,
                                          error=traceback.format_exc()[-1500:])
            finally:
                self.inbox.task_done()

    def _process_item(self, item: WorkItem) -> None:
        key = (self.device, item.dseq)
        if key in self._seen:
            self.side.skip_recorder.write('duplicate-delivery', side=self.side.name,
                                          device=self.device, dseq=item.dseq, tag=item.tag)
            self.side.request_ack(item.tag)
            self.side.note_processed()
            return
        self._seen.add(key)

        if self.gate is not None:
            self.gate.wait(timeout=30.0)
            fence_dseq = int(self.watermark.get(self.device, 0))
            if item.dseq <= fence_dseq:
                self.side.skip_recorder.write(
                    'skip', side='new', device=self.device, dseq=item.dseq, tag=item.tag,
                    reason='fence-prefix-after-old-drain', old_watermark=fence_dseq)
                self.side.request_ack(item.tag)
                self.side.note_processed()
                return

        start_wall = time.time()
        wait_ms = (start_wall - item.accept_wall) * 1000.0
        work_s = work_seconds(self.device, item.dseq, self.params)
        time.sleep(work_s)
        finish_wall = time.time()
        self.exec_recorder.write(
            'exec', device=self.device, dseq=item.dseq, gseq=item.gseq,
            side=self.side.name, tag=item.tag,
            accept_wall=item.accept_wall,
            start_wall=start_wall, start_mono=time.monotonic(),
            finish_wall=finish_wall,
            wait_ms=round(wait_ms, 3), work_ms=round(work_s * 1000, 2))
        if self.gate is None:
            if item.dseq > int(self.watermark.get(self.device, 0)):
                self.watermark[self.device] = item.dseq
        self.side.request_ack(item.tag)
        self.side.note_processed()


class ConsumerSide:
    """One broker side: owner thread runs the pika pump; device workers do work."""

    def __init__(self, name: str, endpoint: dict[str, Any], params: dict[str, Any],
                 paths: RunPaths, recorder: JsonlRecorder, exec_recorder: JsonlRecorder,
                 skip_recorder: JsonlRecorder, devices: list[str],
                 exclusive: bool, prefetch: int, consumer_tag: str,
                 watermark: dict[str, int],
                 gate_events: dict[str, threading.Event] | None = None):
        self.name = name
        self.endpoint = endpoint
        self.params = params
        self.paths = paths
        self.recorder = recorder
        self.exec_recorder = exec_recorder
        self.skip_recorder = skip_recorder
        self.devices = devices
        self.exclusive = exclusive
        self.prefetch = prefetch
        self.consumer_tag = consumer_tag
        self.watermark = watermark
        self.gate_events = gate_events

        self.thread = threading.Thread(name=f'consumer-{name}', target=self._run, daemon=True)
        self.ready_event = threading.Event()
        self.cancel_ok_event = threading.Event()
        self.start_event = threading.Event() if name == 'new' else None
        self.stop_event = threading.Event()

        self.connection: pika.BlockingConnection | None = None
        self.channel: Any = None
        self.workers: dict[str, DeviceWorker] = {}
        self.ack_queue: queue.Queue[int] = queue.Queue()
        self.rate_lock = threading.Lock()
        self.delivery_ts: list[float] = []
        self.ack_ts: list[float] = []

        self._state_lock = threading.Lock()
        self.delivered_count = 0
        self.processed_count = 0
        self.ack_sent_count = 0
        self.inline_ack_count = 0
        self.delivered_max: dict[str, int] = {d: 0 for d in devices}
        self.fence: dict[str, int] = {d: 0 for d in devices}
        self.fence_snapshot: dict[str, int] = {}
        self.cancel_requested = threading.Event()
        self.cancel_sent = False
        self.cancel_sent_mono: float | None = None
        self.cancel_ok_mono: float | None = None
        self.cancel_ok_wall: float | None = None
        self.error: str | None = None

    # -- counters ---------------------------------------------------------
    def note_delivered(self, device: str, dseq: int) -> None:
        with self._state_lock:
            self.delivered_count += 1
            if dseq > self.delivered_max[device]:
                self.delivered_max[device] = dseq

    def note_processed(self) -> None:
        with self._state_lock:
            self.processed_count += 1

    def request_ack(self, tag: int) -> None:
        self.ack_queue.put(tag)

    def mark_delivery(self) -> None:
        with self.rate_lock:
            self.delivery_ts.append(time.monotonic())

    def mark_ack(self) -> None:
        with self.rate_lock:
            self.ack_ts.append(time.monotonic())

    def rate_timelines(self) -> dict[str, list[float]]:
        with self.rate_lock:
            return {'delivery': list(self.delivery_ts), 'ack': list(self.ack_ts)}

    def counts(self) -> dict[str, int]:
        with self._state_lock:
            return {'delivered': self.delivered_count, 'processed': self.processed_count,
                    'ack_sent': self.ack_sent_count, 'inline_ack': self.inline_ack_count}

    def client_unacked(self) -> int:
        counts = self.counts()
        return counts['delivered'] - counts['ack_sent']

    def _drain_acks(self) -> None:
        assert self.channel is not None
        while True:
            try:
                tag = self.ack_queue.get_nowait()
            except queue.Empty:
                return
            try:
                self.channel.basic_ack(delivery_tag=tag)
                self.mark_ack()
                with self._state_lock:
                    self.ack_sent_count += 1
            except Exception as exc:
                self.recorder.write('ack-error', side=self.name, tag=tag,
                                    error=f'{type(exc).__name__}: {exc}'[:300])

    # -- pika callbacks (run on the consumer owner thread) ----------------
    def _on_message(self, channel: Any, method: Any, properties: Any, body: bytes) -> None:
        try:
            message = json.loads(body.decode('utf-8'))
        except Exception:
            self.recorder.write('bad-body', side=self.name, length=len(body))
            channel.basic_ack(delivery_tag=method.delivery_tag)
            return
        item = WorkItem(method.delivery_tag, message, time.monotonic())
        self.note_delivered(item.device, item.dseq)
        self.mark_delivery()

        # Fast path for the CancelOk snapshot prefix: those keys were already
        # delivered to OLD before the confirmation and OLD drains them, so the
        # NEW dual copy is an idempotent skip acked on this thread. Keys above
        # the snapshot (the cancel-window boundary and the live tail) go to the
        # per-device worker, which rechecks the final OLD watermark under the gate.
        if self.name == 'new' and item.dseq <= self.fence.get(item.device, 0):
            self.skip_recorder.write('skip', side='new', device=item.device, dseq=item.dseq,
                                     tag=item.tag, reason='fence-snapshot-prefix')
            channel.basic_ack(delivery_tag=item.tag)
            self.mark_ack()
            with self._state_lock:
                self.inline_ack_count += 1
                self.ack_sent_count += 1
            return

        worker = self.workers.get(item.device)
        if worker is None:
            self.recorder.write('no-worker', side=self.name, device=item.device)
            channel.basic_ack(delivery_tag=item.tag)
            return
        worker.inbox.put(item)

    def _on_cancel_ok(self, method_frame: Any) -> None:
        self.cancel_ok_mono = time.monotonic()
        self.cancel_ok_wall = time.time()
        with self._state_lock:
            self.fence_snapshot = dict(self.delivered_max)
        self.recorder.write('cancel-ok', side=self.name, consumer_tag=self.consumer_tag,
                            ts_mono=self.cancel_ok_mono, ts_wall=self.cancel_ok_wall,
                            fence=dict(self.fence_snapshot),
                            cancel_ok_consumer_tag=getattr(method_frame.method, 'consumer_tag', None))
        self.cancel_ok_event.set()

    # -- thread body ------------------------------------------------------
    def _run(self) -> None:
        try:
            self.connection = connect_blocking(self.endpoint, f'cutover-{self.name}')
            self.channel = self.connection.channel()
            self.channel.basic_qos(prefetch_count=self.prefetch)
            declare_queue(self.channel)

            if self.start_event is not None:
                while not self.start_event.is_set() and not self.stop_event.is_set():
                    self.connection.process_data_events(time_limit=0.05)
                if self.stop_event.is_set():
                    return

            for device in self.devices:
                gate = self.gate_events.get(device) if self.gate_events else None
                worker = DeviceWorker(device, self, self.params, self.exec_recorder,
                                      gate, self.watermark)
                self.workers[device] = worker
                worker.start()

            self.channel.basic_consume(
                queue=QUEUE_NAME, on_message_callback=self._on_message,
                auto_ack=False, exclusive=self.exclusive, consumer_tag=self.consumer_tag)
            self.ready_event.set()
            self.recorder.write('consumer-ready', side=self.name, hostname=hostname(),
                                consumer_tag=self.consumer_tag, exclusive=self.exclusive,
                                prefetch=self.prefetch, endpoint=self.endpoint['host'],
                                port=self.endpoint['port'])

            while not self.stop_event.is_set():
                if self.cancel_requested.is_set() and not self.cancel_sent:
                    self.cancel_sent = True
                    self.cancel_sent_mono = time.monotonic()
                    queue_depths = {device: worker.inbox.qsize()
                                    for device, worker in self.workers.items()}
                    self.recorder.write('cancel-sent', side=self.name,
                                        consumer_tag=self.consumer_tag,
                                        ts_mono=self.cancel_sent_mono, ts_wall=time.time(),
                                        worker_queue_depths=queue_depths,
                                        client_unacked=self.client_unacked(),
                                        delivered_max=dict(self.delivered_max))
                    self.channel._impl.basic_cancel(self.consumer_tag,
                                                    callback=self._on_cancel_ok)
                self._drain_acks()
                self.connection.process_data_events(time_limit=0.02)
                self._drain_acks()
        except Exception:
            self.error = traceback.format_exc()[-2000:]
            self.recorder.write('consumer-fatal', side=self.name, error=self.error)
            self.ready_event.set()
            self.cancel_ok_event.set()
        finally:
            for worker in self.workers.values():
                worker.inbox.put(None)
            deadline = time.monotonic() + 5
            for worker in self.workers.values():
                remaining = max(0.1, deadline - time.monotonic())
                worker.join(timeout=remaining)
            with _quiet():
                if self.channel is not None and self.channel.is_open:
                    self.channel.close()
            with _quiet():
                if self.connection is not None and self.connection.is_open:
                    self.connection.close()


class _quiet:
    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return True


class MetricsObserver(threading.Thread):
    """Polls both Management APIs at a fixed interval; keeps samples in memory."""

    def __init__(self, endpoints: dict[str, dict[str, Any]], recorder: JsonlRecorder,
                 interval: float):
        super().__init__(name='metrics-observer', daemon=True)
        self.clients = {side: ManagementClient(ep) for side, ep in endpoints.items()}
        self.recorder = recorder
        self.interval = interval
        self.stop_event = threading.Event()
        self.samples: list[dict[str, Any]] = []
        self.overviews: dict[str, dict[str, Any]] = {}

    def _sample_row(self) -> dict[str, Any]:
        sample: dict[str, Any] = {'ts_mono': time.monotonic(), 'ts_wall': time.time()}
        for side in ('old', 'new'):
            try:
                snapshot = self.clients[side].queue_snapshot()
            except Exception:
                snapshot = None
            metrics = queue_metric_sample(snapshot)
            for key, value in metrics.items():
                sample[f'{side}_{key}'] = value
        return sample

    def sample_once(self, kind: str = 'metric-final') -> dict[str, Any]:
        sample = self._sample_row()
        self.samples.append(sample)
        self.recorder.write(kind, **sample)
        return sample

    def run(self) -> None:
        for side, client in self.clients.items():
            try:
                self.overviews[side] = client.wait_ready(attempts=40, delay=0.5)
            except Exception as exc:
                self.recorder.write('mgmt-unavailable', side=side, error=str(exc)[:300])
        while not self.stop_event.is_set():
            sample = self._sample_row()
            self.samples.append(sample)
            self.recorder.write('metric', **sample)
            self.stop_event.wait(self.interval)

    def final_snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for side, client in self.clients.items():
            out[side] = {'queue': client.queue_snapshot(),
                         'consumers': client.consumers(),
                         'channels': client.channels()}
        return out


def default_params(args: Any) -> dict[str, Any]:
    quick = bool(getattr(args, 'quick', False))
    params = {
        'rate_per_s': float(getattr(args, 'rate', None) or (120.0 if quick else 100.0)),
        'pressure_duration_s': float(getattr(args, 'duration', None) or (45.0 if quick else 90.0)),
        'settle_s': float(getattr(args, 'settle', None) or (6.0 if quick else 16.0)),
        'prefetch_old': 6 if quick else 12,
        'prefetch_new': 128 if quick else 256,
        'work_base_s': 0.006 if quick else 0.008,
        'work_jitter_s': 0.008 if quick else 0.010,
        'observe_interval_s': 0.05,
        'prefetch_trigger_unacked': 5 if quick else 8,
        'prefetch_trigger_wait_s': 2.0 if quick else 2.5,
    }
    return params


def _wait_counts(side: ConsumerSide, predicate: Any, timeout: float, label: str,
                 recorder: JsonlRecorder) -> bool:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        counts = side.counts()
        last = counts
        if predicate(counts, side):
            return True
        time.sleep(0.02)
    recorder.write('wait-timeout', label=label, counts=last, error=side.error)
    return False


def run_cutover(paths: RunPaths, args: Any) -> int:
    params = default_params(args)
    started_wall = time.time()
    endpoints = broker_endpoints()

    # Lab runs share one kernel clock across peer containers. The schedule aligns
    # a burst with the Cancel instant so the old prefetch buffer really holds
    # prefetched-unstarted events, and moves the producer's write target to NEW
    # shortly after the confirmation while the publish loop never stops.
    if os.environ.get('LAB_EXPERIMENT') and not getattr(args, 'no_schedule', False):
        if getattr(args, 'quick', False):
            params.update(burst_size=56,
                          burst_at_wall=started_wall + 7.0,
                          cancel_at_wall=started_wall + 7.12,
                          switch_at_wall=started_wall + 7.8,
                          burst_cancel_delay_s=0.03)
        else:
            params.update(burst_size=120,
                          burst_at_wall=started_wall + 12.0,
                          cancel_at_wall=started_wall + 12.12,
                          switch_at_wall=started_wall + 13.5,
                          burst_cancel_delay_s=0.03)

    write_json_atomic(paths.control, {
        'run_id': paths.run_id, 'created_wall': started_wall,
        'devices': DEVICES, **params,
    })

    event_rec = JsonlRecorder(paths.events_log)
    exec_rec = JsonlRecorder(paths.exec_log)
    skip_rec = JsonlRecorder(paths.skip_log)
    metric_rec = JsonlRecorder(paths.metric_log)
    event_rec.write('role-start', role='cutover', hostname=hostname(), pid=__import__('os').getpid(),
                    params=params, endpoints={s: {'host': e['host'], 'port': e['port']}
                                              for s, e in endpoints.items()},
                    pika_version=pika.__version__,
                    python_version=__import__('sys').version.split()[0])

    observer = MetricsObserver(endpoints, metric_rec, params['observe_interval_s'])
    observer.start()

    gate_events = {device: threading.Event() for device in DEVICES}
    # Final per-device dseq the OLD workers actually terminated; the NEW workers
    # skip every dseq at or below this watermark after the drain gate opens.
    old_watermark = {device: 0 for device in DEVICES}
    old_side = ConsumerSide('old', endpoints['old'], params, paths, event_rec, exec_rec,
                            skip_rec, DEVICES, exclusive=True,
                            prefetch=params['prefetch_old'], consumer_tag='t09-old-exclusive',
                            watermark=old_watermark, gate_events=None)
    new_side = ConsumerSide('new', endpoints['new'], params, paths, event_rec, exec_rec,
                            skip_rec, DEVICES, exclusive=False,
                            prefetch=params['prefetch_new'], consumer_tag='t09-new-authority',
                            watermark=old_watermark, gate_events=gate_events)
    old_side.thread.start()
    new_side.thread.start()

    exit_code = 0
    try:
        if not old_side.ready_event.wait(timeout=40):
            raise RuntimeError(f'old consumer did not become ready: {old_side.error}')
        event_rec.write('old-consumer-ready', counts=old_side.counts())
        write_json_atomic(paths.topology_ready, {
            'run_id': paths.run_id, 'ready_wall': time.time(),
            'queue': QUEUE_NAME, 'devices': DEVICES,
            'old': {'host': endpoints['old']['host'], 'port': endpoints['old']['port']},
            'new': {'host': endpoints['new']['host'], 'port': endpoints['new']['port']},
        })

        pressure_ready = wait_for_file(paths.pressure_ready, timeout=120, poll=0.5)
        if pressure_ready is None:
            event_rec.write('pressure-ready-missing', note='no independent pressure peer in this run')
        else:
            event_rec.write('pressure-ready', pressure=pressure_ready)

        # Wait for the independent pressure burst, then issue the cancel only
        # once the OLD consumer's own unacked gap (delivered but not yet acked,
        # i.e. its prefetched outstanding set) reaches the trigger. This aligns
        # the confirmation with a real prefetch backlog rather than a clock guess.
        burst_marker = wait_for_file(paths.burst_started, timeout=30, poll=0.02)
        prefetch_triggered = False
        peak_client_unacked = 0
        if burst_marker is not None:
            trigger_unacked = int(params.get('prefetch_trigger_unacked', 6))
            trigger_deadline = time.monotonic() + float(
                params.get('prefetch_trigger_wait_s', 5.0))
            while time.monotonic() < trigger_deadline:
                gap = old_side.client_unacked()
                if gap > peak_client_unacked:
                    peak_client_unacked = gap
                if gap >= trigger_unacked:
                    prefetch_triggered = True
                    break
                time.sleep(0.02)
            event_rec.write('prefetch-trigger', triggered=prefetch_triggered,
                            peak_client_unacked=peak_client_unacked,
                            threshold=trigger_unacked,
                            marker_at_wall=burst_marker.get('at_wall'),
                            cancel_gap=old_side.client_unacked())
        elif params.get('cancel_at_wall'):
            cancel_at_wall = float(params['cancel_at_wall'])
            while time.time() < cancel_at_wall:
                time.sleep(0.05)
            event_rec.write('schedule-cancel-due', cancel_at_wall=cancel_at_wall,
                            overshoot_ms=round((time.time() - cancel_at_wall) * 1000, 1))
        else:
            settle_deadline = time.monotonic() + params['settle_s']
            while time.monotonic() < settle_deadline:
                time.sleep(0.25)
        event_rec.write('settle-done', settle_s=params['settle_s'],
                        burst_aligned=burst_marker is not None,
                        prefetch_triggered=prefetch_triggered,
                        peak_client_unacked=peak_client_unacked,
                        old_counts=old_side.counts(),
                        old_delivered_max=dict(old_side.delivered_max))

        # --- The handoff: cancel the exclusive old consumer at the confirmed point.
        old_side.cancel_requested.set()
        event_rec.write('cancel-requested', ts_wall=time.time(),
                        ts_mono=time.monotonic())
        if not old_side.cancel_ok_event.wait(timeout=20):
            raise RuntimeError('old Basic.CancelOk not received')

        # Authoritative broker-side unacked/consumer state at the confirmation
        # instant, sampled directly rather than from the 20 Hz observer grid.
        try:
            cancel_broker_old = queue_metric_sample(
                observer.clients['old'].queue_snapshot())
        except Exception:
            cancel_broker_old = None
        event_rec.write('cancel-broker-sample', at='cancel-ok',
                        old_queue=cancel_broker_old)

        snapshot_fence = dict(old_side.fence_snapshot or old_side.delivered_max)
        event_rec.write('cancel-ok-snapshot-fence', fence=snapshot_fence)
        # The NEW callback fast-skips this snapshot prefix; the gated workers
        # reconcile the small cancel-window remainder against the final watermark.
        new_side.fence = snapshot_fence
        if new_side.start_event is not None:
            new_side.start_event.set()
        event_rec.write('new-consumer-started', ts_wall=time.time(), ts_mono=time.monotonic())

        # Drain every delivered OLD message (in progress + prefetched unstarted +
        # cancel-window deliveries) to its terminal record and ack.
        drained = _wait_counts(
            old_side,
            lambda counts, side: counts['delivered'] > 0
            and counts['processed'] == counts['delivered']
            and counts['ack_sent'] == counts['delivered'],
            timeout=40, label='old-drain', recorder=event_rec)
        if not drained:
            raise RuntimeError('old side did not drain its delivered set')
        # Brief stability confirm so no dispatch batch is still queued in pika's
        # blocking events around CancelOk; the worker watermark recheck closes the
        # remaining boundary race regardless.
        last_counts = old_side.counts()
        stable = False
        stable_deadline = time.monotonic() + 5
        while time.monotonic() < stable_deadline:
            time.sleep(0.08)
            current_counts = old_side.counts()
            if (current_counts == last_counts
                    and current_counts['processed'] == current_counts['delivered']
                    and current_counts['ack_sent'] == current_counts['delivered']):
                stable = True
                break
            last_counts = current_counts
        if not stable:
            raise RuntimeError('old drain counters never stabilized')

        final_fence = dict(old_watermark)
        event_rec.write('old-drained', ts_wall=time.time(), ts_mono=time.monotonic(),
                        counts=old_side.counts(), fence=final_fence,
                        delivery_max=dict(old_side.delivered_max))
        for device in DEVICES:
            gate_events[device].set()
        event_rec.write('authority-transfer', ts_wall=time.time(), ts_mono=time.monotonic(),
                        final_fence=final_fence,
                        cancel_ok_mono=old_side.cancel_ok_mono,
                        cancel_send_to_ok_ms=(round(
                            (old_side.cancel_ok_mono - old_side.cancel_sent_mono) * 1000, 2)
                            if old_side.cancel_ok_mono and old_side.cancel_sent_mono else None))

        # Wait for the independent pressure vessel to finish its planned window.
        pressure_summary = wait_for_file(paths.pressure_summary, timeout=200, poll=1.0)
        if pressure_summary is None:
            event_rec.write('pressure-summary-missing')
        else:
            event_rec.write('pressure-done', summary={k: pressure_summary.get(k)
                                                       for k in ('sent', 'confirmed_both',
                                                                 'confirm_failures',
                                                                 'actual_rate_per_s',
                                                                 'gap_ms_max',
                                                                 'gaps_over_150ms')})

        # Let the NEW authority drain the live tail and the fence-prefix acks.
        _wait_counts(
            new_side,
            lambda counts, side: counts['delivered'] > 0
            and counts['ack_sent'] == counts['delivered'],
            timeout=60, label='new-drain', recorder=event_rec)
        time.sleep(1.0)
        _wait_counts(
            new_side,
            lambda counts, side: counts['ack_sent'] == counts['delivered'],
            timeout=15, label='new-drain-stable', recorder=event_rec)
        event_rec.write('drain-complete', old_counts=old_side.counts(),
                        new_counts=new_side.counts())

        # Wait for broker-side unacked to settle and for the consumer-count
        # fields to reflect the steady post-handover state, then record a stable
        # final sample so the verdict's last-sample checks do not race shutdown.
        for _ in range(100):
            mo = queue_metric_sample(observer.clients['old'].queue_snapshot())
            mn = queue_metric_sample(observer.clients['new'].queue_snapshot())
            if (mo['unacked'] == 0 and mn['unacked'] == 0
                    and mo['consumers'] == 0 and mn['consumers'] == 1):
                break
            time.sleep(0.1)
        stable_sample = observer.sample_once()
        event_rec.write('broker-quiesce', stable_sample=stable_sample)

        final_snapshots = observer.final_snapshot()
        write_json_atomic(paths.cutover_dir / 'final-broker-snapshots.json', final_snapshots)
        event_rec.write('final-snapshot',
                        old_queue=(final_snapshots.get('old') or {}).get('queue'),
                        new_queue=(final_snapshots.get('new') or {}).get('queue'))
    except Exception:
        exit_code = 1
        event_rec.write('cutover-fatal', error=traceback.format_exc()[-3000:])
    finally:
        observer.stop_event.set()
        observer.join(timeout=3)
        old_side.stop_event.set()
        new_side.stop_event.set()
        time.sleep(0.3)
        event_rec.close()
        exec_rec.close()
        skip_rec.close()
        metric_rec.close()

    verdict = _build_and_write_verdict(paths, observer, endpoints, started_wall, params,
                                       exit_code, old_side, new_side)
    if exit_code == 0 and not verdict['passed']:
        exit_code = 3
    summary_line = {
        'run_id': paths.run_id, 'passed': verdict['passed'], 'exit_code': exit_code,
        'counts': verdict['counts'],
        'wait_max_ms': verdict['wait_stats'].get('max_ms'),
        'checks_failed': [c['id'] for c in verdict['checks'] if not c['pass']],
        'report': str(paths.report_path),
    }
    print('CUTOVER_RESULT ' + json.dumps(summary_line, ensure_ascii=False))
    return exit_code


def _build_and_write_verdict(paths: RunPaths, observer: MetricsObserver,
                             endpoints: dict[str, dict[str, Any]], started_wall: float,
                             params: dict[str, Any], runtime_error_code: int,
                             old_side: 'ConsumerSide | None' = None,
                             new_side: 'ConsumerSide | None' = None) -> dict[str, Any]:
    from .rateline import bin_rates
    send_records = read_jsonl(paths.send_log)
    exec_records = read_jsonl(paths.exec_log)
    skip_records = read_jsonl(paths.skip_log)
    events = read_jsonl(paths.events_log)
    verdict = analyze_run(send_records, exec_records, skip_records, observer.samples, events)
    if runtime_error_code != 0:
        verdict['passed'] = False
        verdict['checks'].append({'id': 'runtime', 'name': '切流服务运行无异常',
                                  'pass': False, 'detail': 'see events.jsonl cutover-fatal'})

    cancel_ok_event = next((e for e in reversed(events) if e.get('kind') == 'cancel-ok'), None)
    cancel_ok_mono = cancel_ok_event.get('ts_mono') if cancel_ok_event else None
    cancel_ok_wall = cancel_ok_event.get('ts_wall') if cancel_ok_event else None
    cancel_ok_utc = (time.strftime('%Y-%m-%dT%H:%M:%S.%f',
                                   time.gmtime(cancel_ok_wall))[:-3] + 'Z'
                     if cancel_ok_wall else None)

    client_rates: dict[str, Any] = {}
    if cancel_ok_mono is not None and old_side is not None and new_side is not None:
        old_tl = old_side.rate_timelines()
        new_tl = new_side.rate_timelines()
        client_rates = {
            'bin_width_s': 0.25,
            'old_delivery': bin_rates(old_tl['delivery'], cancel_ok_mono),
            'old_ack': bin_rates(old_tl['ack'], cancel_ok_mono),
            'new_delivery': bin_rates(new_tl['delivery'], cancel_ok_mono),
            'new_ack': bin_rates(new_tl['ack'], cancel_ok_mono),
        }
    pressure_rates: list[dict[str, Any]] = []
    if cancel_ok_wall is not None:
        accept_walls = [float(r['accept_wall']) for r in send_records
                        if r.get('kind') == 'send' and r.get('accept_wall')]
        pressure_rates = bin_rates(accept_walls, cancel_ok_wall)
    verdict['client_rates'] = client_rates
    verdict['pressure_rates'] = pressure_rates

    pressure_summary = read_json(paths.pressure_summary) or {}
    pressure_meta = pressure_summary
    meta = {
        'run_id': paths.run_id,
        'generated_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'cancel_ok_utc': cancel_ok_utc,
        'params': params,
        'pika_version': pika.__version__,
        'python_version': __import__('sys').version.split()[0],
        'service': {'hostname': hostname()},
        'pressure': {
            'hostname': pressure_meta.get('hostname'),
            'duration_s': pressure_meta.get('duration_s'),
            'target_rate': params['rate_per_s'],
            'actual_rate_per_s': pressure_meta.get('actual_rate_per_s'),
            'sent': pressure_meta.get('sent'),
            'burst_sent': pressure_meta.get('burst_sent'),
            'burst_size_planned': pressure_meta.get('burst_size_planned'),
            'switched_to_new_only': pressure_meta.get('switched_to_new_only'),
            'switch_at_wall': pressure_meta.get('switch_at_wall'),
            'gap_ms_max': pressure_meta.get('gap_ms_max'),
        },
        'brokers': {
            side: {
                'host': endpoints[side]['host'], 'port': endpoints[side]['port'],
                'mgmt_port': endpoints[side]['mgmt_port'],
                'container': f'{paths.run_id}-{side}',
                'rabbitmq_version': (observer.overviews.get(side) or {}).get('rabbitmq_version'),
                'management_version': (observer.overviews.get(side) or {}).get('management_version'),
                'node': (observer.overviews.get(side) or {}).get('node'),
            } for side in ('old', 'new')
        },
    }
    write_json_atomic(paths.verdict_path, {'meta': meta, 'verdict': verdict})
    paths.report_path.write_text(render_report(verdict, meta), encoding='utf-8')

    order_payload = {
        device: {
            'start_order_dseq': verdict['per_device'].get(device, {}).get('start_order', []),
            'boundary': verdict['per_device'].get(device, {}).get('boundary'),
            'wait_ms': verdict['per_device'].get(device, {}).get('wait_ms'),
        } for device in DEVICES}
    write_json_atomic(paths.order_path, order_payload)

    ra = verdict.get('rate_analysis') or {}
    if ra.get('curve'):
        import csv
        with paths.rate_curve_path.open('w', encoding='utf-8', newline='') as handle:
            writer = csv.DictWriter(handle, fieldnames=list(ra['curve'][0].keys()))
            writer.writeheader()
            writer.writerows(ra['curve'])
    return verdict
