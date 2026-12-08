"""Independent pressure vessel role for the T09 handover experiment.

Runs in its own lab peer container. It is the only producer of the device-order
stream and never stops: a paced steady stream at ``rate_per_s`` with round-robin
devices and per-device monotonic ``dseq``. The run control may carry a wall-clock
schedule (shared kernel clock across the lab containers):

- ``burst_at_wall``: emit ``burst_size`` messages back-to-back to both brokers,
  filling the old exclusive consumer's prefetch window at the cutover instant;
- ``switch_at_wall``: switch the write target from dual-write (old + new) to
  new-only. The publish loop keeps running without a pause, so the producer is
  never stopped by the cutover.

Every emitted message is appended to ``pressure/send-log.jsonl`` with the
targets it was published to and per-broker confirm results.
"""
from __future__ import annotations

import json
import os
import time
import traceback
from typing import Any

from .broker import ConfirmedPublisher, broker_endpoints
from .model import DEVICES, QUEUE_NAME
from .runtime import (JsonlRecorder, RunPaths, hostname, wait_for_file,
                       write_json_atomic)


def load_control(paths: RunPaths, args: Any) -> dict[str, Any]:
    control = wait_for_file(paths.control, timeout=90, poll=0.5) or {}
    params = {
        'rate_per_s': float(getattr(args, 'rate', None) or control.get('rate_per_s', 100.0)),
        'duration_s': float(getattr(args, 'duration', None) or control.get('pressure_duration_s', 90.0)),
        'devices': list(control.get('devices') or DEVICES),
        'schedule': {
            key: control[key] for key in (
                'burst_at_wall', 'cancel_at_wall', 'switch_at_wall', 'burst_size')
            if key in control},
    }
    return params


class PressureVessel:
    def __init__(self, paths: RunPaths, params: dict[str, Any], recorder: JsonlRecorder):
        self.paths = paths
        self.params = params
        self.devices = params['devices']
        self.rate = params['rate_per_s']
        self.interval = 1.0 / self.rate
        self.schedule = params['schedule']
        self.recorder = recorder
        endpoints = broker_endpoints()
        self.endpoints = endpoints
        self.publishers = {side: ConfirmedPublisher(endpoints[side], side, recorder)
                           for side in ('old', 'new')}
        self.device_seq = {device: 0 for device in self.devices}
        self.gseq = 0
        self.sent = 0
        self.confirmed_required = 0
        self.confirm_failures = 0
        self.burst_sent = 0
        self.switched = False
        self.switch_wall: float | None = None
        self.max_gap_ms = 0.0
        self.gap_samples: list[float] = []
        self.per_device: dict[str, dict[str, Any]] = {
            device: {'count': 0, 'first_accept_wall': None, 'last_accept_wall': None}
            for device in self.devices}
        self.last_accept_wall: float | None = None

    def _next_sequence(self) -> tuple[str, int, int]:
        self.gseq += 1
        device = self.devices[(self.gseq - 1) % len(self.devices)]
        self.device_seq[device] += 1
        return device, self.device_seq[device], self.gseq

    def emit(self, phase: str, targets: tuple[str, ...]) -> dict[str, Any]:
        device, dseq, gseq = self._next_sequence()
        accept_wall = time.time()
        if self.last_accept_wall is not None:
            gap_ms = (accept_wall - self.last_accept_wall) * 1000.0
            self.gap_samples.append(gap_ms)
            if gap_ms > self.max_gap_ms:
                self.max_gap_ms = gap_ms
        self.last_accept_wall = accept_wall

        body_obj = {'run': self.paths.run_id, 'gseq': gseq, 'device': device,
                    'dseq': dseq, 'accept_wall': accept_wall,
                    'accept_mono': time.monotonic(), 'phase': phase}
        body = json.dumps(body_obj, separators=(',', ':')).encode('utf-8')
        message_id = f'{self.paths.run_id}:{device}:{dseq}'
        headers = {'x-run': self.paths.run_id, 'x-device': device,
                   'x-dseq': str(dseq), 'x-gseq': str(gseq), 'x-phase': phase}

        results: dict[str, Any] = {}
        all_ok = True
        for side in targets:
            ok, error = self.publishers[side].publish_with_retry(body, message_id, headers)
            results[f'confirm_{side}'] = ok
            results[f'error_{side}'] = error
            if not ok:
                all_ok = False

        record = {'kind': 'send', 'gseq': gseq, 'device': device, 'dseq': dseq,
                  'accept_wall': accept_wall, 'message_id': message_id,
                  'phase': phase, 'targets': list(targets), **results}
        self.recorder.write('send', **{k: v for k, v in record.items() if k != 'kind'})

        self.sent += 1
        self.confirmed_required += 1
        if all_ok:
            pass
        else:
            self.confirm_failures += 1
        stats = self.per_device[device]
        stats['count'] += 1
        if stats['first_accept_wall'] is None:
            stats['first_accept_wall'] = accept_wall
        stats['last_accept_wall'] = accept_wall
        if phase == 'burst':
            self.burst_sent += 1
        return record

    def maybe_burst(self) -> None:
        burst_at = self.schedule.get('burst_at_wall')
        burst_size = int(self.schedule.get('burst_size', 0))
        if burst_at is None or burst_size <= 0 or self.burst_sent or time.time() < burst_at:
            return
        write_json_atomic(self.paths.burst_started, {
            'kind': 'burst-started', 'at_wall': time.time(),
            'scheduled_wall': burst_at, 'size': burst_size, 'hostname': hostname()})
        self.recorder.write('phase-burst-start', at_wall=time.time(),
                            scheduled_wall=burst_at, size=burst_size)
        for _ in range(burst_size):
            self.emit('burst', ('old', 'new'))
        write_json_atomic(self.paths.burst_done, {
            'kind': 'burst-done', 'at_wall': time.time(), 'burst_sent': self.burst_sent})
        self.recorder.write('phase-burst-done', at_wall=time.time(), burst_sent=self.burst_sent)

    def maybe_switch(self) -> tuple[str, ...]:
        switch_at = self.schedule.get('switch_at_wall')
        if switch_at is not None and time.time() >= switch_at:
            if not self.switched:
                self.switched = True
                self.switch_wall = time.time()
                self.recorder.write('phase-switch', at_wall=self.switch_wall,
                                    scheduled_wall=switch_at, targets=['new'])
            return ('new',)
        return ('old', 'new')

    def run(self, duration_s: float) -> dict[str, Any]:
        started_wall = time.time()
        start_mono = time.monotonic()
        deadline = start_mono + duration_s
        next_at = start_mono
        while time.monotonic() < deadline:
            now_mono = time.monotonic()
            if now_mono < next_at:
                time.sleep(min(self.interval, next_at - now_mono))
            next_at += self.interval
            if time.monotonic() - next_at > 0.2:
                next_at = time.monotonic()

            self.maybe_burst()
            targets = self.maybe_switch()
            self.emit('steady', targets)

        ended_wall = time.time()
        gaps = sorted(self.gap_samples)

        def pct(p: float) -> float | None:
            if not gaps:
                return None
            idx = min(len(gaps) - 1, int(round(p * (len(gaps) - 1))))
            return round(gaps[idx], 2)

        return {
            'kind': 'pressure-summary', 'run_id': self.paths.run_id,
            'hostname': hostname(), 'pid': os.getpid(),
            'started_wall': started_wall, 'ended_wall': ended_wall,
            'duration_s': round(ended_wall - started_wall, 2),
            'target_rate_per_s': self.rate, 'devices': self.devices,
            'sent': self.sent, 'confirmed_required': self.confirmed_required,
            'confirm_failures': self.confirm_failures,
            'actual_rate_per_s': round(self.sent / max(1e-9, ended_wall - started_wall), 2),
            'interval_ms_median': pct(0.5), 'interval_ms_p95': pct(0.95),
            'interval_ms_p99': pct(0.99), 'gap_ms_max': round(self.max_gap_ms, 2),
            'gaps_over_150ms': sum(1 for g in self.gap_samples if g > 150.0),
            'burst_size_planned': int(self.schedule.get('burst_size', 0)),
            'burst_sent': self.burst_sent,
            'switch_scheduled': self.schedule.get('switch_at_wall'),
            'switch_at_wall': self.switch_wall,
            'switched_to_new_only': self.switched,
            'per_device': self.per_device, 'queue': QUEUE_NAME,
            'brokers': {side: {'host': ep['host'], 'port': ep['port']}
                        for side, ep in self.endpoints.items()},
        }

    def close(self) -> None:
        for publisher in self.publishers.values():
            publisher.close()


def run_pressure(paths: RunPaths, args: Any) -> int:
    recorder = JsonlRecorder(paths.send_log)
    try:
        params = load_control(paths, args)
        vessel = PressureVessel(paths, params, recorder)
        ready = {
            'kind': 'pressure-ready', 'hostname': hostname(), 'pid': os.getpid(),
            'started_wall': time.time(), 'rate_per_s': params['rate_per_s'],
            'duration_s': params['duration_s'], 'devices': params['devices'],
            'schedule': params['schedule'],
            'brokers': {side: {'host': ep['host'], 'port': ep['port']}
                        for side, ep in vessel.endpoints.items()},
        }
        write_json_atomic(paths.pressure_ready, ready)
        recorder.write('pressure-ready', hostname=hostname(), rate=params['rate_per_s'],
                       duration_s=params['duration_s'], schedule=params['schedule'])
        summary = vessel.run(params['duration_s'])
        recorder.flush()
        write_json_atomic(paths.pressure_summary, summary)
        recorder.write('pressure-done', **{k: v for k, v in summary.items() if k != 'kind'})
        recorder.close()
        vessel.close()
        print('PRESSURE_DONE ' + json.dumps(
            {'run_id': paths.run_id, 'sent': summary['sent'],
             'confirm_failures': summary['confirm_failures'],
             'burst_sent': summary['burst_sent'],
             'switched': summary['switched_to_new_only'],
             'gap_ms_max': summary['gap_ms_max'],
             'actual_rate_per_s': summary['actual_rate_per_s']}, ensure_ascii=False))
        return 0 if summary['confirm_failures'] == 0 else 2
    except Exception:
        traceback.print_exc()
        try:
            recorder.write('pressure-fatal', error=traceback.format_exc()[-2000:])
            recorder.close()
        except Exception:
            pass
        return 1
