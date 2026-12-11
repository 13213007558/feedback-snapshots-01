# Copyright 2026 by the Falcon contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Hot route-publication drill for the default compiled router.

Simulates an operations publish window against a live Falcon app:

* two classes of healthy routes are hammered by concurrent clients,
* a slow request is in flight while the new table is committed,
* one conflicting (failed) switch is attempted and then recovered from,
* dozens of new routes are published without stopping the service.

The drill keeps every hit record and all CPU samples, and verifies:

* zero failures for the two healthy route classes,
* the effective router version matches the publish confirmation,
* the in-flight slow request finishes naturally,
* healthy-request P99 during the publish window stays within 1.25x
  of the pre-publish baseline.

Run with: python tools/route_publish_drill.py [--report PATH]
"""

import argparse
import json
import statistics
import sys
import threading
import time

import falcon
from falcon import testing
from falcon.routing import CompiledRouter
from falcon.routing.compiled import UnacceptableRouteError

NEW_ROUTES = 40
CLIENT_THREADS = 6
BASELINE_SECONDS = 2.0
SETTLE_SECONDS = 1.0
SLOW_SECONDS = 1.2
CLIENT_PAUSE_SECONDS = 0.0002
CPU_SAMPLE_SECONDS = 0.025


class HealthResource:
    def on_get(self, req, resp):
        resp.text = 'ok'


class MetricsResource:
    def on_get(self, req, resp, device_id):
        resp.text = f'metrics:{device_id}'


class SlowResource:
    def on_get(self, req, resp):
        time.sleep(SLOW_SECONDS)
        resp.text = 'slow-done'


class FieldResource:
    def on_get(self, req, resp, sensor_id):
        resp.text = f'field:{sensor_id}'


def percentile(values, pct):
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, round(len(ordered) * pct / 100.0 + 0.4999))
    return ordered[min(rank, len(ordered)) - 1]


class CpuSampler(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.samples = []
        self._stopped = threading.Event()

    def run(self):
        last_wall = time.perf_counter()
        last_cpu = time.process_time()
        while not self._stopped.wait(CPU_SAMPLE_SECONDS):
            wall = time.perf_counter()
            cpu = time.process_time()
            elapsed = wall - last_wall
            if elapsed > 0:
                self.samples.append(
                    {
                        't_ms': round(wall * 1000.0, 1),
                        'cpu_percent': round((cpu - last_cpu) / elapsed * 100.0, 1),
                    }
                )
            last_wall, last_cpu = wall, cpu

    def stop(self):
        self._stopped.set()


class Drill:
    """Drives concurrent healthy traffic while routes are republished."""

    def __init__(self):
        self.router = CompiledRouter()
        self.app = falcon.App(router=self.router)
        self.app.add_route('/health/static', HealthResource())
        self.app.add_route('/devices/{device_id}/metrics', MetricsResource())
        self.app.add_route('/slow/report', SlowResource())

        self.records = []
        self._records_lock = threading.Lock()
        self._stop_clients = threading.Event()
        self._sequence = iter(range(10**9))
        self._started_at = time.perf_counter()
        self.sampler = CpuSampler()

    def _elapsed_ms(self, moment):
        return (moment - self._started_at) * 1000.0

    def _hit(self, client, path, route_class):
        index = next(self._sequence)
        version_before = self.router.version
        began = time.perf_counter()
        failure = None
        status = None
        try:
            result = client.simulate_get(path)
            status = result.status_code
            if status != 200:
                failure = f'status:{status}'
        except Exception as ex:
            failure = f'{type(ex).__name__}: {ex}'
        latency_ms = (time.perf_counter() - began) * 1000.0
        with self._records_lock:
            self.records.append(
                {
                    'seq': index,
                    't_ms': round(self._elapsed_ms(began), 2),
                    'route_class': route_class,
                    'path': path,
                    'status': status,
                    'latency_ms': round(latency_ms, 3),
                    'version_before': version_before,
                    'version_after': self.router.version,
                    'failure': failure,
                }
            )

    def _client_loop(self):
        client = testing.TestClient(self.app)
        toggle = False
        while not self._stop_clients.is_set():
            if toggle:
                self._hit(client, '/devices/dev-7/metrics', 'healthy_var')
            else:
                self._hit(client, '/health/static', 'healthy_static')
            toggle = not toggle
            time.sleep(CLIENT_PAUSE_SECONDS)

    def _slow_call(self, outcome):
        client = testing.TestClient(self.app)
        began = time.perf_counter()
        result = client.simulate_get('/slow/report')
        outcome.update(
            status=result.status_code,
            latency_ms=(time.perf_counter() - began) * 1000.0,
        )

    def _publish(self):
        """Attempt one failed switch, then publish the new routes."""
        # --- Failed switch: a conflicting route must be rejected cleanly,
        #   leaving the effective routing table and its version untouched.
        window_start = self._elapsed_ms(time.perf_counter())
        version_before_failed = self.router.version
        failed_switch_error = None
        try:
            self.app.add_route('/devices/{other_id}/metrics', MetricsResource())
        except UnacceptableRouteError as ex:
            failed_switch_error = str(ex)
        version_after_failed = self.router.version

        # --- Recovery: publish dozens of field routes atomically. The
        #   compile lock is held across the batch so that the new routing
        #   table replaces the old one in a single atomic commit; concurrent
        #   lookups keep being served by the committed snapshot instead of
        #   blocking while the batch is being published.
        field = FieldResource()
        with self.router._compile_lock:
            for num in range(NEW_ROUTES - 1):
                self.app.add_route(f'/field/{num}/sensors/{{sensor_id}}', field)
                time.sleep(0.002)  # simulate per-route publish pipeline work
            self.app.add_route(
                f'/field/{NEW_ROUTES - 1}/sensors/{{sensor_id}}',
                field,
                compile=True,
            )
        confirmed_version = self.router.version
        window_end = self._elapsed_ms(time.perf_counter())

        return {
            'window_start_ms': window_start,
            'window_end_ms': window_end,
            'version_before_failed': version_before_failed,
            'version_after_failed': version_after_failed,
            'failed_switch_error': failed_switch_error,
            'confirmed_version': confirmed_version,
        }

    def _probe_new_routes(self):
        probe = testing.TestClient(self.app)
        failures = []
        for num in range(NEW_ROUTES):
            result = probe.simulate_get(f'/field/{num}/sensors/s-{num}')
            if result.status_code != 200 or result.text != f'field:s-{num}':
                failures.append((num, result.status_code))
        return failures

    def run(self):
        self.sampler.start()
        clients = [
            threading.Thread(target=self._client_loop) for _ in range(CLIENT_THREADS)
        ]
        for thread in clients:
            thread.start()

        # --- Baseline ---------------------------------------------------
        time.sleep(BASELINE_SECONDS)
        baseline_cut_ms = self._elapsed_ms(time.perf_counter())

        # --- Slow request already in flight when the switch happens -----
        slow_outcome = {}
        slow_thread = threading.Thread(target=self._slow_call, args=(slow_outcome,))
        slow_thread.start()
        time.sleep(0.1)  # let the slow request get going before the switch

        publish = self._publish()

        slow_thread.join()
        time.sleep(SETTLE_SECONDS)
        self._stop_clients.set()
        for thread in clients:
            thread.join()
        self.sampler.stop()

        new_route_failures = self._probe_new_routes()
        return self._evaluate(
            publish, baseline_cut_ms, slow_outcome, new_route_failures
        )

    def _evaluate(self, publish, baseline_cut_ms, slow_outcome, new_route_failures):
        healthy = [
            rec for rec in self.records if rec['route_class'].startswith('healthy')
        ]
        baseline_hits = [rec for rec in healthy if rec['t_ms'] < baseline_cut_ms]
        window_hits = [
            rec
            for rec in healthy
            if publish['window_start_ms'] <= rec['t_ms'] <= publish['window_end_ms']
        ]
        healthy_failures = [rec for rec in healthy if rec['failure']]
        baseline_p99 = percentile([rec['latency_ms'] for rec in baseline_hits], 99)
        window_p99 = percentile([rec['latency_ms'] for rec in window_hits], 99)
        p99_ratio = window_p99 / baseline_p99 if baseline_p99 else float('inf')

        checks = {
            'healthy_routes_zero_failures': not healthy_failures,
            'failed_switch_rejected': publish['failed_switch_error'] is not None,
            'failed_switch_kept_version': publish['version_after_failed']
            == publish['version_before_failed'],
            'version_aligned_with_confirmation': self.router.version
            == publish['confirmed_version'],
            'version_incremented_once': publish['confirmed_version']
            == publish['version_before_failed'] + 1,
            'slow_request_finished_naturally': slow_outcome.get('status') == 200
            and slow_outcome.get('latency_ms', 0) >= SLOW_SECONDS * 1000.0,
            'new_routes_all_effective': not new_route_failures,
            'window_p99_within_1_25x': p99_ratio <= 1.25,
        }

        return {
            'checks': checks,
            'passed': all(checks.values()),
            'versions': {
                'before_failed_switch': publish['version_before_failed'],
                'after_failed_switch': publish['version_after_failed'],
                'confirmed': publish['confirmed_version'],
                'effective': self.router.version,
            },
            'failed_switch_error': publish['failed_switch_error'],
            'slow_request': slow_outcome,
            'latency_ms': {
                'baseline_p99': round(baseline_p99, 3),
                'window_p99': round(window_p99, 3),
                'ratio': round(p99_ratio, 3),
                'baseline_hits': len(baseline_hits),
                'window_hits': len(window_hits),
            },
            'healthy_failures': healthy_failures[:20],
            'new_route_failures': new_route_failures,
            'cpu_samples': self.sampler.samples,
            'hit_records': sorted(self.records, key=lambda rec: rec['seq']),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', default='route_publish_report.json')
    args = parser.parse_args()

    report = Drill().run()

    with open(args.report, 'w') as stream:
        json.dump(report, stream, indent=1)

    latency = report['latency_ms']
    print(f'route publish drill report written to {args.report}')
    print(
        f"hits: {len(report['hit_records'])} total, "
        f"{latency['baseline_hits']} baseline, {latency['window_hits']} in window"
    )
    print(
        f"baseline P99 {latency['baseline_p99']:.3f} ms, "
        f"window P99 {latency['window_p99']:.3f} ms, ratio {latency['ratio']:.3f}"
    )
    cpu_values = [sample['cpu_percent'] for sample in report['cpu_samples']]
    if cpu_values:
        print(
            f'cpu samples: {len(cpu_values)}, '
            f'mean {statistics.mean(cpu_values):.1f}%, max {max(cpu_values):.1f}%'
        )
    print(f"versions: {report['versions']}")
    for name, ok in report['checks'].items():
        print(f"{'PASS' if ok else 'FAIL'} {name}")

    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
