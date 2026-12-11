"""Baseline observation on the STOCK artifact (seed extension):

Launch the real Granian CLI with metrics on the old address, hold a blocked
metrics receiver, and measure business short-request P99 + completion progress.
No switch API exists at the base commit; this only characterizes the coupling.
"""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import BlockingMetricsReceiver, get_json, http_request, p99, report, wait_port  # noqa: E402

HOST = os.environ.get('SCENARIO_HOST', '127.0.0.1')
BIZ_PORT = int(os.environ.get('SCENARIO_BIZ_PORT', '18000'))
OLD_PORT = int(os.environ.get('SCENARIO_OLD_METRICS_PORT', '19090'))
WORKERS = int(os.environ.get('SCENARIO_WORKERS', '1'))
HOLD_SECONDS = float(os.environ.get('SCENARIO_HOLD', '7'))


def load_business(threads=4, per_thread=120):
    samples, errors = [], []

    def worker():
        for _ in range(per_thread):
            start = time.perf_counter_ns()
            try:
                status, _, body, _ = http_request(HOST, BIZ_PORT, '/ping', timeout=10)
                if status != 200:
                    errors.append(f'status-{status}')
                else:
                    json.loads(body)
            except Exception as exc:  # noqa: BLE001
                errors.append(type(exc).__name__)
            samples.append((time.perf_counter_ns() - start) / 1e6)

    pool = [threading.Thread(target=worker) for _ in range(threads)]
    started = time.monotonic()
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    return samples, errors, time.monotonic() - started


def poll_counter(stop, series):
    while not stop.is_set():
        try:
            _, payload = get_json(HOST, BIZ_PORT, '/count', timeout=2)
            series.append((round(time.monotonic(), 3), payload['completed']))
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.2)


def scrape_metrics(port, timeout=5.0):
    start = time.perf_counter_ns()
    status, headers, body, _ = http_request(HOST, port, '/metrics', timeout=timeout)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    handled = None
    for line in body.decode('utf-8', 'replace').splitlines():
        if line.startswith('granian_requests_handled{'):
            try:
                handled = int(line.rsplit(' ', 1)[1])
            except ValueError:
                pass
    return {'status': status, 'ms': round(elapsed, 2), 'handled': handled,
            'bytes': len(body), 'content_type': headers.get('content-type')}


def main():
    log_path = Path(os.environ.get('SCENARIO_LOG', '/tmp/scenario-granian.log'))
    log_handle = log_path.open('wb')
    cmd = [
        sys.executable, '-m', 'granian', 'scenario.app:app',
        '--interface', 'asgi',
        '--host', HOST, '--port', str(BIZ_PORT),
        '--workers', str(WORKERS),
        '--metrics',
        '--metrics-address', HOST, '--metrics-port', str(OLD_PORT),
        '--metrics-scrape-interval', '1',
        '--log-level', 'info',
    ]
    proc = subprocess.Popen(cmd, cwd='/work', stdout=log_handle, stderr=subprocess.STDOUT,
                            env=dict(os.environ))
    report(phase='launch', pid=proc.pid, cmd=' '.join(cmd), log=str(log_path))
    blocker = None
    counter_thread = None
    stop_poll = threading.Event()
    series = []
    try:
        wait_port(HOST, BIZ_PORT, timeout=25)
        wait_port(HOST, OLD_PORT, timeout=10)
        # Let the worker push a couple of metrics samples.
        time.sleep(2.2)
        _, count0 = get_json(HOST, BIZ_PORT, '/count')
        baseline_samples, baseline_errors, baseline_wall = load_business()
        baseline_p99 = p99(baseline_samples)
        base_scrape = scrape_metrics(OLD_PORT)

        blocker = BlockingMetricsReceiver(HOST, OLD_PORT)
        report(phase='blocker-opened', peer_header=blocker.header_bytes[:120].decode('latin1', 'replace'))

        counter_thread = threading.Thread(target=poll_counter, args=(stop_poll, series), daemon=True)
        counter_thread.start()

        time.sleep(0.5)
        during_samples, during_errors, during_wall = load_business(threads=4, per_thread=150)
        during_p99 = p99(during_samples)
        during_scrape = scrape_metrics(OLD_PORT, timeout=8)
        time.sleep(max(0.0, HOLD_SECONDS - during_wall - 0.5))
        _, count1 = get_json(HOST, BIZ_PORT, '/count')

        stop_poll.set()
        counter_thread.join(timeout=3)
        blocker.close()
        blocker = None
        time.sleep(1.0)
        after_scrape = scrape_metrics(OLD_PORT)
        _, count2 = get_json(HOST, BIZ_PORT, '/count')

        advances = [(t, c) for t, c in series]
        report(
            phase='result',
            main_pid=proc.pid,
            baseline={'n': len(baseline_samples), 'p99_ms': round(baseline_p99, 3),
                      'errors': baseline_errors[:5], 'wall_s': round(baseline_wall, 2)},
            during_block={'n': len(during_samples), 'p99_ms': round(during_p99, 3),
                          'errors': during_errors[:5], 'wall_s': round(during_wall, 2),
                          'ratio_p99': round(during_p99 / baseline_p99, 3) if baseline_p99 else None},
            counters={'before': count0, 'mid': count1, 'after_unblock': count2},
            counter_series=advances[-12:],
            scrape_base=base_scrape,
            scrape_during_block_on_same_old=during_scrape,
            scrape_after_unblock=after_scrape,
        )
        print('--- granian log tail ---', flush=True)
        log_handle.flush()
        tail = log_path.read_bytes()[-3000:].decode('utf-8', 'replace')
        print(tail, flush=True)
    finally:
        if blocker is not None:
            blocker.close()
        stop_poll.set()
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log_handle.close()


if __name__ == '__main__':
    main()
