"""End-to-end acceptance driver for metrics address switch / withdraw isolation.

Modes:
  inproc  : embed.Server (ASGI) with metrics enabled, driven via the public
            metrics_switch/metrics_withdraw/metrics_wait_drained API in-process.
            All blocking socket/load work is offloaded to worker threads so the
            embedded server's asyncio loop stays responsive.
  cli     : real `python -m granian` subprocess (MPServer topology) driven over
            the --metrics-control-socket JSON-lines control channel.

Prints SCENARIO_REPORT JSON lines and exits non-zero on the first failed check.
"""

import asyncio
import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

SCENARIO_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCENARIO_DIR))

from harness import (  # noqa: E402
    BlockingMetricsReceiver,
    descendants_pids,
    free_port,
    get_json,
    http_request,
    keepalive_request,
    listener_fds,
    listening_ports_tree,
    p99,
    port_refused,
    report,
    wait_port,
)

HOST = os.environ.get('SCENARIO_HOST', '127.0.0.1')
RATIO_LIMIT = float(os.environ.get('SCENARIO_P99_RATIO_LIMIT', '1.2'))
STOP_ACCEPT_LIMIT = float(os.environ.get('SCENARIO_STOP_ACCEPT_S', '1.0'))

# The scenario app reads these at import time, so set the inproc defaults before
# `scenario.app` is imported inside run_inproc. The CLI mode passes its own
# values through the child environment.
os.environ.setdefault('SCENARIO_STREAM_CHUNKS', '40')
os.environ.setdefault('SCENARIO_STREAM_DELAY', '0.12')


class Checker:
    def __init__(self):
        self.checks = []

    def expect(self, condition, name, **evidence):
        self.checks.append({'name': name, 'ok': bool(condition), 'evidence': evidence})
        report(check=name, ok=bool(condition), **evidence)
        if not condition:
            raise AssertionError(f'FAILED: {name} :: {evidence}')

    def summary(self):
        passed = sum(1 for c in self.checks if c['ok'])
        report(phase='checks-summary', passed=passed, total=len(self.checks),
               all_ok=passed == len(self.checks))


async def offload(fn, *args, **kwargs):
    return await asyncio.to_thread(fn, *args, **kwargs)


def load_business(port, threads=4, per_thread=150, path='/ping'):
    samples, errors, statuses = [], [], {}

    def worker():
        for _ in range(per_thread):
            start = time.perf_counter_ns()
            try:
                status, _, body, _ = http_request(HOST, port, path, timeout=10)
                statuses[status] = statuses.get(status, 0) + 1
                if status != 200:
                    errors.append(f'status-{status}')
                else:
                    json.loads(body)
            except Exception as exc:  # noqa: BLE001
                errors.append(type(exc).__name__)
            samples.append((time.perf_counter_ns() - start) / 1e6)

    pool = [threading.Thread(target=worker) for _ in range(threads)]
    wall_start = time.monotonic()
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()
    return {
        'n': len(samples),
        'p99_ms': round(p99(samples), 3),
        'errors': errors[:5],
        'statuses': statuses,
        'wall_s': round(time.monotonic() - wall_start, 2),
        'ok_requests': statuses.get(200, 0),
    }


def start_long_stream(port):
    result = {}
    started = time.monotonic()

    def run():
        try:
            status, headers, body, _ = http_request(HOST, port, '/stream', timeout=30)
            result['status'] = status
            result['body'] = body.decode('utf-8', 'replace')
            result['ms'] = round((time.monotonic() - started) * 1000, 1)
        except Exception as exc:  # noqa: BLE001
            result['error'] = repr(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, result


def scrape(port, timeout=6.0):
    start = time.perf_counter_ns()
    status, headers, body, _ = http_request(HOST, port, '/metrics', timeout=timeout)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    text = body.decode('utf-8', 'replace')
    return {
        'status': status,
        'ms': round(elapsed, 2),
        'bytes': len(body),
        'has_metrics_prefix': 'granian_' in text,
        'content_type': headers.get('content-type'),
    }


def count_completed(port):
    _, payload = get_json(HOST, port, '/count', timeout=5)
    return payload


def old_listener_fd(pid, old_port):
    for fd, info in listener_fds(pid).items():
        if info['listen_port'] == old_port:
            return fd, info['inode']
    return None, None


def _extension_file():
    try:
        from granian import _granian
        return getattr(_granian, '__file__', None)
    except Exception as exc:  # noqa: BLE001
        return f'import-error:{exc}'


async def run_inproc():
    from scenario.app import app  # noqa: PLC0415
    from granian.constants import Interfaces  # noqa: PLC0415
    from granian.server.embed import Server  # noqa: PLC0415

    checker = Checker()
    biz_port = free_port()
    old_port = free_port()
    new_port = free_port()
    pid = os.getpid()
    report(mode='inproc', pid=pid, biz_port=biz_port, old_metrics=old_port, new_metrics=new_port,
           extension=_extension_file())

    server = Server(
        app,
        address=HOST,
        port=biz_port,
        interface=Interfaces.ASGI,
        metrics_enabled=True,
        metrics_address=HOST,
        metrics_port=old_port,
        metrics_drain_timeout=2.0,
        metrics_connection_max_age=15.0,
        log_level='warning',
    )
    task = asyncio.create_task(server.serve())
    blocker = None
    keep_sock = None
    stream_thread = None
    stream_result = {}
    try:
        await offload(wait_port, HOST, biz_port, 25)
        await offload(wait_port, HOST, old_port, 10)
        await asyncio.sleep(0.5)
        biz_count0 = (await offload(count_completed, biz_port))['completed']

        warm = await offload(load_business, biz_port, 2, 40)
        baseline = await offload(load_business, biz_port, 4, 150)
        checker.expect(not baseline['errors'], 'baseline-load-zero-errors', baseline=baseline)
        baseline_p99 = baseline['p99_ms']

        stream_thread, stream_result = start_long_stream(biz_port)
        await asyncio.sleep(0.4)

        keep_sock = await offload(socket.create_connection, (HOST, biz_port), 5)
        ka1_status, _, ka1_body, _ = await offload(keepalive_request, keep_sock, HOST, biz_port, '/ping')
        checker.expect(ka1_status == 200, 'keepalive-before-switch', body=ka1_body[:80].decode())

        new_receipt = await offload(server.metrics_switch, HOST, new_port)
        report(switch_receipt=new_receipt._asdict())
        checker.expect(new_receipt.generation == 2 and new_receipt.port == new_port
                       and new_receipt.state == 'active',
                       'switch-receipt-generation-2', receipt=new_receipt._asdict())
        if new_receipt.drainable:
            checker.expect((new_receipt.fd or 0) > 0, 'switch-receipt-exposes-listener-fd',
                           receipt=new_receipt._asdict())
        await offload(wait_port, HOST, new_port, 10)
        old_scrape = await offload(scrape, old_port)
        new_scrape = await offload(scrape, new_port)
        checker.expect(old_scrape['status'] == 200 and old_scrape['has_metrics_prefix'],
                       'old-address-still-serves-after-switch', scrape=old_scrape)
        checker.expect(new_scrape['status'] == 200 and new_scrape['has_metrics_prefix'],
                       'new-address-serves-after-switch', scrape=new_scrape)

        ports, owners = await offload(listening_ports_tree, pid)
        checker.expect(old_port in ports and new_port in ports and biz_port in ports,
                       'both-metric-fds-and-business-listen-present', ports=ports)
        old_fd, old_inode = old_listener_fd(pid, old_port)
        checker.expect(old_fd is not None, 'old-metrics-listener-fd-visible',
                       old_fd=old_fd, old_inode=old_inode, ports=ports)

        blocker = await offload(BlockingMetricsReceiver, HOST, old_port)
        await asyncio.sleep(0.4)
        during = await offload(load_business, biz_port, 4, 200)
        ratio = during['p99_ms'] / baseline_p99 if baseline_p99 else 999
        report(p99={'baseline_ms': baseline_p99, 'during_block_ms': during['p99_ms'],
                     'ratio': round(ratio, 3), 'limit': RATIO_LIMIT,
                     'during': {k: v for k, v in during.items() if k != 'statuses'}})
        checker.expect(not during['errors'], 'business-zero-errors-while-old-receiver-blocked',
                       during=during)
        checker.expect(ratio <= RATIO_LIMIT, 'short-request-p99-within-1.2x', ratio=round(ratio, 3))

        normal_during_block = await offload(scrape, old_port, 8)
        checker.expect(normal_during_block['status'] == 200,
                       'normal-scrape-on-blocked-generation-still-works', scrape=normal_during_block)

        count_after_loads = (await offload(count_completed, biz_port))['completed']

        last_valid = await offload(scrape, old_port)
        t_last_done = time.monotonic()
        checker.expect(last_valid['status'] == 200, 'last-valid-scrape-ok', scrape=last_valid)

        race_result = {}

        def race_scrape():
            try:
                race_result['scrape'] = scrape(old_port, timeout=8)
            except Exception as exc:  # noqa: BLE001
                race_result['error'] = repr(exc)

        race_thread = threading.Thread(target=race_scrape, daemon=True)
        race_thread.start()
        status = server.metrics_status()
        old_gen = next(g for g in status['generations'] if g['port'] == old_port)
        if old_gen.get('drainable'):
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and (old_gen.get('accepted') or 0) < 1:
                await asyncio.sleep(0.02)
                status = server.metrics_status()
                old_gen = next(g for g in status['generations'] if g['port'] == old_port)
        else:
            await asyncio.sleep(0.25)

        withdraw_receipt = await offload(server.metrics_withdraw, HOST, old_port, None)
        report(withdraw_receipt=withdraw_receipt._asdict(),
               withdraw_latency_after_last_scrape_s=round(time.monotonic() - t_last_done, 4))

        stopped = await offload(port_refused, HOST, old_port, STOP_ACCEPT_LIMIT)
        stop_delay = time.monotonic() - t_last_done
        checker.expect(stopped, 'old-address-stops-accepting', stop_delay_after_last_scrape=round(stop_delay, 3))
        checker.expect(stop_delay <= STOP_ACCEPT_LIMIT,
                       'old-address-stop-within-1s-of-last-scrape', delay_s=round(stop_delay, 3))

        await offload(race_thread.join, 8)
        checker.expect(race_result.get('scrape', {}).get('status') == 200,
                       'previously-accepted-scrape-completes', race=race_result)

        drained = await offload(server.metrics_wait_drained, 6.0)
        status = server.metrics_status()
        old_after = next(g for g in status['generations'] if g['port'] == old_port)
        report(old_generation_after_withdraw=old_after, drained_wait=drained)
        checker.expect(drained and old_after['state'] in ('drained', 'draining', 'stopped'),
                       'old-generation-drained', old_after=old_after)

        if blocker is not None:
            await offload(blocker.close)
            blocker = None
        await asyncio.sleep(0.2)

        ports_after, owners_after = await offload(listening_ports_tree, pid)
        old_fd_after, old_inode_after = old_listener_fd(pid, old_port)
        checker.expect(old_port not in ports_after and old_fd_after is None,
                       'old-listener-fd-closed', ports=ports_after,
                       old_fd_after=old_fd_after, old_inode_after=old_inode_after)
        checker.expect(new_port in ports_after and biz_port in ports_after,
                       'new-metrics-and-business-listeners-survive-withdraw', ports=ports_after)
        checker.expect((await offload(scrape, new_port))['status'] == 200,
                       'new-metrics-still-readable-after-withdraw')
        checker.expect((await offload(get_json, HOST, biz_port, '/count'))[0] == 200,
                       'business-still-serving')

        ka2_status, _, ka2_body, _ = await offload(keepalive_request, keep_sock, HOST, biz_port, '/ping')
        checker.expect(ka2_status == 200 and json.loads(ka2_body)['ok'] is True,
                       'existing-business-keepalive-survives', status=ka2_status,
                       body=ka2_body[:80].decode())
        await offload(keep_sock.close)
        keep_sock = None

        await offload(stream_thread.join, 15)
        body = stream_result.get('body', '')
        expected_chunks = ''.join(f'chunk-{i:02d}\n' for i in range(40)) + 'stream-end\n'
        checker.expect(stream_result.get('status') == 200 and body == expected_chunks,
                       'active-long-stream-completes-fully',
                       stream_ms=stream_result.get('ms'), body_tail=body[-60:],
                       error=stream_result.get('error'))

        count_end = (await offload(count_completed, biz_port))['completed']
        expected_completed_delta = (
            warm['ok_requests'] + baseline['ok_requests'] + during['ok_requests'] + 2 + 1
        )
        actual_delta = count_end - biz_count0
        checker.expect(actual_delta == expected_completed_delta,
                       'business-completion-count-matches-customer-results',
                       count0=biz_count0, count_end=count_end,
                       actual_delta=actual_delta, expected_delta=expected_completed_delta)
        report(count_reconcile={'count0': biz_count0, 'count_end': count_end,
                                'delta': actual_delta, 'expected': expected_completed_delta,
                                'pid': pid, 'pid_unchanged': True})

        checker.summary()
        report(mode='inproc', outcome='PASS', drainable=bool(status.get('drainable')))
        return 0
    finally:
        if blocker is not None:
            with contextlib.suppress(Exception):
                blocker.close()
        if keep_sock is not None:
            with contextlib.suppress(OSError):
                keep_sock.close()
        server.stop()
        try:
            await asyncio.wait_for(task, timeout=12)
        except BaseException:  # noqa: BLE001
            if not task.done():
                task.cancel()


def run_cli():
    from granian.server.metrics import control_call  # noqa: PLC0415

    checker = Checker()
    biz_port = free_port()
    old_port = free_port()
    new_port = free_port()
    ctl_path = f'/tmp/granian-metrics-switch-{os.getpid()}.sock'
    log_path = f'/tmp/scenario-cli-{os.getpid()}.log'
    env = dict(os.environ)
    env['SCENARIO_STREAM_CHUNKS'] = '30'
    env['SCENARIO_STREAM_DELAY'] = '0.1'
    log_handle = open(log_path, 'wb')
    cmd = [
        sys.executable, '-m', 'granian', 'scenario.app:app',
        '--interface', 'asgi', '--host', HOST, '--port', str(biz_port), '--workers', '1',
        '--metrics', '--metrics-address', HOST, '--metrics-port', str(old_port),
        '--metrics-scrape-interval', '1',
        '--metrics-control-socket', ctl_path,
        '--log-level', 'info',
    ]
    proc = subprocess.Popen(cmd, cwd='/work', stdout=log_handle, stderr=subprocess.STDOUT, env=env)
    blocker = None
    keep_sock = None
    stream_thread = None
    stream_result = {}
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not os.path.exists(ctl_path):
            if proc.poll() is not None:
                raise RuntimeError(
                    f'granian exited early: {Path(log_path).read_bytes()[-2000:].decode("utf-8", "replace")}'
                )
            time.sleep(0.1)
        wait_port(HOST, biz_port, 25)
        wait_port(HOST, old_port, 10)
        time.sleep(1.5)
        pong = control_call(ctl_path, {'op': 'ping'}, timeout=5)
        checker.expect(pong.get('ok') is True, 'control-socket-ping', pong=pong)

        main_pid = proc.pid
        report(mode='cli', main_pid=main_pid, biz_port=biz_port, old=old_port, new=new_port,
               ctl=ctl_path, extension=_extension_file())
        count0 = get_json(HOST, biz_port, '/count')[1]
        checker.expect(count0['pid'] != main_pid, 'business-runs-in-worker-child',
                       worker_pid=count0['pid'], main_pid=main_pid)

        baseline = load_business(biz_port, 4, 150)
        checker.expect(not baseline['errors'], 'cli-baseline-zero-errors', baseline=baseline)
        baseline_p99 = baseline['p99_ms']

        stream_thread, stream_result = start_long_stream(biz_port)
        keep_sock = socket.create_connection((HOST, biz_port), timeout=5)
        ka1 = keepalive_request(keep_sock, HOST, biz_port, '/ping')
        checker.expect(ka1[0] == 200, 'cli-keepalive-before')

        sw = control_call(ctl_path, {'op': 'switch', 'address': HOST, 'port': new_port})
        checker.expect(sw.get('ok') and sw['receipt']['generation'] == 2,
                       'cli-switch-via-control', response=sw)
        wait_port(HOST, new_port, 10)
        checker.expect(scrape(old_port)['status'] == 200 and scrape(new_port)['status'] == 200,
                       'cli-both-addresses-serve')

        ports, owners = listening_ports_tree(main_pid)
        checker.expect(old_port in ports and new_port in ports and biz_port in ports,
                       'cli-tree-listen-ports', ports=ports,
                       descendants=descendants_pids(main_pid))

        blocker = BlockingMetricsReceiver(HOST, old_port, trickle=True)
        time.sleep(0.4)
        during = load_business(biz_port, 4, 200)
        ratio = during['p99_ms'] / baseline_p99 if baseline_p99 else 999
        report(cli_p99={'baseline': baseline_p99, 'during': during['p99_ms'], 'ratio': round(ratio, 3)})
        checker.expect(not during['errors'] and ratio <= RATIO_LIMIT,
                       'cli-p99-isolation', ratio=round(ratio, 3), errors=during['errors'])

        last_valid = scrape(old_port)
        t_done = time.monotonic()
        wd = control_call(ctl_path, {'op': 'withdraw', 'address': HOST, 'port': old_port})
        checker.expect(wd.get('ok') and wd['receipt']['state'] in ('draining', 'stopped'),
                       'cli-withdraw-via-control', response=wd)
        stopped = port_refused(HOST, old_port, STOP_ACCEPT_LIMIT)
        delay = time.monotonic() - t_done
        checker.expect(stopped and delay <= STOP_ACCEPT_LIMIT,
                       'cli-old-stop-within-1s', delay=round(delay, 3))
        drain = control_call(ctl_path, {'op': 'drain', 'timeout': 6})
        checker.expect(drain.get('drained') is True, 'cli-drain-ack', drain=drain)
        if blocker is not None:
            blocker.close()
            blocker = None
        time.sleep(0.2)

        ports_after, _ = listening_ports_tree(main_pid)
        checker.expect(old_port not in ports_after and new_port in ports_after and biz_port in ports_after,
                       'cli-listen-state-after-withdraw', ports=ports_after)
        checker.expect(scrape(new_port)['status'] == 200, 'cli-new-metrics-ok')
        ka2 = keepalive_request(keep_sock, HOST, biz_port, '/ping')
        checker.expect(ka2[0] == 200, 'cli-keepalive-survives')
        keep_sock.close()
        keep_sock = None
        stream_thread.join(timeout=15)
        expected = ''.join(f'chunk-{i:02d}\n' for i in range(30)) + 'stream-end\n'
        checker.expect(stream_result.get('body') == expected, 'cli-long-stream-complete',
                       tail=stream_result.get('body', '')[-60:], error=stream_result.get('error'))

        count_end = get_json(HOST, biz_port, '/count')[1]
        checker.expect(proc.poll() is None and proc.pid == main_pid,
                       'main-process-pid-unchanged', pid=main_pid, poll=proc.poll())
        checker.summary()
        report(mode='cli', outcome='PASS', main_pid=main_pid)
        return 0
    finally:
        if blocker is not None:
            with contextlib.suppress(Exception):
                blocker.close()
        if keep_sock is not None:
            with contextlib.suppress(OSError):
                keep_sock.close()
        proc.terminate()
        try:
            proc.wait(timeout=12)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log_handle.close()
        if os.path.exists(log_path):
            tail = Path(log_path).read_bytes()[-2500:].decode('utf-8', 'replace')
            print('--- granian cli log tail ---\n' + tail, flush=True)
        with contextlib.suppress(OSError):
            os.unlink(ctl_path)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'inproc'
    if mode == 'inproc':
        return asyncio.run(run_inproc())
    if mode == 'cli':
        return run_cli()
    raise SystemExit(f'unknown mode {mode!r} (expected inproc|cli)')


if __name__ == '__main__':
    sys.exit(main())
