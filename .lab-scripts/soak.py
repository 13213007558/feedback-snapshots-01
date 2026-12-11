""" 30s isolation soak: a stuck-downstream RPC method must not disturb
healthy methods on the same service process.

Verifies, while `fetch_downstream` is saturated for 30 seconds:
  * health/fast calls keep flowing on the original process (P99 < 100ms)
  * accepted / started / finished lifecycle states are separately queryable
  * timed-out workers only affect their own result
  * replies are never mixed up between business call ids
"""
import os
import time

import eventlet
eventlet.monkey_patch()

from eventlet import sleep
from eventlet.greenpool import GreenPool

from nameko.exceptions import RemoteError
from nameko.rpc import rpc
from nameko.runners import ServiceRunner
from nameko.standalone.rpc import ClusterRpcProxy

DOWNSTREAM_DELAY = 5          # simulated stuck downstream dependency
WORKER_TIMEOUT = 1.0          # per-method worker timeout (seconds)
SOAK_SECONDS = 30
P99_BUDGET_MS = 100
SLOW_POOL_SIZE = 2
SLOW_CLIENTS = 4              # keep the faulty method over-subscribed


class IsolationService(object):
    name = "isolation"

    @rpc
    def ping(self, value):
        return value

    @rpc
    def health(self):
        return "ok"

    @rpc
    def fetch_downstream(self, value):
        sleep(DOWNSTREAM_DELAY)
        return value


amqp_uri = "amqp://{}:{}@{}:{}".format(
    os.environ["LAB_USER"], os.environ["LAB_PASSWORD"],
    os.environ["LAB_OLD_HOST"], os.environ["LAB_OLD_PORT"])

config = {
    'AMQP_URI': amqp_uri,
    'max_workers': 10,
    'worker_pool_sizes': {'isolation.fetch_downstream': SLOW_POOL_SIZE},
    'worker_timeouts': {'isolation.fetch_downstream': WORKER_TIMEOUT},
    # retain every record for the whole soak so final counts are exact
    'worker_lifecycle_max_records': 100000,
}

runner = ServiceRunner(config)
runner.add_service(IsolationService)
runner.start()
container = list(runner.containers)[0]


def percentile(values, q):
    ordered = sorted(values)
    rank = max(1, int(round(q / 100.0 * len(ordered))))
    return ordered[rank - 1]


failures = []


def check(condition, message):
    if not condition:
        failures.append(message)
        print("FAIL: %s" % message)


end = time.monotonic() + SOAK_SECONDS
slow_results = {}
slow_lock = eventlet.semaphore.Semaphore()


def slow_client(client_id):
    # one proxy (== one AMQP connection) per client greenlet
    with ClusterRpcProxy(config) as proxy:
        seq = 0
        while time.monotonic() < end:
            seq += 1
            call = (client_id, seq)
            try:
                value = proxy.isolation.fetch_downstream(call)
                with slow_lock:
                    slow_results[call] = ('returned', value)
            except RemoteError as exc:
                with slow_lock:
                    slow_results[call] = ('error', str(exc))


try:
    clients = GreenPool()
    for client_id in range(SLOW_CLIENTS):
        clients.spawn(slow_client, client_id)

    with ClusterRpcProxy(config) as proxy:
        assert proxy.isolation.health() == "ok"
        warmup_calls = 1

        latencies = []
        mismatches = []
        health_checks = 0
        lifecycle_samples = []
        seq = 0
        last_sample = 0.0
        while time.monotonic() < end:
            seq += 1
            start = time.monotonic()
            reply = proxy.isolation.ping(seq)
            latencies.append((time.monotonic() - start) * 1000)
            if reply != seq:
                mismatches.append((seq, reply))
            if seq % 50 == 0:
                assert proxy.isolation.health() == "ok"
                health_checks += 1
            now = time.monotonic()
            if now - last_sample >= 2.0:
                last_sample = now
                lifecycle_samples.append(container.lifecycle.counts())

    clients.waitall()

    # drain queued slow workers so every record reaches a final state
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        counts = container.lifecycle.counts()
        if counts['accepted'] == 0 and counts['started'] == 0:
            break
        sleep(0.2)

    # --- lifecycle: accepted/started/finished separately queryable ---
    snapshot = container.lifecycle.snapshot()
    states_seen = set()
    for sample in lifecycle_samples:
        states_seen.update(
            state for state, n in sample.items() if n > 0)
    check('accepted' in states_seen, "state 'accepted' never observed")
    check('started' in states_seen, "state 'started' never observed")
    check('completed' in states_seen, "state 'completed' never observed")
    check('failed' in states_seen, "state 'failed' never observed")

    final_counts = container.lifecycle.counts()
    print("final lifecycle counts: %s" % final_counts)
    check(final_counts['accepted'] == 0, "workers stuck in 'accepted'")
    check(final_counts['started'] == 0, "workers stuck in 'started'")
    check(final_counts['failed'] == len(slow_results),
          "failed count %d != slow calls %d" % (
              final_counts['failed'], len(slow_results)))
    check(final_counts['completed'] == seq + health_checks + warmup_calls,
          "completed count %d != healthy calls %d" % (
              final_counts['completed'], seq + health_checks))

    # every record has consistent, ordered timestamps
    for call_id, record in snapshot.items():
        if not (
            record['accepted_at'] <= record['started_at']
            <= record['finished_at']
        ):
            check(False, "disordered timestamps for %s" % call_id)
            break

    # --- timed-out work only affected its own result ---
    check(len(slow_results) > 0, "no slow calls were made")
    for call, (outcome, detail) in slow_results.items():
        if outcome != 'error' or 'WorkerTimeoutError' not in detail:
            check(False,
                  "slow call %r was not isolated to a timeout: %r"
                  % (call, (outcome, detail)))
            break
    timed_out = [
        r for r in snapshot.values()
        if r['method_name'] == 'fetch_downstream'
    ]
    check(
        all(r['state'] == 'failed' for r in timed_out),
        "some timed-out workers did not end in 'failed' state")
    check(
        all('WorkerTimeoutError' in (r['error'] or '')
            for r in timed_out),
        "timed-out worker records missing WorkerTimeoutError")

    # --- receipts never mixed ---
    check(not mismatches, "replies mixed up: %r" % mismatches[:5])

    # --- healthy method latency ---
    p50 = percentile(latencies, 50)
    p99 = percentile(latencies, 99)
    print("ping: n=%d min=%.1f p50=%.1f p99=%.1f max=%.1f ms" % (
        len(latencies), min(latencies), p50, p99, max(latencies)))
    check(p99 < P99_BUDGET_MS,
          "healthy method P99 %.1fms exceeds %dms" % (
              p99, P99_BUDGET_MS))

    print("soak: %d pings, %d health checks, %d slow calls "
          "(%d timed out), %d lifecycle records" % (
              len(latencies), health_checks, len(slow_results),
              len(timed_out), len(snapshot)))
finally:
    runner.stop()

if failures:
    raise SystemExit("SOAK FAILED: %d check(s)" % len(failures))
print("SOAK PASSED")
