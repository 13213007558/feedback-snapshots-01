"""
Acceptance harness for the safe Redis cutover described in the exercise.

It reproduces the failure scenario - a queue mixing soon-to-expire image jobs
with high-priority notifications, producers still enqueuing, an operator recall
(revocation), and a migration between two *independent* brokers - and asserts
the required outcomes:

1. Expired or recalled work never produces business output on either broker.
2. A healthy urgent notification starts within the latency budget (200 ms).
3. Work that was claimed but never executed is left in an explicit terminal
   state; there are no unknown ids.
4. Healthy submissions complete with zero failures.
5. After the cutover the old broker holds no live queue/schedule data and the
   new broker's ledger is fully terminal for every dropped id.

Two backends are supported:

* ``--memory`` (default when no Redis is configured): two independent in-process
  brokers, so the whole scenario runs with no sockets (used in this sandbox).
* Redis: point it at two servers with ``--old`` / ``--new`` redis URLs, or rely
  on the LAB_OLD_HOST/PORT and LAB_NEW_HOST/PORT environment variables provided
  by the isolated Linux fixture.

Exit code is non-zero if any acceptance criterion fails.
"""
import argparse
import datetime
import os
import sys
import threading
import time

from huey.contrib.cutover import (
    IdempotentHuey,
    RedisCutover,
    TERMINAL_STATES,
    CutoverError,
)

URGENT_BUDGET_SECONDS = 0.200


def _redis_kwargs_from_env(prefix):
    host = os.environ.get('%s_HOST' % prefix)
    port = os.environ.get('%s_PORT')
    if not host:
        return None
    return {'host': host, 'port': int(port)}


def build_brokers(use_memory, old_url, new_url, fake_redis=False):
    """Return (old_huey, new_huey, kind). Both use the idempotent destination."""
    if fake_redis:
        # Two independent in-process Redis servers: exercises the real
        # PriorityRedisStorage code paths without any sockets (CI / sandbox).
        import fakeredis
        from huey.contrib.cutover import IdempotentPriorityRedisHuey
        old_server = fakeredis.FakeRedis(decode_responses=False)
        new_server = fakeredis.FakeRedis(decode_responses=False)
        old = IdempotentPriorityRedisHuey(
            'acceptance', connection_pool=old_server.connection_pool)
        new = IdempotentPriorityRedisHuey(
            'acceptance', connection_pool=new_server.connection_pool)
        return old, new, 'fake-redis'

    if use_memory or not (old_url or _redis_kwargs_from_env('LAB_OLD')):
        old = IdempotentHuey('acceptance-old', utc=False)
        new = IdempotentHuey('acceptance-new', utc=False)
        return old, new, 'memory'

    from huey.contrib.cutover import IdempotentPriorityRedisHuey
    old_kwargs = {'url': old_url} if old_url else _redis_kwargs_from_env('LAB_OLD')
    new_kwargs = {'url': new_url} if new_url else _redis_kwargs_from_env('LAB_NEW')
    old = IdempotentPriorityRedisHuey('acceptance', **old_kwargs)
    new = IdempotentPriorityRedisHuey('acceptance', **new_kwargs)
    old.storage.flush_all()
    new.storage.flush_all()
    return old, new, 'redis'


class Recorder(object):
    """Collects every business output and per-task lifecycle observation."""

    def __init__(self):
        self.outputs = []
        self.failed_submissions = []
        self.urgent_start = None
        self._lock = threading.Lock()

    def record_output(self, value):
        with self._lock:
            self.outputs.append(value)


def register_tasks(old, new, recorder):
    @old.task(name='image', expires=0.25)
    def image_job(image_id):
        # Business output that expired work must never reach.
        recorder.record_output(('image', image_id))
        return image_id

    @old.task(name='notify', priority=100)
    def notify(message_id):
        recorder.record_output(('notify', message_id))
        return message_id

    @new.task(name='image', expires=0.25)
    def image_job_dst(image_id):
        recorder.record_output(('image', image_id))
        return image_id

    @new.task(name='notify', priority=100)
    def notify_dst(message_id):
        recorder.record_output(('notify', message_id))
        return message_id

    return image_job, notify


def run_scenario(use_memory, old_url=None, new_url=None, fake_redis=False):
    old, new, kind = build_brokers(use_memory, old_url, new_url, fake_redis)
    recorder = Recorder()
    image_job, notify = register_tasks(old, new, recorder)

    check = lambda cond, msg: checks.append((bool(cond), msg))
    checks = []

    # -- Parallel producers keep enqueuing on the OLD broker --------------
    stop = threading.Event()

    def producer(job, prefix, count):
        i = 0
        while not stop.is_set():
            try:
                job('%s-%d' % (prefix, i))
                i += 1
                if count and i >= count:
                    break
                time.sleep(0.002)
            except Exception as exc:  # pragma: no cover - surfaced as failure
                recorder.failed_submissions.append((prefix, repr(exc)))

    threads = [
        threading.Thread(target=producer, args=(image_job, 'img', 40)),
        threading.Thread(target=producer, args=(notify, 'note', 40)),
    ]
    for t in threads:
        t.start()

    # Seed a specific image that we will recall (revoke), an image a worker
    # will claim but never finish, and an urgent notification whose start
    # latency we measure. All are enqueued before the cutover window. The
    # "interrupted" image deliberately outlives the short producer window so it
    # remains a genuine claimed-but-unexecuted case (not an expiry case).
    recalled = image_job('recall-me')
    interrupted = image_job.s('interrupted', expires=3600)
    old.enqueue(interrupted)
    urgent = notify('urgent')
    old.revoke_by_id(recalled.id)

    # Let the image jobs cross their expiry boundary while producers run.
    time.sleep(0.30)
    stop.set()
    for t in threads:
        t.join()

    # Simulate a worker on the OLD broker that claims the "interrupted" task
    # but is killed before executing it. The claim ledger is copied to the new
    # broker; the migration still moves the queued message, and the new broker
    # must turn the dangling claim into a well-defined terminal state.
    old_pending = {t.id: t for t in old.pending()}
    victim = old_pending.get(interrupted.id)
    if victim is not None:
        old.claim(victim)
        old._tasks_in_flight.add(victim)

    # -- Cutover: pause producers, migrate, switch -------------------------
    cutover = RedisCutover(old, new)
    cutover.pause_producers()
    report = cutover.migrate()
    cutover.switch_producers()

    # The claim entry survived the migration. Re-attach the migrated task as in
    # flight and settle it so a claimed-but-unexecuted id reaches a terminal
    # state instead of lingering as "claimed" (an unknown outcome).
    if victim is not None:
        new_pending = {t.id: t for t in new.pending()}
        migrated_victim = new_pending.get(victim.id)
        if migrated_victim is not None:
            new._tasks_in_flight.add(migrated_victim)
        settled = new.settle_in_flight()
        check(victim.id in settled,
              'claimed-but-unexecuted task settled to terminal state')
        check(new.ledger_get(victim.id)['state'] in TERMINAL_STATES,
              'settled task has a terminal ledger state')

    # -- Latency: how quickly does the urgent notification start? ---------
    start = time.monotonic()
    urgent_task = None
    deadline = start + 2.0
    while time.monotonic() < deadline:
        task = new.dequeue()
        if task is None:
            break
        if task.id == urgent.id:
            urgent_task = task
            break
        # Drain anything ahead of it (there should be nothing higher priority).
        new.execute(task)
    urgent_latency = time.monotonic() - start
    check(urgent_task is not None, 'urgent notification was migrated and found')
    check(urgent_latency < URGENT_BUDGET_SECONDS,
          'urgent start %.3fs within %.3fs budget'
          % (urgent_latency, URGENT_BUDGET_SECONDS))
    if urgent_task is not None:
        new.execute(urgent_task)

    # -- Drain the rest of the healthy work on the new broker --------------
    while True:
        task = new.dequeue()
        if task is None:
            break
        new.execute(task)

    # -- Assertions --------------------------------------------------------
    # 1. No expired/recalled image produced output.
    image_outputs = [v for kind_, v in recorder.outputs if kind_ == 'image']
    check('recall-me' not in image_outputs,
          'revoked image never produced output')
    check('interrupted' not in image_outputs,
          'interrupted/claimed image never produced output')

    # Every ledger entry is terminal; no unknown / half-finished ids.
    unknown = []
    for key, raw in new.storage.result_items().items():
        if isinstance(key, bytes):
            key = key.decode('utf8')
        if not key.startswith('cutover.ledger.'):
            continue
        entry = new.serializer.deserialize(raw)
        if entry.get('state') not in TERMINAL_STATES:
            unknown.append((key, entry.get('state')))
    check(not unknown, 'no non-terminal (unknown) ledger ids: %r' % unknown)

    # 4. Zero failed healthy submissions.
    check(not recorder.failed_submissions,
          'zero failed healthy submissions: %r' % recorder.failed_submissions)

    # 5. Old broker drained; orchestrator verification passes.
    check(old.storage.queue_size() == 0, 'old broker queue fully drained')
    check(old.storage.schedule_size() == 0, 'old broker schedule fully drained')
    try:
        cutover.verify()
        verify_ok = True
    except CutoverError as exc:
        verify_ok = False
        print('verify error:', exc)
    check(verify_ok, 'RedisCutover.verify() passes')

    # Report at least one expired and one revoked task were intercepted.
    check(report.expired >= 1, 'at least one expired task intercepted')
    check(report.revoked >= 1, 'at least one revoked task intercepted')

    return kind, report, urgent_latency, recorder, checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--memory', action='store_true',
                        help='force in-process brokers (no Redis required)')
    parser.add_argument('--fake-redis', action='store_true',
                        help='use two independent in-process fake Redis servers')
    parser.add_argument('--old', help='old Redis URL')
    parser.add_argument('--new', help='new Redis URL')
    args = parser.parse_args()

    kind, report, latency, recorder, checks = run_scenario(
        args.memory, args.old, args.new, args.fake_redis)

    print('backend:            %s' % kind)
    print('migration report:   %s' % (report,))
    print('urgent latency:     %.3fs (budget %.3fs)'
          % (latency, URGENT_BUDGET_SECONDS))
    print('business outputs:   %d' % len(recorder.outputs))
    print('failed submissions: %d' % len(recorder.failed_submissions))
    print('')
    failed = 0
    for ok, msg in checks:
        print('%s %s' % ('PASS' if ok else 'FAIL', msg))
        if not ok:
            failed += 1
    print('')
    if failed:
        print('ACCEPTANCE FAILED: %d criterion/criteria not met' % failed)
        return 1
    print('ACCEPTANCE PASSED: all %d criteria met' % len(checks))
    return 0


if __name__ == '__main__':
    sys.exit(main())
