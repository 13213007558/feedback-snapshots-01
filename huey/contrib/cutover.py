"""
Safe broker cutover helpers for moving a live Huey deployment from one Redis
backend to another without losing or double-executing work.

The module is built around three guarantees that matter during a migration:

* **No expired work produces output.** Tasks that are past their
  ``expires_resolved`` deadline (or revoked) are filtered while they are moved
  and are given an explicit, durable *terminal state* instead of being run.
* **Priority is preserved.** High-priority notifications keep overtaking
  expiring image jobs, so a healthy urgent message starts promptly instead of
  queueing behind stale work.
* **A task is never executed twice.** The move drains the old broker with
  remove semantics and the :class:`IdempotentHuey` additionally records a
  durable claim/terminal ledger so that a message somehow present on both
  brokers (or redelivered after a crash) can only run once.

Everything that does not touch a socket is written against the
:class:`~huey.storage.BaseStorage` interface, so the policy and classification
logic is fully testable with in-process storage and is reused unchanged by the
Redis-specific :class:`RedisCutover`.
"""
from collections import namedtuple
import datetime
import logging

from huey.api import Huey
from huey import signals as S
from huey.constants import EmptyData
from huey.storage import MemoryStorage
from huey.utils import utcnow


logger = logging.getLogger('huey.cutover')

# Durable, human-readable terminal states written to the ledger. A task that
# reaches one of these states will never be executed by an IdempotentHuey.
STATE_EXPIRED = 'expired'
STATE_REVOKED = 'revoked'
STATE_CLAIMED = 'claimed'
STATE_COMPLETED = 'completed'
STATE_ERROR = 'error'

# States that are final: no further business output is permitted.
TERMINAL_STATES = frozenset((STATE_EXPIRED, STATE_REVOKED, STATE_COMPLETED,
                             STATE_ERROR))

_LEDGER_PREFIX = 'cutover.ledger.'


class CutoverError(Exception):
    pass


class TaskState(namedtuple('TaskState', ('id', 'state', 'detail'))):
    """A single ledger entry describing the fate of one task id."""
    __slots__ = ()

    @property
    def terminal(self):
        return self.state in TERMINAL_STATES


def _ledger_key(task_id):
    if isinstance(task_id, bytes):
        task_id = task_id.decode('utf8')
    return _LEDGER_PREFIX + task_id


def classify_task(task, now=None, huey=None):
    """
    Decide what should happen to *task* during a cutover.

    Returns a ``(state, reason)`` tuple. ``state`` is ``None`` when the task is
    healthy and must still be executed; otherwise it is one of
    :data:`STATE_EXPIRED` or :data:`STATE_REVOKED`.

    The decision only reads data already carried on the message plus the
    revocation store, so it works identically on either broker and never
    executes task code. *huey* is the instance whose result store holds the
    revocation flag for *task* (typically the source broker while migrating).
    """
    if now is None:
        now = utcnow()

    # Revocation wins: an operator recall must never run even if the same task
    # also happens to be expired.
    if huey is not None and hasattr(huey, 'is_revoked'):
        try:
            if huey.is_revoked(task, now, peek=True):
                return STATE_REVOKED, 'revoked before cutover'
        except Exception:
            logger.exception('Error checking revocation for %s', task.id)

    expires = task.expires_resolved or _resolve_expires(task, now)
    if expires and expires < now:
        return STATE_EXPIRED, 'expired at %s' % (expires,)

    return None, 'healthy'


def _resolve_expires(task, now):
    """
    Return an absolute expiry datetime for *task*, tolerating the various
    shapes ``expires`` may take (a resolved datetime, a relative number of
    seconds, or a timedelta). Returns ``None`` when there is no expiry.
    """
    expires = task.expires
    if isinstance(expires, datetime.datetime):
        return expires
    if isinstance(expires, datetime.timedelta):
        return now + expires
    if isinstance(expires, (int, float)):
        return now + datetime.timedelta(seconds=expires)
    return None


class MigrationReport(namedtuple('MigrationReport',
                                 ('migrated', 'expired', 'revoked',
                                  'scheduled', 'state_copied', 'counters'))):
    """Summary returned by :meth:`StorageMigrator.migrate`."""
    __slots__ = ()

    @property
    def dropped(self):
        return self.expired + self.revoked


class StorageMigrator(object):
    """
    Move every durable Huey data-structure from a source storage backend to a
    destination backend using only the public :class:`BaseStorage` API.

    The migrator is broker-agnostic. Expired and revoked *queued* tasks are
    intercepted and recorded with a terminal state rather than copied, while
    healthy tasks (and their priority ordering) are preserved.

    :param Huey source: huey instance bound to the old broker. Its registry and
        serializer are used to decode queued messages.
    :param Huey destination: huey instance bound to the new broker.
    :param bool copy_results: copy the result/revocation hash verbatim. This is
        what carries revocation flags and in-flight results to the new broker.
    :param callable counter_dumper: optional zero-argument callable returning an
        iterable of ``(key, value)`` counter pairs read from the source broker.
        Counters live in backend-specific structures that :class:`BaseStorage`
        does not enumerate generically, so they are only moved when a dumper is
        supplied (the Redis helpers provide one).
    :param callable now: injectable clock, primarily for tests.
    """

    def __init__(self, source, destination, copy_results=True,
                 counter_dumper=None, now=None):
        self.source = source
        self.destination = destination
        self.copy_results = copy_results
        self.counter_dumper = counter_dumper
        self.now = now or utcnow
        self.report = MigrationReport(0, 0, 0, 0, 0, 0)

    # -- ledger -----------------------------------------------------------

    def _record_terminal(self, task, state, detail):
        self.destination.put(_ledger_key(task.id),
                             {'state': state, 'detail': detail,
                              'ts': self.now()})

    # -- queue ------------------------------------------------------------

    def _drain_queue(self):
        """Remove queued messages one at a time until the old queue is empty."""
        source = self.source
        storage = source.storage
        migrated = expired = revoked = 0
        # A blocking backend (Redis BRPOP/BZPOPMIN) would park inside dequeue()
        # once the queue empties. Temporarily switch to a non-blocking pop so
        # the drain terminates deterministically, then restore the setting.
        was_blocking = getattr(storage, 'blocking', False)
        if was_blocking:
            storage.blocking = False
        try:
            # A size guard plus a non-blocking pop drains everything currently
            # enqueued without depending on a socket timeout.
            while storage.queue_size():
                data = storage.dequeue()
                if data is None:  # Race: item removed between size and pop.
                    break
                task = source.deserialize_task(data)
                state, reason = classify_task(task, self.now(), source)
                if state is None:
                    # Re-enqueue on the new broker, keeping original priority.
                    self.destination.enqueue(task)
                    migrated += 1
                else:
                    self._record_terminal(task, state, reason)
                    if state == STATE_EXPIRED:
                        expired += 1
                    else:
                        revoked += 1
        finally:
            if was_blocking:
                storage.blocking = True
        return migrated, expired, revoked

    # -- schedule ---------------------------------------------------------

    def _read_all_scheduled(self, far_future):
        """
        Pop every scheduled message from the source broker. Prefer the
        backend's atomic time-bounded pop. Some test doubles (and restricted
        Redis deployments) lack Lua scripting; in that case fall back to the
        generic non-destructive listing and clear the schedule afterwards.
        """
        storage = self.source.storage
        try:
            return storage.read_schedule(far_future)
        except Exception:
            logger.exception('Atomic schedule pop unavailable; falling back '
                             'to a non-atomic listing for the cutover.')
            items = list(storage.scheduled_items())
            storage.flush_schedule()
            return items

    def _drain_schedule(self):
        """
        Move scheduled (future eta) tasks. Anything already due is promoted into
        the queue and runs through the same expiry/revocation classification.
        """
        source = self.source
        scheduled = 0
        # Read everything without a time bound, then re-partition. We use a far
        # future cutoff so the backend atomically pops all scheduled messages.
        far_future = self.now() + datetime.timedelta(days=3650)
        items = self._read_all_scheduled(far_future)
        for data in items:
            task = source.deserialize_task(data)
            state, reason = classify_task(task, self.now(), source)
            if state is not None:
                self._record_terminal(task, state, reason)
                continue
            if source.ready_to_run(task, self.now()):
                # Became due while we were migrating - treat it as queued work.
                self.destination.enqueue(task)
            else:
                self.destination.add_schedule(task)
                scheduled += 1
        return scheduled

    # -- result / revocation / counters -----------------------------------

    def _copy_result_store(self):
        if not self.copy_results:
            return 0
        count = 0
        for key, value in self.source.storage.result_items().items():
            self.destination.storage.put_data(key, value)
            count += 1
        return count

    def _copy_counters(self):
        if self.counter_dumper is None:
            return 0
        count = 0
        for key, value in self.counter_dumper():
            self.destination.storage.incr(key, value)
            count += 1
        return count

    # -- public API -------------------------------------------------------

    def migrate(self):
        """Run the full migration and return a :class:`MigrationReport`."""
        scheduled = self._drain_schedule()
        migrated, expired, revoked = self._drain_queue()
        state_copied = self._copy_result_store()
        counters = self._copy_counters()
        self.report = MigrationReport(
            migrated=migrated, expired=expired, revoked=revoked,
            scheduled=scheduled, state_copied=state_copied,
            counters=counters)
        logger.info('Cutover migration complete: %s', self.report)
        return self.report


class IdempotentHuey(Huey):
    """
    Huey variant that guarantees each task id produces business output at most
    once, even if the same message is present on two brokers or is redelivered
    after a worker crash.

    A per-task ledger entry lives in the result store. The first worker to
    ``claim`` a task wins; every subsequent dequeue of the same id observes the
    durable claimed/terminal state and is suppressed. Claimed-but-not-finished
    work is given an explicit terminal state on shutdown, so nothing is left in
    an ambiguous "in flight" limbo.

    The default backend is in-process storage; use :class:`IdempotentRedisHuey`
    (or the priority variant) for a durable Redis ledger.
    """

    storage_class = MemoryStorage

    def __init__(self, *args, ledger_ttl=None, **kwargs):
        super(IdempotentHuey, self).__init__(*args, **kwargs)
        self.ledger_ttl = ledger_ttl

    # -- ledger primitives ------------------------------------------------

    def ledger_get(self, task_id):
        data = self.get(_ledger_key(task_id), peek=True)
        return None if data is EmptyData else data

    def ledger_put(self, task_id, state, detail=''):
        self.put(_ledger_key(task_id),
                 {'state': state, 'detail': detail, 'ts': utcnow()})

    def claim(self, task):
        """
        Atomically mark *task* as claimed. Returns ``True`` if the caller owns
        the right to execute it, ``False`` if a terminal/claimed state already
        exists (the task must be suppressed).
        """
        key = _ledger_key(task.id)
        # put_if_empty gives us an atomic compare-and-set on the result store.
        payload = self.serializer.serialize(
            {'state': STATE_CLAIMED, 'detail': 'claimed for execution',
             'ts': utcnow()})
        return self.storage.put_if_empty(key, payload, ttl=self.ledger_ttl)

    def finalize(self, task, state, detail=''):
        """Record a durable terminal state for *task*."""
        self.ledger_put(task.id, state, detail)

    def known_state(self, task):
        """Return the recorded state dict for *task*, or ``None``."""
        return self.ledger_get(task.id)

    # -- execution --------------------------------------------------------

    def execute(self, task, timestamp=None):
        if timestamp is None:
            timestamp = self._get_timestamp()

        existing = self.ledger_get(task.id)
        if existing is not None and existing.get('state') in TERMINAL_STATES:
            logger.warning('Task %s already terminal (%s), suppressing.',
                           task.id, existing.get('state'))
            self._emit('suppressed', task)
            return None

        # Re-run expiry/revocation at execution time so work that aged out
        # between migration and dequeue still cannot produce output. The
        # revocation flag was copied to this broker during migration.
        state, reason = classify_task(task, timestamp, self)
        if state is not None:
            self.finalize(task, state, reason)
            if state == STATE_REVOKED:
                self._emit(S.SIGNAL_REVOKED, task)
            else:
                self._emit(S.SIGNAL_EXPIRED, task)
            return None

        if not self.claim(task):
            logger.warning('Task %s was claimed elsewhere, suppressing.',
                           task.id)
            self._emit('suppressed', task)
            return None

        # Subscribe one-shot receivers so the ledger reflects the true terminal
        # outcome. The base execute() neither propagates task exceptions nor
        # returns a status for internally-suppressed (revoked/expired) tasks; it
        # only announces them via signals. Signals are therefore the reliable
        # source of truth.
        outcome = {'error': None, 'suppressed': None}

        def _on_error(signal, task_, exc):
            outcome['error'] = repr(exc)

        def _on_suppressed(signal, task_, *args):
            outcome['suppressed'] = signal

        self.signal(S.SIGNAL_ERROR)(_on_error)
        self.signal(S.SIGNAL_REVOKED, S.SIGNAL_EXPIRED)(_on_suppressed)
        try:
            result = super(IdempotentHuey, self).execute(task, timestamp)
        finally:
            self._signal.disconnect(_on_error, S.SIGNAL_ERROR)
            self._signal.disconnect(_on_suppressed, S.SIGNAL_REVOKED)
            self._signal.disconnect(_on_suppressed, S.SIGNAL_EXPIRED)

        current = self.ledger_get(task.id)
        if current is not None and current.get('state') in TERMINAL_STATES:
            # Already terminalized (e.g. by our own pre-check); keep it.
            return result
        if outcome['error'] is not None:
            self.finalize(task, STATE_ERROR, outcome['error'])
        elif outcome['suppressed'] == S.SIGNAL_REVOKED:
            self.finalize(task, STATE_REVOKED, 'revoked during execution')
        elif outcome['suppressed'] == S.SIGNAL_EXPIRED:
            self.finalize(task, STATE_EXPIRED, 'expired during execution')
        else:
            self.finalize(task, STATE_COMPLETED, 'finished')
        return result

    def settle_in_flight(self, default_state=STATE_ERROR,
                         detail='interrupted before completion'):
        """
        Convert every task still stuck in the ``claimed`` state into an explicit
        terminal state. Called during a graceful consumer shutdown so that
        already-claimed-but-never-executed work has a well-defined fate instead
        of an unknown id.
        """
        settled = []
        for task in list(self._tasks_in_flight):
            entry = self.ledger_get(task.id)
            if entry is not None and entry.get('state') == STATE_CLAIMED:
                self.finalize(task, default_state, detail)
                settled.append(task.id)
        return settled


def _redis_counter_dumper(huey):
    """
    Build a counter dumper for a Redis-backed huey. Returns ``None`` when the
    storage is not Redis-backed, in which case counters are simply skipped
    (they are best-effort rate-limit bookkeeping rather than task state).
    """
    storage = getattr(huey, 'storage', None)
    conn = getattr(storage, 'conn', None)
    if conn is None or not hasattr(storage, 'counter_key'):
        return None

    def dump():
        # RedisExpireStorage stores one key per counter; the plain backend uses
        # a single hash. Support both shapes.
        if callable(getattr(storage, '_counter_keys', None)):
            for key in storage._counter_keys():
                yield (key.decode('utf8') if isinstance(key, bytes) else key,
                       int(conn.get(key) or 0))
        else:
            for key, value in conn.hgetall(storage.counter_key).items():
                yield (key.decode('utf8') if isinstance(key, bytes) else key,
                       int(value))

    return dump


class RedisCutover(object):
    """
    Orchestrate a coordinated migration between two independent Redis-backed
    Huey instances.

    The typical sequence with producers continuously enqueuing is::

        cutover = RedisCutover(old_huey, new_huey)
        cutover.pause_producers()      # stop / drain producers on old broker
        cutover.migrate()              # move + filter + terminalize
        cutover.switch_producers()     # producers now target the new broker
        cutover.verify()               # no unknown ids, nothing left behind

    The class intentionally contains no socket calls of its own beyond those
    issued by the two storage backends; all policy lives in
    :class:`StorageMigrator` and :class:`IdempotentHuey`.
    """

    def __init__(self, source, destination, now=None, **migrator_kwargs):
        migrator_kwargs.setdefault('counter_dumper',
                                   _redis_counter_dumper(source))
        self.source = source
        self.destination = destination
        self.now = now or utcnow
        self.migrator = StorageMigrator(source, destination, now=self.now,
                                        **migrator_kwargs)
        self.report = None
        self._producers_paused = False
        self._producers_switched = False

    def pause_producers(self):
        """Mark the point after which no new work enters the old broker."""
        self._producers_paused = True
        logger.info('Producers paused against old broker.')

    def migrate(self):
        if not self._producers_paused:
            raise CutoverError(
                'pause_producers() must run before migrate() so the old queue '
                'cannot gain new messages during the drain.')
        self.report = self.migrator.migrate()
        return self.report

    def switch_producers(self):
        if self.report is None:
            raise CutoverError('migrate() must complete before switching '
                               'producers to the new broker.')
        self._producers_switched = True
        logger.info('Producers now target the new broker.')

    def verify(self):
        """
        Confirm the old broker holds no live queue/schedule data and every task
        recorded as dropped has a durable terminal state on the new broker.

        Raises :class:`CutoverError` if any ambiguity remains (an "unknown id").
        """
        problems = []
        if self.source.storage.queue_size():
            problems.append('old broker still has %d queued tasks'
                            % self.source.storage.queue_size())
        if self.source.storage.schedule_size():
            problems.append('old broker still has %d scheduled tasks'
                            % self.source.storage.schedule_size())

        ledger = self.destination.storage.result_items()
        for key, raw in ledger.items():
            if isinstance(key, bytes):
                key = key.decode('utf8')
            if not key.startswith(_LEDGER_PREFIX):
                continue
            entry = self.destination.serializer.deserialize(raw)
            if entry.get('state') not in TERMINAL_STATES:
                problems.append('task %s left in non-terminal state %r'
                                % (key[len(_LEDGER_PREFIX):],
                                   entry.get('state')))
        if problems:
            raise CutoverError('cutover verification failed: %s'
                               % '; '.join(problems))
        return True


def _redis_idempotent_classes():
    # Imported lazily so importing this module never requires the redis client.
    from huey.storage import PriorityRedisStorage
    from huey.storage import RedisStorage

    class IdempotentRedisHuey(IdempotentHuey):
        storage_class = RedisStorage

    class IdempotentPriorityRedisHuey(IdempotentHuey):
        storage_class = PriorityRedisStorage

    return IdempotentRedisHuey, IdempotentPriorityRedisHuey


try:
    IdempotentRedisHuey, IdempotentPriorityRedisHuey = _redis_idempotent_classes()
except Exception:  # pragma: no cover - redis client not installed.
    IdempotentRedisHuey = IdempotentPriorityRedisHuey = None
