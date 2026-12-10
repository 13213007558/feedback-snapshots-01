"""Disk Cache Recipes
"""

import functools
import math
import os
import random
import threading
import time
import uuid

from .core import ENOVAL, args_to_key, full_name


class Averager:
    """Recipe for calculating a running average.

    Sometimes known as "online statistics," the running average maintains the
    total and count. The average can then be calculated at any time.

    Assumes the key will not be evicted. Set the eviction policy to 'none' on
    the cache to guarantee the key is not evicted.

    >>> import diskcache
    >>> cache = diskcache.FanoutCache()
    >>> ave = Averager(cache, 'latency')
    >>> ave.add(0.080)
    >>> ave.add(0.120)
    >>> ave.get()
    0.1
    >>> ave.add(0.160)
    >>> ave.pop()
    0.12
    >>> print(ave.get())
    None

    """

    def __init__(self, cache, key, expire=None, tag=None):
        self._cache = cache
        self._key = key
        self._expire = expire
        self._tag = tag

    def add(self, value):
        """Add `value` to average."""
        with self._cache.transact(retry=True):
            total, count = self._cache.get(self._key, default=(0.0, 0))
            total += value
            count += 1
            self._cache.set(
                self._key,
                (total, count),
                expire=self._expire,
                tag=self._tag,
            )

    def get(self):
        """Get current average or return `None` if count equals zero."""
        total, count = self._cache.get(self._key, default=(0.0, 0), retry=True)
        return None if count == 0 else total / count

    def pop(self):
        """Return current average and delete key."""
        total, count = self._cache.pop(self._key, default=(0.0, 0), retry=True)
        return None if count == 0 else total / count


# ---------------------------------------------------------------------------
# Crash-safe computation ownership
#
# A single logical cache key has three persistent states that recovery must
# distinguish:
#
# * ``committed`` -- the result key holds a durably published value (the
#   confirmed version). Waiters return it and it must never be replaced by a
#   late write from an older generation.
# * ``active`` (valid qualification) -- a live owner process holds the
#   monotonically increasing generation and its lease deadline has not passed.
#   Other workers wait instead of recomputing.
# * ``stale`` occupancy -- an ``active`` record whose owner process has
#   disappeared or whose deadline elapsed. The occupancy dies with the
#   process (or lease) and may be reclaimed by a new generation.
#
# The coordination record lives at a derived key in the same cache database.
# Claiming and fenced publishing are compare-and-commit transactions so the
# three artifacts (qualification, version ledger, result value) cannot drift
# into an ambiguous intermediate state.
# ---------------------------------------------------------------------------

OWNERSHIP_SCHEMA = 1
OWNERSHIP_TAG = 'diskcache:compute-ownership:1'

OWNERSHIP_ACTIVE = 'active'
OWNERSHIP_COMMITTED = 'committed'
OWNERSHIP_FREE = 'free'

DEFAULT_OWNERSHIP_TTL = 30.0
DEFAULT_POLL_INTERVAL = 0.005
DEFAULT_POLL_MAX_INTERVAL = 0.05

_OWNERSHIP_MARKER = 'diskcache.compute_ownership.v1'


class OwnershipError(RuntimeError):
    """Base class for computation ownership protocol failures."""


class StaleOwnership(OwnershipError):
    """Raised when a superseded generation tries to publish its result."""


class OwnershipWaitTimeout(OwnershipError):
    """Raised when no confirmed result appears within the wait budget."""


def ownership_key(key):
    """Return the persistent coordination key paired with cache `key`."""
    if isinstance(key, tuple):
        return key + (_OWNERSHIP_MARKER,)
    return (key, _OWNERSHIP_MARKER)


def _pid_alive(pid):
    """Return True when a process with `pid` appears to exist."""
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        # The process exists but the signal probe is not permitted (for
        # example under a restrictive sandbox). Assume alive so a live owner
        # is never stolen because liveness could not be verified.
        return True
    return True


def _new_ownership_record(
    generation, owner, now, ttl, result_key, phase=OWNERSHIP_ACTIVE
):
    return {
        'schema': OWNERSHIP_SCHEMA,
        'phase': phase,
        'gen': int(generation),
        'owner': owner,
        'pid': os.getpid(),
        'tid': threading.get_ident(),
        'born': now,
        'deadline': None if ttl is None else now + float(ttl),
        'committed_gen': None,
        'result_key': result_key,
        'updated': now,
    }


def _as_ownership_record(value):
    if isinstance(value, dict) and value.get('schema') == OWNERSHIP_SCHEMA:
        return value
    return None


def _lease_is_valid(record, now, check_process=True):
    """Return True when an active lease still has a live, non-expired owner."""
    if record is None or record.get('phase') != OWNERSHIP_ACTIVE:
        return False
    deadline = record.get('deadline')
    if deadline is not None and now >= float(deadline):
        return False
    if check_process and not _pid_alive(record.get('pid')):
        return False
    return True


def _cache_shards(cache):
    shards = getattr(cache, '_shards', None)
    return tuple(shards) if shards else (cache,)


class ComputeOwnership:
    """Crash-safe cross-process qualification for one cache key.

    Use :meth:`claim` to acquire the computation qualification, run the
    computation without holding any database transaction, then call
    :meth:`publish` to atomically commit the result and the version ledger.
    If the process dies before publishing, recovery (:func:`recover_ownership`
    or a later :meth:`claim`) reclaims the stale occupancy.

    The generation number is monotonic per key and the owner token is a
    random per-acquisition identifier. A publish is rejected unless the
    record still matches the claimed generation and token, so a late result
    from an old generation can never overwrite a confirmed newer version.

    >>> import diskcache
    >>> cache = diskcache.Cache()
    >>> ownership = ComputeOwnership(cache, 'report-123', ttl=5)
    >>> lease = ownership.claim()
    >>> lease is not None
    True
    >>> ownership.publish(42, expire=60)
    True
    >>> cache['report-123']
    42
    >>> cache.close()

    """

    def __init__(
        self,
        cache,
        key,
        ttl=DEFAULT_OWNERSHIP_TTL,
        tag=OWNERSHIP_TAG,
        poll_interval=DEFAULT_POLL_INTERVAL,
        poll_max_interval=DEFAULT_POLL_MAX_INTERVAL,
        time_func=time.time,
        sleep_func=time.sleep,
        check_process=True,
    ):
        self._cache = cache
        self._key = key
        self._state_key = ownership_key(key)
        self._ttl = ttl
        self._tag = tag
        self._poll_interval = poll_interval
        self._poll_max_interval = poll_max_interval
        self._time_func = time_func
        self._sleep_func = sleep_func
        self._check_process = check_process
        self.owner = None
        self.generation = None

    @property
    def key(self):
        """Logical result key."""
        return self._key

    @property
    def state_key(self):
        """Persistent coordination/ledger key."""
        return self._state_key

    def read_record(self):
        """Return the current ownership record or None when absent/foreign."""
        value = self._cache.get(self._state_key, default=ENOVAL, retry=True)
        if value is ENOVAL:
            return None
        return _as_ownership_record(value)

    def classify(self, now=None):
        """Classify the persisted state as ``absent``, ``active``, ``stale``,
        ``committed`` or ``free``.

        ``active`` is a still-valid qualification; ``stale`` is an unfinished
        occupancy whose owner process is gone or whose deadline elapsed.
        """
        now = self._time_func() if now is None else now
        record = self.read_record()
        if record is None:
            return 'absent', None
        phase = record.get('phase')
        if phase == OWNERSHIP_ACTIVE:
            if _lease_is_valid(record, now, self._check_process):
                return 'active', record
            return 'stale', record
        return phase, record

    def claim(self, now=None):
        """Atomically claim the qualification.

        Claims a fresh generation when the ledger is absent, released or
        committed, and reclaims a stale active lease. Returns
        ``(generation, owner_token)`` or ``None`` when a live owner currently
        holds the qualification.
        """
        now = self._time_func() if now is None else now
        token = uuid.uuid4().hex
        cache = self._cache
        with cache.transact(retry=True):
            current = _as_ownership_record(
                cache.get(self._state_key, default=None, retry=True)
            )
            if current is not None and current.get('phase') == OWNERSHIP_ACTIVE:
                if _lease_is_valid(current, now, self._check_process):
                    return None
            generation = int(current['gen']) + 1 if current is not None else 1
            lease = _new_ownership_record(
                generation, token, now, self._ttl, self._key
            )
            cache.set(self._state_key, lease, tag=self._tag, retry=True)
        self.owner = token
        self.generation = generation
        return generation, token

    def publish(self, value, expire=None, tag=None, generation=None, owner=None):
        """Fenced atomic publication of `value` at the logical key.

        Writes the result row and flips the ledger to ``committed`` in one
        transaction, but only while this lease still owns the current
        generation. Raises :class:`StaleOwnership` when a newer generation
        took over; in that case the confirmed version is not modified.
        """
        generation = self.generation if generation is None else generation
        owner = self.owner if owner is None else owner
        if generation is None or owner is None:
            raise OwnershipError('cannot publish without a claimed ownership')

        now = self._time_func()
        cache = self._cache
        with cache.transact(retry=True):
            current = _as_ownership_record(
                cache.get(self._state_key, default=None, retry=True)
            )
            if (
                current is None
                or current.get('phase') != OWNERSHIP_ACTIVE
                or current.get('gen') != generation
                or current.get('owner') != owner
            ):
                raise StaleOwnership(
                    'ownership generation %s is no longer current' % generation
                )

            cache.set(self._key, value, expire=expire, tag=tag, retry=True)

            committed = dict(current)
            committed.update(
                {
                    'phase': OWNERSHIP_COMMITTED,
                    'committed_gen': generation,
                    'deadline': None,
                    'updated': now,
                }
            )
            cache.set(self._state_key, committed, tag=self._tag, retry=True)

        self.owner = None
        self.generation = None
        return True

    def release(self):
        """Give up a claimed lease without publishing (best effort)."""
        owner = self.owner
        generation = self.generation
        if owner is None or generation is None:
            return False
        try:
            with self._cache.transact(retry=True):
                current = _as_ownership_record(
                    self._cache.get(self._state_key, default=None, retry=True)
                )
                if (
                    current is not None
                    and current.get('gen') == generation
                    and current.get('owner') == owner
                ):
                    current.update(
                        {
                            'phase': OWNERSHIP_FREE,
                            'deadline': None,
                            'updated': self._time_func(),
                        }
                    )
                    self._cache.set(
                        self._state_key, current, tag=self._tag, retry=True
                    )
        finally:
            self.owner = None
            self.generation = None
        return True

    def __enter__(self):
        lease = self.claim()
        if lease is None:
            raise OwnershipError('computation ownership is held by a live owner')
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is not None:
            self.release()
        return False


def inspect_ownership(cache, key, now=None):
    """Return the tri-state recovery view for one logical `key`.

    The returned mapping has ``category`` one of ``'confirmed'`` (a durable
    result is visible at the key), ``'qualified'`` (a live owner holds a
    valid lease), ``'occupied_dead'`` (a stale lease left by a vanished
    process) or ``'free'``.
    """
    now = time.time() if now is None else now
    ownership = ComputeOwnership(cache, key)
    kind, record = ownership.classify(now)
    stored, result_expire = cache.get(
        key, default=ENOVAL, expire_time=True, retry=True
    )
    has_result = stored is not ENOVAL

    if has_result:
        category = 'confirmed'
    elif kind == OWNERSHIP_ACTIVE:
        category = 'qualified'
    elif kind == 'stale':
        category = 'occupied_dead'
    else:
        category = 'free'

    return {
        'key': key,
        'category': category,
        'ledger_phase': kind,
        'record': record,
        'has_result': has_result,
        'result_expire_time': result_expire,
    }


def _transition_ownership_record(cache, state_key, record, phase, now,
                                 committed_gen=None):
    """CAS a ledger record to `phase`; return True when the transition ran."""
    with cache.transact(retry=True):
        current = _as_ownership_record(
            cache.get(state_key, default=None, retry=True)
        )
        if (
            current is None
            or current.get('phase') != OWNERSHIP_ACTIVE
            or current.get('gen') != record.get('gen')
        ):
            return False
        current['phase'] = phase
        current['deadline'] = None
        current['updated'] = now
        if phase == OWNERSHIP_COMMITTED:
            current['committed_gen'] = (
                committed_gen if committed_gen is not None else current.get('gen')
            )
        cache.set(state_key, current, tag=OWNERSHIP_TAG, retry=True)
    return True


def _apply_ownership_decisions(cache, decisions, now):
    """Apply (state_key, record, phase, committed_gen) decisions atomically.

    Each record is re-checked against the ledger inside the write transaction
    so concurrent recoverers and late owners cannot make a stale decision
    stick. Returns ``(adopted, released)`` counts.
    """
    adopted = 0
    released = 0
    with cache.transact(retry=True):
        for state_key, record, phase, committed_gen in decisions:
            current = _as_ownership_record(
                cache.get(state_key, default=None, retry=True)
            )
            if (
                current is None
                or current.get('phase') != OWNERSHIP_ACTIVE
                or current.get('gen') != record.get('gen')
            ):
                continue
            current['phase'] = phase
            current['deadline'] = None
            current['updated'] = now
            if phase == OWNERSHIP_COMMITTED:
                current['committed_gen'] = (
                    committed_gen
                    if committed_gen is not None
                    else current.get('gen')
                )
            cache.set(state_key, current, tag=OWNERSHIP_TAG, retry=True)
            if phase == OWNERSHIP_COMMITTED:
                adopted += 1
            else:
                released += 1
    return adopted, released


def recover_ownership(cache, now=None, adopt_durable_results=True):
    """Reconcile all computation-ownership records after a crash or restart.

    Live qualifications (unexpired lease with an existing owner process) are
    untouched. A stale active lease whose result key already contains a
    durable value is adopted as a committed result (the value had landed but
    the ledger had not been finalized). Remaining stale occupancies are
    released so a new generation can proceed.

    The scan uses the ownership tag and is bounded by the number of ledger
    rows; reconciliations for each cache shard are applied in one short
    transaction so a large backlog still recovers inside the budget.

    :param cache: :class:`diskcache.Cache` or :class:`diskcache.FanoutCache`
    :param float now: current epoch time (default ``time.time()``)
    :param bool adopt_durable_results: adopt a visible result for a dead lease
    :return: dict with ``scanned``, ``active_live``, ``adopted``,
        ``released`` and ``invalid`` counts
    """
    now = time.time() if now is None else now
    stats = {
        'scanned': 0,
        'active_live': 0,
        'adopted': 0,
        'released': 0,
        'invalid': 0,
    }

    for shard in _cache_shards(cache):
        sql = getattr(shard, '_sql', None)
        disk = getattr(shard, '_disk', None)
        if sql is None or disk is None:
            continue
        try:
            rows = sql(
                'SELECT key, raw, mode, filename, value FROM Cache'
                ' WHERE tag = ?',
                (OWNERSHIP_TAG,),
            ).fetchall()
        except Exception:  # noqa: BLE001 - a shard must not block recovery
            continue

        decisions = []
        for db_key, raw, mode, filename, db_value in rows:
            stats['scanned'] += 1
            try:
                record = _as_ownership_record(
                    disk.fetch(mode, filename, db_value, False)
                )
            except Exception:  # noqa: BLE001 - never block recovery on one row
                stats['invalid'] += 1
                continue

            if record is None or record.get('phase') != OWNERSHIP_ACTIVE:
                continue
            if _lease_is_valid(record, now, True):
                stats['active_live'] += 1
                continue

            state_key = disk.get(db_key, raw)
            result_key = record.get('result_key')
            has_result = False
            if result_key is not None:
                try:
                    has_result = (
                        cache.get(result_key, default=ENOVAL, retry=True)
                        is not ENOVAL
                    )
                except Exception:  # noqa: BLE001
                    has_result = False

            if adopt_durable_results and has_result:
                decisions.append(
                    (state_key, record, OWNERSHIP_COMMITTED, record.get('gen'))
                )
            else:
                decisions.append((state_key, record, OWNERSHIP_FREE, None))

        if not decisions:
            continue

        try:
            adopted, released = _apply_ownership_decisions(cache, decisions, now)
            stats['adopted'] += adopted
            stats['released'] += released
        except Exception:  # noqa: BLE001 - per-record fallback keeps recovery moving
            for state_key, record, phase, committed_gen in decisions:
                if _transition_ownership_record(
                    cache, state_key, record, phase, now, committed_gen
                ):
                    if phase == OWNERSHIP_COMMITTED:
                        stats['adopted'] += 1
                    else:
                        stats['released'] += 1

    return stats


def resolve_computation(
    cache,
    key,
    compute,
    expire=None,
    tag=None,
    ttl=DEFAULT_OWNERSHIP_TTL,
    poll_interval=DEFAULT_POLL_INTERVAL,
    poll_max_interval=DEFAULT_POLL_MAX_INTERVAL,
    wait_timeout=None,
    time_func=time.time,
    sleep_func=time.sleep,
    check_process=True,
):
    """Run `compute` under crash-safe single-flight coordination.

    Exactly one caller per generation runs `compute` and publishes its return
    value at `key` through the fenced protocol. Concurrent callers poll for
    the confirmed value and return the same published version. A dead owner's
    stale occupancy is reclaimed automatically.

    :param compute: zero-argument callable returning the value to cache
    :param wait_timeout: optional seconds to wait for another owner before
        raising :class:`OwnershipWaitTimeout` (default waits indefinitely)
    :return: the published value
    """
    ownership = ComputeOwnership(
        cache,
        key,
        ttl=ttl,
        poll_interval=poll_interval,
        poll_max_interval=poll_max_interval,
        time_func=time_func,
        sleep_func=sleep_func,
        check_process=check_process,
    )
    started = time_func()
    interval = poll_interval

    while True:
        now = time_func()
        if wait_timeout is not None and now - started >= wait_timeout:
            raise OwnershipWaitTimeout('timed out waiting for %r' % (key,))

        confirmed = cache.get(key, default=ENOVAL, retry=True)
        if confirmed is not ENOVAL:
            return confirmed

        kind, _record = ownership.classify(now)
        if kind == OWNERSHIP_ACTIVE:
            sleep_func(interval)
            interval = min(interval * 1.5, poll_max_interval)
            continue

        lease = ownership.claim(now=now)
        if lease is None:
            sleep_func(interval)
            continue

        generation, owner = lease
        try:
            value = compute()
        except BaseException:
            ownership.release()
            raise

        ownership.publish(
            value,
            expire=expire,
            tag=tag,
            generation=generation,
            owner=owner,
        )
        return value


class Lock:
    """Recipe for cross-process and cross-thread lock.

    The lock record stores an owner token, process/thread identity and an
    optional deadline. If the holding process exits abnormally, waiters
    detect the vanished owner (or elapsed deadline) and reclaim the stale
    occupancy instead of spinning forever. Releases from a superseded owner
    never delete a newer lock record.

    Assumes the key will not be evicted. Set the eviction policy to 'none' on
    the cache to guarantee the key is not evicted.

    >>> import diskcache
    >>> cache = diskcache.Cache()
    >>> lock = Lock(cache, 'report-123')
    >>> lock.acquire()
    >>> lock.release()
    >>> with lock:
    ...     pass
    >>> cache.close()

    """

    def __init__(self, cache, key, expire=None, tag=None, ttl=None):
        self._cache = cache
        self._key = key
        self._expire = expire
        self._tag = tag
        self._ttl = ttl
        self._local = threading.local()

    def _owner_record(self, token, now):
        return {
            'lock_owner': True,
            'token': token,
            'pid': os.getpid(),
            'tid': threading.get_ident(),
            'born': now,
            'deadline': None if self._ttl is None else now + float(self._ttl),
        }

    @staticmethod
    def _is_stale_owner(record, now):
        if not isinstance(record, dict) or not record.get('lock_owner'):
            # Records written by older releases or unrelated values carry no
            # ownership identity; never reclaim them heuristically.
            return False
        deadline = record.get('deadline')
        if deadline is not None and now >= float(deadline):
            return True
        return not _pid_alive(record.get('pid'))

    def _reclaim(self, token, now):
        """Atomically overwrite a stale lock record with a fresh ownership."""
        lease = self._owner_record(token, now)
        cache = self._cache
        with cache.transact(retry=True):
            current, _expire_time = cache.get(
                self._key, default=ENOVAL, expire_time=True, retry=True
            )
            if current is not ENOVAL and not self._is_stale_owner(current, now):
                return False
            cache.set(
                self._key,
                lease,
                expire=self._expire,
                tag=self._tag,
                retry=True,
            )
        return True

    def acquire(self):
        """Acquire lock using spin-lock algorithm with stale-owner reclaim."""
        token = uuid.uuid4().hex
        while True:
            now = time.time()
            stored, _expire_time = self._cache.get(
                self._key, default=ENOVAL, expire_time=True, retry=True
            )

            if stored is ENOVAL:
                lease = self._owner_record(token, now)
                added = self._cache.add(
                    self._key,
                    lease,
                    expire=self._expire,
                    tag=self._tag,
                    retry=True,
                )
                if added:
                    self._local.token = token
                    break
            elif self._is_stale_owner(stored, now):
                if self._reclaim(token, now):
                    self._local.token = token
                    break

            time.sleep(0.001)

    def release(self):
        """Release lock by deleting the key when this caller owns it."""
        token = getattr(self._local, 'token', None)
        if token is not None:
            stored, _expire_time = self._cache.get(
                self._key, default=ENOVAL, expire_time=True, retry=True
            )
            if (
                isinstance(stored, dict)
                and stored.get('lock_owner')
                and stored.get('token') != token
            ):
                # The lease was reclaimed by a newer owner after ours went
                # stale; removing the row would break that ownership.
                return
            try:
                del self._local.token
            except AttributeError:
                pass
        self._cache.delete(self._key, retry=True)

    def locked(self):
        """Return true if the lock is acquired."""
        return self._key in self._cache

    def __enter__(self):
        self.acquire()

    def __exit__(self, *exc_info):
        self.release()


class RLock:
    """Recipe for cross-process and cross-thread re-entrant lock.

    Assumes the key will not be evicted. Set the eviction policy to 'none' on
    the cache to guarantee the key is not evicted.

    >>> import diskcache
    >>> cache = diskcache.Cache()
    >>> rlock = RLock(cache, 'user-123')
    >>> rlock.acquire()
    >>> rlock.acquire()
    >>> rlock.release()
    >>> with rlock:
    ...     pass
    >>> rlock.release()
    >>> rlock.release()
    Traceback (most recent call last):
      ...
    AssertionError: cannot release un-acquired lock

    """

    def __init__(self, cache, key, expire=None, tag=None):
        self._cache = cache
        self._key = key
        self._expire = expire
        self._tag = tag

    def acquire(self):
        """Acquire lock by incrementing count using spin-lock algorithm."""
        pid = os.getpid()
        tid = threading.get_ident()
        pid_tid = '{}-{}'.format(pid, tid)

        while True:
            with self._cache.transact(retry=True):
                value, count = self._cache.get(self._key, default=(None, 0))
                if pid_tid == value or count == 0:
                    self._cache.set(
                        self._key,
                        (pid_tid, count + 1),
                        expire=self._expire,
                        tag=self._tag,
                    )
                    return
            time.sleep(0.001)

    def release(self):
        """Release lock by decrementing count."""
        pid = os.getpid()
        tid = threading.get_ident()
        pid_tid = '{}-{}'.format(pid, tid)

        with self._cache.transact(retry=True):
            value, count = self._cache.get(self._key, default=(None, 0))
            is_owned = pid_tid == value and count > 0
            assert is_owned, 'cannot release un-acquired lock'
            self._cache.set(
                self._key,
                (value, count - 1),
                expire=self._expire,
                tag=self._tag,
            )

    def __enter__(self):
        self.acquire()

    def __exit__(self, *exc_info):
        self.release()


class BoundedSemaphore:
    """Recipe for cross-process and cross-thread bounded semaphore.

    Assumes the key will not be evicted. Set the eviction policy to 'none' on
    the cache to guarantee the key is not evicted.

    >>> import diskcache
    >>> cache = diskcache.Cache()
    >>> semaphore = BoundedSemaphore(cache, 'max-cons', value=2)
    >>> semaphore.acquire()
    >>> semaphore.acquire()
    >>> semaphore.release()
    >>> with semaphore:
    ...     pass
    >>> semaphore.release()
    >>> semaphore.release()
    Traceback (most recent call last):
      ...
    AssertionError: cannot release un-acquired semaphore

    """

    def __init__(self, cache, key, value=1, expire=None, tag=None):
        self._cache = cache
        self._key = key
        self._value = value
        self._expire = expire
        self._tag = tag

    def acquire(self):
        """Acquire semaphore by decrementing value using spin-lock algorithm."""
        while True:
            with self._cache.transact(retry=True):
                value = self._cache.get(self._key, default=self._value)
                if value > 0:
                    self._cache.set(
                        self._key,
                        value - 1,
                        expire=self._expire,
                        tag=self._tag,
                    )
                    return
            time.sleep(0.001)

    def release(self):
        """Release semaphore by incrementing value."""
        with self._cache.transact(retry=True):
            value = self._cache.get(self._key, default=self._value)
            assert self._value > value, 'cannot release un-acquired semaphore'
            value += 1
            self._cache.set(
                self._key,
                value,
                expire=self._expire,
                tag=self._tag,
            )

    def __enter__(self):
        self.acquire()

    def __exit__(self, *exc_info):
        self.release()


def throttle(
    cache,
    count,
    seconds,
    name=None,
    expire=None,
    tag=None,
    time_func=time.time,
    sleep_func=time.sleep,
):
    """Decorator to throttle calls to function.

    Assumes keys will not be evicted. Set the eviction policy to 'none' on the
    cache to guarantee the keys are not evicted.

    >>> import diskcache, time
    >>> cache = diskcache.Cache()
    >>> count = 0
    >>> @throttle(cache, 2, 1)  # 2 calls per 1 second
    ... def increment():
    ...     global count
    ...     count += 1
    >>> start = time.time()
    >>> while (time.time() - start) <= 2:
    ...     increment()
    >>> count in (6, 7)  # 6 or 7 calls depending on CPU load
    True

    """

    def decorator(func):
        rate = count / float(seconds)
        key = full_name(func) if name is None else name
        now = time_func()
        cache.set(key, (now, count), expire=expire, tag=tag, retry=True)

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            while True:
                with cache.transact(retry=True):
                    last, tally = cache.get(key)
                    now = time_func()
                    tally += (now - last) * rate
                    delay = 0

                    if tally > count:
                        cache.set(key, (now, count - 1), expire)
                    elif tally >= 1:
                        cache.set(key, (now, tally - 1), expire)
                    else:
                        delay = (1 - tally) / rate

                if delay:
                    sleep_func(delay)
                else:
                    break

            return func(*args, **kwargs)

        return wrapper

    return decorator


def barrier(cache, lock_factory, name=None, expire=None, tag=None):
    """Barrier to calling decorated function.

    Supports different kinds of locks: Lock, RLock, BoundedSemaphore.

    Assumes keys will not be evicted. Set the eviction policy to 'none' on the
    cache to guarantee the keys are not evicted.

    >>> import diskcache, time
    >>> cache = diskcache.Cache()
    >>> @barrier(cache, Lock)
    ... def work(num):
    ...     print('worker started')
    ...     time.sleep(1)
    ...     print('worker finished')
    >>> import multiprocessing.pool
    >>> pool = multiprocessing.pool.ThreadPool(2)
    >>> _ = pool.map(work, range(2))
    worker started
    worker finished
    worker started
    worker finished
    >>> pool.terminate()

    """

    def decorator(func):
        key = full_name(func) if name is None else name
        lock = lock_factory(cache, key, expire=expire, tag=tag)

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            with lock:
                return func(*args, **kwargs)

        return wrapper

    return decorator


def memoize_stampede(
    cache,
    expire,
    name=None,
    typed=False,
    tag=None,
    beta=1,
    ignore=(),
    lease_timeout=DEFAULT_OWNERSHIP_TTL,
    wait_timeout=None,
    poll_interval=DEFAULT_POLL_INTERVAL,
):
    """Memoizing cache decorator with cache stampede protection.

    Cache stampedes are a type of system overload that can occur when parallel
    computing systems using memoization come under heavy load. This behaviour
    is sometimes also called dog-piling, cache miss storm, cache choking, or
    the thundering herd problem.

    The memoization decorator implements cache stampede protection through
    early recomputation. Early recomputation of function results will occur
    probabilistically before expiration in a background thread of
    execution. Early probabilistic recomputation is based on research by
    Vattani, A.; Chierichetti, F.; Lowenstein, K. (2015), Optimal Probabilistic
    Cache Stampede Prevention, VLDB, pp. 886-897, ISSN 2150-8097

    Cache misses are coordinated across processes with crash-safe computation
    ownership (:class:`ComputeOwnership`): only one process computes per
    generation, waiters return the same confirmed version, a holder that dies
    leaves a stale occupancy that recovery reclaims, and a late result from an
    older generation cannot overwrite the confirmed version. Call
    :func:`recover_ownership` after a restart to reconcile all ledger records.

    If name is set to None (default), the callable name will be determined
    automatically.

    If typed is set to True, function arguments of different types will be
    cached separately. For example, f(3) and f(3.0) will be treated as distinct
    calls with distinct results.

    The original underlying function is accessible through the `__wrapped__`
    attribute. This is useful for introspection, for bypassing the cache, or
    for rewrapping the function with a different cache.

    >>> from diskcache import Cache
    >>> cache = Cache()
    >>> @memoize_stampede(cache, expire=1)
    ... def fib(number):
    ...     if number == 0:
    ...         return 0
    ...     elif number == 1:
    ...         return 1
    ...     else:
    ...         return fib(number - 1) + fib(number - 2)
    >>> print(fib(100))
    354224848179261915075

    An additional `__cache_key__` attribute can be used to generate the cache
    key used for the given arguments.

    >>> key = fib.__cache_key__(100)
    >>> del cache[key]
    >>> cache.close()

    Remember to call memoize when decorating a callable. If you forget, then a
    TypeError will occur.

    :param cache: cache to store callable arguments and return values
    :param float expire: seconds until arguments expire
    :param str name: name given for callable (default None, automatic)
    :param bool typed: cache different types separately (default False)
    :param str tag: text to associate with arguments (default None)
    :param set ignore: positional or keyword args to ignore (default ())
    :param float lease_timeout: seconds a live qualification remains valid
        without renewal (default 30); a dead owner is reclaimed immediately
        via process liveness regardless of this deadline
    :param float wait_timeout: optional seconds a waiter waits for another
        owner before raising :class:`OwnershipWaitTimeout` (default None, wait)
    :param float poll_interval: initial polling interval for waiters
    :return: callable decorator

    """
    # Caution: Nearly identical code exists in Cache.memoize
    def decorator(func):
        """Decorator created by memoize call for callable."""
        base = (full_name(func),) if name is None else (name,)

        def timer(*args, **kwargs):
            """Time execution of `func` and return result and time delta."""
            start = time.time()
            result = func(*args, **kwargs)
            delta = time.time() - start
            return result, delta

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            """Wrapper for callable to cache arguments and return values."""
            key = wrapper.__cache_key__(*args, **kwargs)
            pair, expire_time = cache.get(
                key,
                default=ENOVAL,
                expire_time=True,
                retry=True,
            )

            if pair is not ENOVAL:
                result, delta = pair
                now = time.time()
                ttl = expire_time - now

                if (-delta * beta * math.log(random.random())) < ttl:
                    return result  # Cache hit.

                # Check whether a thread has started for early recomputation.

                thread_key = key + (ENOVAL,)
                thread_added = cache.add(
                    thread_key,
                    None,
                    expire=delta,
                    retry=True,
                )

                if thread_added:
                    # Start thread for early recomputation. The refresh goes
                    # through the fenced ownership protocol so a late refresh
                    # from an older generation cannot overwrite a newer
                    # confirmed version.
                    def recompute():
                        with cache:
                            ownership = ComputeOwnership(
                                cache,
                                key,
                                ttl=lease_timeout,
                                poll_interval=poll_interval,
                            )
                            lease = ownership.claim()
                            if lease is None:
                                return
                            generation, owner = lease
                            try:
                                new_pair = timer(*args, **kwargs)
                            except BaseException:
                                ownership.release()
                                raise
                            try:
                                ownership.publish(
                                    new_pair,
                                    expire=expire,
                                    tag=tag,
                                    generation=generation,
                                    owner=owner,
                                )
                            except StaleOwnership:
                                # A newer generation already confirmed a result.
                                pass

                    thread = threading.Thread(target=recompute)
                    thread.daemon = True
                    thread.start()

                return result

            pair = resolve_computation(
                cache,
                key,
                lambda: timer(*args, **kwargs),
                expire=expire,
                tag=tag,
                ttl=lease_timeout,
                poll_interval=poll_interval,
                wait_timeout=wait_timeout,
            )
            return pair[0]

        def __cache_key__(*args, **kwargs):
            """Make key for cache given function arguments."""
            return args_to_key(base, args, kwargs, typed, ignore)

        wrapper.__cache_key__ = __cache_key__
        return wrapper

    return decorator


def memoize_singleflight(
    cache,
    expire,
    name=None,
    typed=False,
    tag=None,
    ignore=(),
    lease_timeout=DEFAULT_OWNERSHIP_TTL,
    wait_timeout=None,
    poll_interval=DEFAULT_POLL_INTERVAL,
):
    """Memoizing decorator with strict crash-safe single-flight semantics.

    Unlike :func:`memoize_stampede`, a cache hit returns the stored value
    directly (no probabilistic early recomputation). On a miss, concurrent
    callers across threads and processes coordinate through
    :class:`ComputeOwnership`: the unique owner computes once and publishes a
    versioned result; every waiter returns that same confirmed value. A
    crashed owner leaves a stale occupancy that is reclaimed by recovery or by
    the next caller, and late results from superseded generations are fenced
    out.

    The decorated function's return value is stored directly at the cache
    key, so ``cache[func.__cache_key__(*args)]`` equals the result.

    >>> from diskcache import Cache
    >>> cache = Cache()
    >>> @memoize_singleflight(cache, expire=60, name='answer')
    ... def answer(value):
    ...     return value * 2
    >>> answer(21)
    42
    >>> answer(21)
    42
    >>> cache.close()

    :param cache: cache to store callable arguments and return values
    :param float expire: seconds until arguments expire
    :param str name: name given for callable (default None, automatic)
    :param bool typed: cache different types separately (default False)
    :param str tag: text to associate with arguments (default None)
    :param set ignore: positional or keyword args to ignore (default ())
    :param float lease_timeout: validity window for a live qualification
    :param float wait_timeout: optional waiter budget in seconds
    :param float poll_interval: initial waiter polling interval
    :return: callable decorator

    """

    def decorator(func):
        """Decorator created by memoize_singleflight for callable."""
        base = (full_name(func),) if name is None else (name,)

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            """Wrapper for callable to cache arguments and return values."""
            key = wrapper.__cache_key__(*args, **kwargs)
            cached = cache.get(key, default=ENOVAL, retry=True)
            if cached is not ENOVAL:
                return cached

            value = resolve_computation(
                cache,
                key,
                lambda: func(*args, **kwargs),
                expire=expire,
                tag=tag,
                ttl=lease_timeout,
                poll_interval=poll_interval,
                wait_timeout=wait_timeout,
            )
            return value

        def __cache_key__(*args, **kwargs):
            """Make key for cache given function arguments."""
            return args_to_key(base, args, kwargs, typed, ignore)

        wrapper.__cache_key__ = __cache_key__
        return wrapper

    return decorator
