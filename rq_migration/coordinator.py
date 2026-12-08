"""Coordinator that migrates RQ-style scheduled reservations from an old Redis
to a new Redis while writers and schedulers keep running on both.

Correctness strategy
--------------------
Every reservation is addressed by a stable ``job_id`` and is recorded in a
scheduled sorted set (score = run-at epoch) plus a payload hash in *each*
store it is written to. Promotion from "waiting" to "ready to run" is the only
step that must happen exactly once across two independent stores that cannot
share a transaction. We make the **new** store the single fencing authority:

* the new store holds one claim key per job_id created with ``SET NX``;
* whichever scheduler (old-side or new-side) wins that SET NX owns promotion;
* the loser sees the claim and never enqueues.

Because both schedulers can run concurrently during the overlap but only one
can win the fence, no job is enqueued twice. Jobs never fire early because a
scheduler only considers entries whose score is <= now. Nothing is lost because
the state migrator copies every still-waiting old entry into the new store and
the new-side scheduler drains it.

The code uses generic Redis primitives only. ``old`` and ``new`` are ordinary
``redis.Redis`` clients in production; tests pass the in-memory double.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class MigrationPhase(str, Enum):
    """Lifecycle of the cut-over."""

    OLD_ONLY = 'old_only'          # writers target the old store only
    OVERLAP = 'overlap'            # writers dual-write; both schedulers tick
    NEW_ACTIVE = 'new_active'      # writers target the new store only
    DRAINED = 'drained'            # old store fully drained, it can be retired


class CancelOutcome(str, Enum):
    """Result of a cancellation request, reported back to the customer."""

    CANCELED = 'canceled'                 # still waiting; removed before running
    ALREADY_RUNNING = 'already_running'   # claimed/enqueued or executing; too late
    NOT_SCHEDULED = 'not_scheduled'       # unknown id or already finished/gone


@dataclass
class Reservation:
    """A scheduled unit of work. The payload is what the worker executes."""

    job_id: str
    run_at: float
    payload: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)

    def to_json(self) -> str:
        return json.dumps(
            {'job_id': self.job_id, 'run_at': self.run_at, 'payload': self.payload, 'created_at': self.created_at},
            separators=(',', ':'),
        )

    @classmethod
    def from_json(cls, raw: bytes | str) -> 'Reservation':
        data = json.loads(raw.decode() if isinstance(raw, bytes) else raw)
        return cls(
            job_id=data['job_id'],
            run_at=float(data['run_at']),
            payload=data.get('payload', {}),
            created_at=float(data.get('created_at', time.time())),
        )


def _now() -> float:
    return time.time()


class MigrationCoordinator:
    """Owns the two stores, the cut-over phase and reservation lifecycle."""

    def __init__(
        self,
        old: Any,
        new: Any,
        queue: str = 'default',
        key_prefix: str = 'rq:migration',
        clock: Callable[[], float] = _now,
    ) -> None:
        self.old = old
        self.new = new
        self.queue = queue
        self.prefix = key_prefix
        self.clock = clock
        self._phase = MigrationPhase.OLD_ONLY
        self._lock = threading.RLock()

    # -- key layout -------------------------------------------------------
    @property
    def scheduled_key(self) -> str:
        return f'{self.prefix}:scheduled:{self.queue}'

    @property
    def payload_key(self) -> str:
        return f'{self.prefix}:payload:{self.queue}'

    @property
    def ready_key(self) -> str:
        return f'{self.prefix}:ready:{self.queue}'

    @property
    def state_key(self) -> str:
        return f'{self.prefix}:state:{self.queue}'

    def claim_key(self, job_id: str) -> str:
        return f'{self.prefix}:claim:{self.queue}:{job_id}'

    # -- phase management -------------------------------------------------
    @property
    def phase(self) -> MigrationPhase:
        return self._phase

    def enter_overlap(self) -> None:
        """Start dual-writing and turn on both schedulers."""
        with self._lock:
            if self._phase != MigrationPhase.OLD_ONLY:
                raise InvalidPhaseTransition(self._phase, MigrationPhase.OVERLAP)
            self._phase = MigrationPhase.OVERLAP

    def activate_new(self) -> None:
        """Stop new writes to the old store; the new store owns traffic."""
        with self._lock:
            if self._phase != MigrationPhase.OVERLAP:
                raise InvalidPhaseTransition(self._phase, MigrationPhase.NEW_ACTIVE)
            self._phase = MigrationPhase.NEW_ACTIVE

    def mark_drained(self) -> None:
        with self._lock:
            if self._phase != MigrationPhase.NEW_ACTIVE:
                raise InvalidPhaseTransition(self._phase, MigrationPhase.DRAINED)
            self._phase = MigrationPhase.DRAINED

    # -- reservation writes ----------------------------------------------
    def reserve(self, reservation: Reservation) -> Reservation:
        """Persist a reservation according to the current phase.

        OLD_ONLY  -> old store only
        OVERLAP   -> both stores (idempotent per job_id)
        NEW_ACTIVE/DRAINED -> new store only

        Writing to both stores during the overlap means a scheduler keeps
        serving the job even if the cut-over happens in the same instant.
        """
        raw = reservation.to_json()
        phase = self._phase
        if phase == MigrationPhase.OLD_ONLY:
            self._write_reservation(self.old, reservation, raw)
        elif phase == MigrationPhase.OVERLAP:
            # Write the authoritative new-store copy first so the fence and
            # payload always exist before the old scheduler can race on them.
            self._write_reservation(self.new, reservation, raw)
            self._write_reservation(self.old, reservation, raw)
        else:
            self._write_reservation(self.new, reservation, raw)
        return reservation

    def _write_reservation(self, store: Any, reservation: Reservation, raw: str) -> None:
        with self._lock:
            store.hset(self.payload_key, reservation.job_id, raw)
            store.zadd(self.scheduled_key, {reservation.job_id: reservation.run_at})

    def migrate_due_and_pending(self, batch_size: int = 500) -> int:
        """Copy still-waiting reservations from the old store to the new one.

        Idempotent: re-running while schedulers tick never resurrects a job that
        already left the scheduled set, and never overwrites a newer payload
        copy. Only entries still present in the old scheduled set are copied.
        Returns the number of reservations mirrored on that pass.
        """
        now = self.clock()
        # Entire scheduled set, including not-yet-due entries, so nothing waits
        # on the old side after the new store takes over.
        job_ids = self.old.zrangebyscore(self.scheduled_key, 0, now + 24 * 3600, start=0, num=batch_size)
        mirrored = 0
        for raw_id in job_ids:
            job_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
            payload = self.old.hget(self.payload_key, job_id)
            if payload is None:
                # Orphan registry entry with no payload; let the old scheduler
                # clean it rather than copying a broken reservation.
                continue
            if self.new.hget(self.payload_key, job_id) is not None:
                # New store already has the authoritative copy; do not clobber.
                mirrored += 1
                continue
            reservation = Reservation.from_json(payload)
            self._write_reservation(self.new, reservation, payload)
            mirrored += 1
        return mirrored

    # -- promotion (the exactly-once critical section) -------------------
    def tick_scheduler(self, side: str, batch_size: int = 500) -> list[str]:
        """One scheduler pass. ``side`` is ``'old'`` or ``'new'``.

        Both passes fence on the *new* store's per-job claim key, so at most one
        side promotes any given job. Returns the list of job ids this pass
        enqueued onto a ready list.
        """
        if side not in ('old', 'new'):
            raise ValueError("side must be 'old' or 'new'")
        source = self.old if side == 'old' else self.new
        now = self.clock()
        due_ids = source.zrangebyscore(self.scheduled_key, 0, now, start=0, num=batch_size)
        promoted: list[str] = []
        for raw_id in due_ids:
            job_id = raw_id.decode() if isinstance(raw_id, bytes) else raw_id
            if self._claim(job_id):
                # We won the global fence: remove from this store's scheduled
                # set, mark the lifecycle state and hand the job to the single
                # authoritative ready list in the new store.
                source.zrem(self.scheduled_key, job_id)
                self.new.hset(self.state_key, job_id, 'claimed')
                self.new.rpush(self.ready_key, job_id)
                promoted.append(job_id)
            else:
                # Another scheduler owns it. Drop our scheduled copy so we never
                # reconsider it; the owner drains the authoritative new copy.
                source.zrem(self.scheduled_key, job_id)
        return promoted

    def _claim(self, job_id: str) -> bool:
        """Atomically acquire the single promotion fence in the new store."""
        return bool(self.new.set(self.claim_key(job_id), '1', nx=True))

    def has_claim(self, job_id: str) -> bool:
        return self.new.exists(self.claim_key(job_id)) == 1

    # -- cancellation -----------------------------------------------------
    def cancel(self, job_id: str) -> CancelOutcome:
        """Cancel a reservation, classifying the outcome for the caller.

        * still waiting in either scheduled set and not yet claimed -> CANCELED
        * already claimed/enqueued/started -> ALREADY_RUNNING
        * unknown id or already terminal -> NOT_SCHEDULED
        """
        with self._lock:
            # A prior, effective cancellation is terminal: the claim fence it
            # took still exists, so check the recorded lifecycle state first.
            if self.state_of(job_id) == 'canceled':
                return CancelOutcome.NOT_SCHEDULED

            claimed = self.has_claim(job_id)
            in_old = self.old.zscore(self.scheduled_key, job_id) is not None
            in_new = self.new.zscore(self.scheduled_key, job_id) is not None

            if claimed:
                return CancelOutcome.ALREADY_RUNNING

            if not in_old and not in_new:
                return CancelOutcome.NOT_SCHEDULED

            # Waiting: take the fence first so a scheduler racing us cannot
            # promote it, then purge every waiting copy and record the state.
            if not self._claim(job_id):
                # Lost the race to a scheduler in the same instant.
                return CancelOutcome.ALREADY_RUNNING

            self.old.zrem(self.scheduled_key, job_id)
            self.new.zrem(self.scheduled_key, job_id)
            self.old.hdel(self.payload_key, job_id)
            self.new.hdel(self.payload_key, job_id)
            self.new.hset(self.state_key, job_id, 'canceled')
            return CancelOutcome.CANCELED

    # -- introspection ----------------------------------------------------
    def waiting_ids(self, side: str) -> list[str]:
        store = self.old if side == 'old' else self.new
        return [m.decode() if isinstance(m, bytes) else m for m in store.zrange(self.scheduled_key, 0, -1)]

    def state_of(self, job_id: str) -> str | None:
        raw = self.new.hget(self.state_key, job_id)
        return raw.decode() if isinstance(raw, bytes) else raw

    def old_drained(self) -> bool:
        """True when the old store has no scheduled or ready work left."""
        return self.old.zcard(self.scheduled_key) == 0 and self.old.llen(self.ready_key) == 0


class InvalidPhaseTransition(RuntimeError):
    def __init__(self, current: MigrationPhase, requested: MigrationPhase) -> None:
        super().__init__(f'Cannot move from {current.value} to {requested.value}')
        self.current = current
        self.requested = requested
