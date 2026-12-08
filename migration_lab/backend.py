"""Celery result backend that spans two Redis generations.

Write path (non-interrupting cutover):

* Every task result is stored through the real stock ``RedisBackend`` of the
  generation selected by the live gate key ``mig:gate:<run>`` (``old`` or
  ``new``).  A one-shot drill pin ``mig:routepin:<run>:<tid>`` can force a
  specific receipt to a generation (used to place the victim's final
  old-side receipt and the failure-group's new-side report).
* The raw Celery meta document is mirrored byte-for-byte to the other
  generation, so result keys/states converge immediately; the reconciler's
  aligner is the repair/safety net.

Chord path:

* ``on_chord_part_return`` is the same extension point Celery calls after
  every header part (``celery/backends/base.py`` ``mark_as_done`` /
  ``mark_as_failure``).  The stock per-instance Lua counters/claims are
  deliberately NOT used: completion is decided by ``Reconciler`` against
  the manifest and both real backends, with a permanent per-group decision
  ledger giving exactly-once summary dispatch.
* A one-shot ``mig:droptrigger:<run>:<tid>`` simulates the lost old-side
  reply/notification: the hook returns without kicking reconciliation.
  The polling reconciler still converges; the producer's retry then
  exercises the duplicate-trigger path and the ledger suppresses a second
  summary.
"""
from __future__ import annotations

import logging
import time

from celery.backends.redis import RedisBackend

from migration_lab import store as S
from migration_lab.coordinator import Reconciler
from migration_lab.endpoints import load_run_env

logger = logging.getLogger("migration_lab.backend")


class CrossGenerationBackend(RedisBackend):
    """Route Celery result writes across old/new Redis and reconcile chords."""

    def __init__(self, app=None, url=None, **kwargs):
        self._env = load_run_env()
        # The outer backend's own client is only a fallback for inherited
        # machinery (e.g. Celery's result consumer); all storage paths are
        # delegated to the two generation backends below.  Point it at the
        # coordination Redis so an accidental inherited call still succeeds.
        super().__init__(app=app, url=self._env.coord.url, **kwargs)
        self._old_backend = RedisBackend(app=app, url=self._env.old.url)
        self._new_backend = RedisBackend(app=app, url=self._env.new.url)
        self._old_raw = self._env.old.client()
        self._new_raw = self._env.new.client()
        self._coord = self._env.coord.client()
        self._reconciler = Reconciler(self._env)
        self._last_kick = 0.0

    def on_task_call(self, producer, task_id):
        # The lab dispatches summaries fire-and-forget and verifies receipts
        # by reading raw result keys on both generations; Celery's pub/sub
        # result consumer is neither needed nor correct across two backends.
        return None

    # -- canvas hooks that would otherwise create per-instance chord state --
    def set_chord_size(self, group_id, chord_size):
        S.emit_event(self._coord, self._env.run_id, "chord-size-recorded",
                     celery_group=group_id, chord_size=chord_size)

    def apply_chord(self, header_result_args, body, **kwargs):
        # Native chord containers are intentionally not created: the
        # manifest reconciler owns cross-generation completion.
        return None

    # ------------------------------------------------------------- writes
    def store_result(self, task_id, result, state, traceback=None,
                      request=None, **kwargs):
        rid = self._env.run_id
        generation = self._select_generation(rid, task_id)
        if generation == "old":
            primary_backend, primary_raw, other_raw = (
                self._old_backend, self._old_raw, self._new_raw)
        else:
            primary_backend, primary_raw, other_raw = (
                self._new_backend, self._new_raw, self._old_raw)

        # Real Celery storage path: encoding, exception preparation and the
        # stock SUCCESS-dedup guard all behave exactly as upstream.
        stored = primary_backend.store_result(
            task_id, result, state, traceback=traceback,
            request=request, **kwargs)

        key = S.meta_key(task_id)
        try:
            raw = primary_raw.get(key)
            if raw is not None:
                ttl = primary_raw.ttl(key)
                if ttl is not None and ttl > 0:
                    other_raw.set(key, raw, ex=ttl)
                else:
                    other_raw.set(key, raw)
        except Exception:
            logger.exception("cross-generation mirror failed for %s", task_id)
            S.emit_event(self._coord, rid, "mirror-error", tid=task_id)

        now = time.time()
        try:
            self._coord.hincrby(S.route_counts_key(rid), generation, 1)
            self._coord.hset(
                S.member_hash_key(rid, task_id),
                mapping={"stored_at": f"{now:.6f}", "state": state,
                         "primary": generation})
            S.emit_event(self._coord, rid, "result-stored",
                         tid=task_id, state=state, primary=generation)
        except Exception:
            logger.exception("receipt bookkeeping failed for %s", task_id)
        return stored

    def _select_generation(self, rid: str, task_id: str) -> str:
        try:
            pin = self._coord.getdel(S.route_pin_key(rid, task_id))
            if pin:
                return pin.decode() if isinstance(pin, bytes) else str(pin)
            gate = self._coord.get(S.gate_key(rid))
            if gate:
                return gate.decode() if isinstance(gate, bytes) else str(gate)
        except Exception:
            logger.exception("gate read failed for %s; defaulting to old", task_id)
        return "old"

    # ------------------------------------------------------------ chords
    def on_chord_part_return(self, request, state, result, propagate=None,
                             **kwargs):
        tid = getattr(request, "id", None)
        gid = getattr(request, "group", None)
        if not gid or not tid:
            return
        rid = self._env.run_id
        index = getattr(request, "group_index", None)
        S.emit_event(self._coord, rid, "chord-part-return",
                     tid=tid, celery_group=gid, state=state, index=index)

        # Drill fault: the old-side reply/notification for this part is lost.
        try:
            dropped = self._coord.getdel(S.drop_trigger_key(rid, tid))
        except Exception:
            dropped = None
        if dropped:
            S.emit_event(self._coord, rid, "fault-lost-reply",
                         tid=tid, celery_group=gid, state=state)
            logger.warning("injected lost chord reply for member %s", tid)
            return

        now = time.monotonic()
        if now - self._last_kick < 0.05:
            return
        self._last_kick = now
        try:
            self._reconciler.reconcile_all(trigger="chord-hook")
        except Exception:
            logger.exception("hook-triggered reconciliation failed")

    # ---- read delegation so generic Celery reads still resolve ----------
    def get(self, key):
        value = self._new_raw.get(key)
        return value if value is not None else self._old_raw.get(key)

    def mget(self, keys):
        return self._new_raw.mget(keys)

    def delete(self, key):
        self._old_raw.delete(key)
        self._new_raw.delete(key)

    def as_uri(self, include_password=False):
        return "migcross://migration"
