Online refresh of PostgreSQL session settings
=============================================

Goal
----
Change a SQLAlchemy application's PostgreSQL session defaults (here
``search_path``) **online**, in one long-lived process, without serving a
request against the wrong schema and without exceeding the connection budget.

The failure mode this avoids: after changing defaults, an already-open pool
connection keeps its old GUCs, so a new request can resolve a same-named table
in the old schema. A brand-new process works because it builds a fresh pool.

Components
----------
- ``app/dynamic_engine.py`` -- ``DynamicEngine`` wraps one SQLAlchemy
  ``Engine`` (QueuePool) and adds generation-tagged GUCs plus an online
  refresh barrier.
- ``app/schema.py`` -- builds ``app_v1/app_v2/app_v3``, each with a same-named
  ``widget`` table whose row records its generation, so a request can prove
  which schema its session resolved.
- ``app/service.py`` / ``app/main.py`` -- threaded HTTP service with
  ``/read``, ``/refresh?generation=N``, ``/health``, ``/pid``, ``/events``.
- ``tests/load_driver.py`` -- 32 concurrent readers plus two long-held read
  transactions spanning the first of two generation switches.
- ``scripts/run_experiment.py`` -- acceptance harness: runs the service under
  ``strace``, samples ``pg_stat_activity``, drives the load, and emits
  ``artifacts/acceptance.json``.
- ``scripts/pg_backend_sampler.sh`` / ``scripts/observe_pg.sh`` -- PostgreSQL
  side observation keyed on the generation encoded in ``application_name``.

How correctness is enforced
---------------------------
1. Every physical backend runs, on connect, ``set_config('search_path', ...)``
   and tags ``application_name = dynengine-genN``. Old and new sessions are
   therefore distinguishable from the server without app cooperation.
2. ``refresh(N)`` first raises a *freeze barrier*: fresh checkouts wait on a
   condition variable before touching QueuePool, while in-flight transactions
   finish under the snapshot/GUCs they started with. The barrier proceeds once
   at most ``refresh_overflow`` (4) old backends remain checked out.
3. It then advances the pool invalidation timestamp
   (``pool._invalidate_time``) instead of calling ``dispose()``. Backends are
   recreated on next checkout -- re-running the connect event with the new
   GUCs -- but the pool's capacity counters are **not** reset. This is the key
   difference: ``dispose()`` zeroes the overflow counter and lets old plus new
   generations double the backend count; invalidation keeps each checked-out
   old backend occupying its slot, so QueuePool's hard ceiling of
   ``pool_size + max_overflow`` still bounds total PostgreSQL backends.
4. New checkouts are admitted only after the barrier lifts, so every new
   request sees generation N; lingering transactions finish on their original
   generation and their sessions disappear when they close.

Acceptance contract
-------------------
With pool_size=8, max_overflow=8 (cap 16), refresh_overflow=4:
- service PID is unchanged across both switches;
- no request resolves a generation that mismatches its backend tag;
- two switches (1->2, 2->3) both succeed;
- peak service backends <= cap + refresh_overflow = 20 (observed at the pool
  ceiling of 16);
- after the held transactions close, old-generation sessions drain to zero;
- ``strace`` connect() events to the Postgres port and ``pg_stat_activity``
  rows provide the server-side audit trail that separates a still-finishing
  old transaction (older ``backend_start``, prior ``application_name``) from a
  fresh request carrying the new default.

Run
---
Inside the Linux lab fixture (strace + PostgreSQL provided)::

    python3 .feedback/lab.py --seconds 240 -- bash -c \
      'cd /work && ARTIFACT_DIR=/work/artifacts python3 scripts/run_experiment.py'

Unit tests (no database)::

    python3 -m pytest tests/test_refresh_logic.py
