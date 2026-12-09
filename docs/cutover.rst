.. _cutover:

Redis Cutover / Safe Broker Migration
=====================================

.. versionadded:: 3.6

The :mod:`huey.contrib.cutover` module helps move a live Huey deployment from
one Redis broker to another **without losing or double-executing work**. It is
designed for the situation where a queue mixes soon-to-expire jobs (for example
image processing) with high-priority notifications, producers are still
enqueuing, and an operator may revoke ("recall") a task during the window.

Guarantees
----------

* Expired or revoked work never produces business output, on either broker.
  Such tasks are intercepted during the move and given a durable *terminal
  state* instead of being executed.
* Priority is preserved. A high-priority notification keeps overtaking stale
  low-priority work, so healthy urgent messages start promptly.
* A task id executes at most once. A durable claim/terminal ledger means a
  message that exists on both brokers, or is redelivered after a worker crash,
  can only ever run once.
* Work that was claimed but never executed is settled into an explicit
  terminal state, so there are no "unknown ids" left behind.

Core API
--------

.. automodule:: huey.contrib.cutover
   :members:

Typical flow
------------

The old and new brokers are two independent Redis-backed Huey instances.
Producers are paused against the old broker, the migration runs, producers are
switched to the new broker, and the result is verified::

    from huey.contrib.cutover import (
        IdempotentPriorityRedisHuey, RedisCutover)

    old = IdempotentPriorityRedisHuey('app', host='redis-old')
    new = IdempotentPriorityRedisHuey('app', host='redis-new')

    cutover = RedisCutover(old, new)
    cutover.pause_producers()      # no new work may enter the old broker
    report = cutover.migrate()     # move + filter expired/revoked + terminalize
    cutover.switch_producers()     # producers now target the new broker
    cutover.verify()               # old broker drained; every id accounted for

The migration copies the queue (preserving priority), the schedule, the
result/revocation hash (which carries revocation flags and in-flight results)
and, for Redis backends, the counter hash. Every dropped task is recorded under
a ``cutover.ledger.<task-id>`` key with one of the terminal states
``expired``, ``revoked``, ``completed`` or ``error``.

An end-to-end, runnable acceptance harness that reproduces the mixed-workload
scenario (parallel producers, expiry, revocation, urgent latency and terminal
state reconciliation) lives at ``.feedback/cutover_acceptance.py`` and runs
against two real Redis servers or, with ``--memory``, two in-process brokers.
