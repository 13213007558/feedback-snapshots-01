"""Wiring helpers for production, where the two stores are real Redis servers.

The coordinator and runtime only call generic Redis commands (ZSET, HASH,
LIST, SET-NX), so they are client-agnostic. This module documents the exact
connection shape and centralises construction so application code does not
hard-code host details.
"""

from __future__ import annotations

from typing import Any

from .coordinator import MigrationCoordinator


def build_coordinator(
    old_client: Any,
    new_client: Any,
    queue: str = 'default',
    key_prefix: str = 'rq:migration',
) -> MigrationCoordinator:
    """Build a coordinator from two already-connected Redis clients.

    ``old_client`` and ``new_client`` are ordinary :class:`redis.Redis`
    instances, each pointed at a distinct server (or distinct logical DB).
    Both must support: ``zadd``, ``zrangebyscore``, ``zrange``, ``zrem``,
    ``zcard``, ``hset``, ``hget``, ``hdel``, ``rpush``, ``lpop``, ``llen``,
    ``set(..., nx=True)`` and ``exists``.

    Example::

        import redis
        from rq_migration import build_coordinator

        old = redis.Redis(host='redis-old', port=6379, decode_responses=False)
        new = redis.Redis(host='redis-new', port=6379, decode_responses=False)
        coordinator = build_coordinator(old, new, queue='notifications')

    The cut-over is then driven explicitly so operators control timing::

        coordinator.enter_overlap()      # start dual-writing, run both schedulers
        coordinator.migrate_due_and_pending()
        coordinator.activate_new()       # new store owns new traffic
        # once old_drained() is true:
        coordinator.mark_drained()
    """
    return MigrationCoordinator(old=old_client, new=new_client, queue=queue, key_prefix=key_prefix)
