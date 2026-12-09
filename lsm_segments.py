"""Durable segmented write protocol for the local collector index.

Background
----------
The :class:`lsm.LSM` binding exposes SQLite LSM's nested transactions.  A
nested ``Transaction.commit()`` (or ``LSM.commit()`` while
``transaction_depth > 1``) only pops a native transaction *level* - a
savepoint.  It does not emit a ``LOG_COMMIT`` record or otherwise establish a
crash-recovery boundary.  All levels of one outer write block share a single
write transaction, so an abnormal exit before the outermost commit makes the
whole block atomic (either all of it is recovered or none of it).

The collector scenario FB-20261209-SS-W01 needs stronger, application level
semantics:

* several small groups are *confirmed* (acknowledged) early and must survive
  an abnormal exit individually;
* inner changes that are later revoked must never reappear after reopen;
* a tail group that has not been confirmed yet must not inherit the
  confirmation state of the surrounding long write session.

The correct way to express that protocol on top of the engine is to give
every confirmed segment its own top-level transaction (each one reaches
``lsm_commit(pDb, 0)`` and therefore its own ``LOG_COMMIT`` recovery point),
to revoke an inner layer by rolling its transaction back before it is
committed, and to leave the uncertain tail transaction uncommitted when the
process is killed.  :class:`SegmentedIndex` is the small, dependency-free
reference implementation of that protocol.

The native recovery/shutdown path is also hardened in ``src/lsm_sorted.c``
so that a process killed while background merging or checkpointing cannot
leave the close/flush loop spinning forever on a merge that recovery cannot
advance.
"""

from contextlib import contextmanager

import lsm


def _as_bytes(key):
    if isinstance(key, bytes):
        return key
    if isinstance(key, str):
        return key.encode("utf-8")
    raise TypeError("keys must be bytes or str, got %r" % type(key))


def _as_value(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("values must be bytes, str or None, got %r" % type(value))


class SegmentedIndex(object):
    """Collector index with durable, individually recoverable segments.

    Parameters are forwarded to :class:`lsm.LSM`.  ``write_safety=
    lsm.SAFETY_FULL`` additionally fsyncs each commit record (required for
    power-loss durability; process kills already preserve NORMAL-safety
    commits because the record has been written to the OS).
    """

    def __init__(self, path, **options):
        self.path = path
        self.db = lsm.LSM(path, **options)
        self._closed = False
        self._owns_db = True

    @classmethod
    def from_db(cls, db, path=None):
        """Wrap an already-open :class:`lsm.LSM` handle.

        The returned index does not own the handle's lifecycle; call
        :meth:`close` only when the handle should be closed.
        """
        obj = cls.__new__(cls)
        obj.path = path or getattr(db, "filename", None)
        obj.db = db
        obj._closed = False
        obj._owns_db = False
        return obj

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    def close(self):
        if not self._closed:
            if getattr(self, "_owns_db", True):
                self.db.close()
            self._closed = True

    def confirm_group(self, group_id, items):
        """Durably confirm one group of key/value pairs.

        The group is written in a single top-level transaction.  When this
        method returns the group has its own LOG_COMMIT boundary and is
        visible to every later reopen, independently of any other group or
        of the long-running collector session.

        ``items`` is an iterable of ``(key, value)`` pairs; ``group_id`` is
        caller bookkeeping.
        """
        with self.db.transaction():
            for key, value in items:
                self.db[_as_bytes(key)] = _as_value(value)
        return group_id

    def confirm_groups(self, groups):
        """Confirm several ``(group_id, items)`` groups, one transaction each."""
        confirmed = []
        for group_id, items in groups:
            self.confirm_group(group_id, items)
            confirmed.append(group_id)
        return confirmed

    def revoke_layer(self, items):
        """Write an inner layer and then revoke it completely.

        The layer runs in its own top-level transaction which is rolled back
        with ``keep_transaction=False`` (the native write transaction ends
        with rollback).  No commit record is produced, so recovery never
        resurrects the layer even when large writes had already flushed
        checksummed record chunks to the log before the rollback.
        """
        self.db.begin()
        try:
            for key, value in items:
                self.db[_as_bytes(key)] = _as_value(value)
        except BaseException:
            self.db.rollback(False)
            raise
        self.db.rollback(False)
        return 0

    @contextmanager
    def revocable_layer(self):
        """Context manager for an inner layer revoked on normal exit.

        Yields the underlying :class:`lsm.LSM` handle.  Changes are rolled
        back when the block exits; an exception rolls the layer back too and
        is re-raised.
        """
        self.db.begin()
        try:
            yield self.db
        except BaseException:
            self.db.rollback(False)
            raise
        else:
            self.db.rollback(False)

    def begin_tail(self):
        """Open the uncertain tail as an uncommitted top-level transaction.

        Write tail entries through :attr:`db`, then call :meth:`commit_tail`
        once the group is confirmed.  A crash before that leaves the tail
        absent after reopen; it cannot borrow the commit state of earlier
        groups because each confirmed group already finished its own
        transaction.
        """
        self.db.begin()
        return self.db

    def commit_tail(self):
        """Confirm the open tail transaction."""
        return self.db.commit()

    def rollback_tail(self):
        """Discard the open tail transaction."""
        return self.db.rollback(False)

    def get(self, key, default=...):
        key = _as_bytes(key)
        try:
            return self.db.fetch(key)
        except KeyError:
            if default is ...:
                raise
            return default

    def cursor(self, reverse=False):
        """Return a cursor; entering it pins a stable read snapshot."""
        return self.db.cursor(reverse=reverse)

    def __getitem__(self, key):
        return self.db[_as_bytes(key)]

    def __contains__(self, key):
        return _as_bytes(key) in self.db
