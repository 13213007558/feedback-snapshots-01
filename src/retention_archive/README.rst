Retention archive
=================

A small archive service on top of a ZODB ``FileStorage`` that keeps undo
available for transactions inside a retention window (default: the most
recent 30 minutes) and lets the FileStorage pack reclaim older revisions.

Guarantees
----------

1. **Undo survives packing and crash recovery.** The pack cutoff is always
   ``now - retention_seconds``, so transactions in the window keep their
   undoable (``' '``) status. A crash during the pack file handoff is rolled
   forward or back when the storage is reopened; the retained transactions
   stay undoable afterwards.

2. **Expired transactions are explicitly non-undoable.**
   ``RetentionArchive.undo`` raises ``RetentionExpiredError`` for a TID
   outside the window instead of relying on the storage's packed-status
   error, and expired TIDs disappear from ``undoable_transactions``.

3. **The latest view matches write acknowledgements.** All writes use the
   normal two-phase commit. The service records the committed TID under a
   lock and concurrent writers (including a concurrent pack) always observe
   the state of the last acknowledged transaction.

4. **Pack reclaims space without chronic write latency.** Packing old
   revisions reclaims at least 30% of the grown file in the bundled
   scenario, while sustained post-pack write latency is not elevated.

Layout
------

- ``service.py`` -- the ``RetentionArchive`` service and TID helpers.
- ``tests/model.py`` -- importable persistent objects: two distinct
  mergeable objects and a shared reference.
- ``tests/test_retention.py`` -- undo-across-pack, expiry, reclamation and
  write-latency acceptance tests.
- ``tests/test_concurrency.py`` -- concurrent writers and concurrent pack.
- ``tests/test_crash_recovery.py`` -- kills a subprocess at both dangerous
  moments of the pack handoff, then reopens and verifies undo + history.
- ``tests/_crash_worker.py`` -- the subprocess used by the crash tests.

The underlying FileStorage gained ``recover_interrupted_pack`` (called
automatically from ``FileStorage.__init__`` while the write lock is held).

Usage
-----

.. code-block:: python

    from retention_archive import RetentionArchive

    archive = RetentionArchive('data.fs', retention_seconds=1800)
    tid = archive.run(lambda root, conn: ...)   # commit, returns TID hex
    archive.pack()                              # reclaim older revisions
    archive.undo(tid)                           # undo while retained
    archive.close()
