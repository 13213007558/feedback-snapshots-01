Consistent Crash-Safe Backups
=============================

The :ref:`Backup <backup>` object is a thin wrapper around the SQLite Online
Backup API.  A backup that runs to completion (``step`` returning done and
``finish`` succeeding) always contains one transactionally consistent image
of a commit point that really existed in the source database; SQLite restarts
the page copy when concurrent writers invalidate pages already copied.

The failure mode reported for background backups is therefore usually at the
*delivery boundary* rather than inside the page copy: a segmented copy is
written directly to the final path, success is declared before the copy is
committed and cross-checked, and an abnormal exit leaves a file that opens
but assembles pages from several commit points.  For a report whose
reconciliation rows (核账行), report pages (报表页) and confirmed
transactions (已确认交易) are committed together under one checkout batch
number, that shows up as the two report tables answering for different batch
numbers after the leftover is reopened.

:mod:`apsw.consistent_backup` adds the orchestration that closes those gaps.
It is pure Python on top of :class:`apsw.Backup` and the standard library, so
it works with the compiled APSW extension without rebuilding.

The delivery protocol
---------------------

* **One pinned source point.**  A read transaction is opened on the source
  connection used by the backup before the first :meth:`~apsw.Backup.step` and
  held until verification finishes.  In WAL mode every segmented step then
  reads the same frozen snapshot, so a multi-step copy under two continuous
  writers cannot straddle commits and the backup does not need to restart.
  An optional ``point_sql`` marker query (for example the latest committed
  checkout sequence) records the captured point in the manifest.
* **Bounded, yielding copies.**  Each step copies at most ``chunk_pages``
  pages; per-connection page caches are capped and ``mmap`` is disabled.  A
  short pause between chunks leaves scheduling and lock opportunities for
  concurrent writers.  For a 32 MiB source the additional resident set of the
  backup process is a few MiB and the healthy-source write P95 is essentially
  unchanged.
* **Staging and a durable state machine.**  The copy is written inside a
  per-attempt directory
  (``.<destination>.backup-work/<pid>-<nonce>/staging.db``) with an
  atomically updated ``state.json`` tracking
  ``started -> copying -> verifying -> complete -> published`` (or
  ``failed``).  The final destination path is never written directly.
* **Verification gate.**  Before publication the staged file is reopened,
  normalised to rollback-journal mode (one self-contained file), checked with
  ``PRAGMA integrity_check`` and the caller supplied checks.  The built-in
  :func:`~apsw.consistent_backup.correlation_check` asserts that the
  reconciliation, page and transaction tables share exactly the same batch
  set in the copy and match the pinned source readings.
* **Atomic publication and manifest.**  Only after all checks pass is the
  staging file atomically ``os.replace``-ed onto the destination and a
  ``<destination>.manifest.json`` written with the source point, verification
  results, runtime versions and a streaming SHA-256 of the delivered file.  A
  crash earlier leaves the previous good destination untouched and an
  explicitly classified incomplete candidate behind.
* **Recovery and inspection.**
  :func:`~apsw.consistent_backup.scan_candidates` classifies leftovers as
  ``running``, ``interrupted``, ``complete_unpublished`` or ``failed``;
  :func:`~apsw.consistent_backup.recover_work` can report, quarantine the
  incomplete scenes for evidence, or publish a re-verified complete candidate;
  :func:`~apsw.consistent_backup.inspect_file` validates any file (including a
  readable but cross-time mismatched leftover) against integrity and
  correlation rules and cross-checks a sidecar manifest.

Example
-------

.. code-block:: python

    from apsw.consistent_backup import consistent_backup, reconciliation_check

    result = consistent_backup(
        "report.db",
        "backups/report-20261210.db",
        point_sql="SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1",
        check=reconciliation_check(
            reconcile_table="checkout_batches",
            page_table="report_pages",
            transaction_table="confirmed_transactions",
        ),
        chunk_pages=64,
        yield_seconds=0.001,
    )
    print(result.destination, result.point.value, result.sha256)

The same workflow is available from the command line:

.. code-block:: sh

    python -m apsw.consistent_backup backup report.db backups/report.db \
        --point-sql "SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1" \
        --group checkout_batches:batch_no \
        --group report_pages:batch_no \
        --group confirmed_transactions:batch_no

    python -m apsw.consistent_backup inspect backups/report.db \
        --group checkout_batches:batch_no \
        --group report_pages:batch_no \
        --group confirmed_transactions:batch_no

    python -m apsw.consistent_backup recover backups/report.db --action report

The long-lived old reader that still has an open read transaction is never
disturbed: the module only opens additional connections to the source and
never runs ``wal_checkpoint`` or changes the source journal mode.  In WAL mode
the old reader keeps its own snapshot for the lifetime of its transaction.

API
---

.. automodule:: apsw.consistent_backup
    :synopsis: Crash-safe, point-in-time consistent backups with explicit delivery state
    :members:
    :undoc-members:
