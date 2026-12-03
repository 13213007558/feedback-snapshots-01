.. _migration_signoff:

=====================================
 Migration rehearsal and sign-off
=====================================

The :mod:`sqlite_utils.migration_signoff` module adds an operations workflow
on top of the :ref:`migration ledger <migrations>`: a maintainer rehearses an
ordered set of SQL migration scripts on a copy of the database, signs a record
that binds the schema at approval time to the exact script order and content
hashes, and an executor can then run the approved plan with resumable
checkpointing.

The workflow is designed for the situation where approval and execution happen
at different times, and where the same database may also be changed by other
sources between rehearsal, approval and recovery.

The end-to-end drill shipped in ``demo_signoff/`` uses two short migrations and
produces preserved plans, schema dumps, a JSONL migration log and a
reconciliation report:

.. code-block:: bash

    .venv/bin/python demo_signoff/run_demo.py
    .venv/bin/python -m pytest tests/test_migration_signoff.py -q

Binding an approval to schema and script order
==============================================

:func:`sqlite_utils.migration_signoff.rehearse` discovers ``*.sql`` scripts in
filename order, hashes their contents, copies the target database and applies
the scripts to the copy. It writes an immutable ``plan.json`` containing the
ordered manifest, the baseline and rehearsed-expected schema fingerprints and
schema snapshots. The real database is not modified.

:func:`sqlite_utils.migration_signoff.approve` then writes a sign-off record.
Its ``approval_binding`` embeds:

* the canonical business-schema fingerprint of the target database at approval
  time (the ``_sqlite_migrations`` ledger objects are excluded so bookkeeping
  does not look like drift);
* the ordered script manifest with each file's ``sha256``;
* a digest over the whole sign-off record and a reference to the plan digest.

:func:`sqlite_utils.migration_signoff.execute` re-checks the script manifest
and the schema binding before running anything. Steps are applied one at a time
inside a transaction and recorded in the same ``_sqlite_migrations`` table used
by ``sqlite-utils migrate``. An append-only ``migration-log.jsonl`` records
``run_started``, ``step_started``, ``step_committed`` and ``step_failed``
events with before/after schema fingerprints.

Drift and the disposition of an old sign-off
=============================================

If the live schema does not match the signed baseline when no step has been
committed, execution is blocked with ``SCHEMA_DRIFT_REQUIRES_REVIEW`` and a
disposition record is written under ``dispositions/`` with verdict
``DRIFTED_REQUIRES_REVIEW``, the two fingerprints and a unified schema diff.
The original sign-off file is retained unchanged. The required action is to
rehearse the current schema again and obtain a new sign-off; the new record can
link back with ``replaces_signoff_id`` and close the disposition via
:func:`sqlite_utils.migration_signoff.resolve_disposition`.

Resuming after a partial failure
================================

Each migration step is atomic together with its ledger row, so a failing step
rolls back while earlier committed steps stay in ``_sqlite_migrations``. On
resume the committed prefix is read back and the approved baseline plus that
prefix is replayed on a temporary database; the resulting fingerprint must match
the live schema. This distinguishes the workflow's own committed steps from an
external table change made during recovery (``resume_committed_prefix`` drift).
Only pending scripts are then executed, and the original ``plan.json`` is never
rewritten.

The optional ``fault`` argument (or the hidden ``--fault-at`` /
``--fault-phase`` CLI options) injects a :class:`SimulatedStepFailure` for
failure drills without editing the signed scripts.

Command line
============

.. code-block:: bash

    python -m sqlite_utils.migration_signoff rehearse \
        --db app.db --scripts migrations --records records --by maintainer
    python -m sqlite_utils.migration_signoff approve \
        --plan records/plan.json --db app.db --scripts migrations \
        --signoff records/signoff-v1.json --approver "release owner"
    python -m sqlite_utils.migration_signoff execute \
        --db app.db --signoff records/signoff-v1.json \
        --plan records/plan.json --records records --scripts migrations
    python -m sqlite_utils.migration_signoff status \
        --db app.db --signoff records/signoff-v1.json \
        --plan records/plan.json --records records --scripts migrations

Exit codes: ``0`` success (including an already-complete idempotent run),
``1`` a migration step failed (the committed prefix is readable via
``status``), ``2`` schema drift blocked execution and wrote a disposition,
``3`` record integrity, script manifest or ledger-state error.

Python API
==========

.. automodule:: sqlite_utils.migration_signoff
   :members:
   :undoc-members:
