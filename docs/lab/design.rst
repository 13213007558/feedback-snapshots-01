=====================
Inventory dual-write
=====================

Scenario
========

The equipment inventory keeps a parent registration (``device_batch``) and its
related items (``device_item``).  Business logic inserts the related items
first and registers the parent later in the same transaction.  The application
writes continuously to two PostgreSQL authorities during migration, and a
connection fallback around the outer-transaction boundary once mistook a
target-side validation for a committed batch: after reload the other authority
held orphaned child rows.

The required behaviour:

* a confirmed batch is fully visible on every authoritative exit;
* a batch rejected by a deferred constraint or rolled back is invisible;
* independent batches keep zero failures across a cutover, with p99 below
  100 ms.

Why orphans appeared
====================

The legacy path relied on an immediate foreign key being dodged by writing
children first, and treated *validation accepted* as *business committed*.
A connection drop or failover between the target validation and the outer
commit left provisional child rows committed without a parent on one side,
while the application had already reported success.

Protocol
========

Schema
------

* ``device_item.batch_id -> device_batch.batch_id`` is declared
  ``DEFERRABLE INITIALLY DEFERRED``.  Child-first ordering is legal inside a
  transaction, but the parent must exist before ``COMMIT``; a missing parent
  aborts the whole transaction atomically.
* ``batch_ledger`` is written in the same transaction.  A ``committed`` row is
  an exact commit marker: visible only if the transaction committed, and never
  overwritten.  Rejected attempts leave a separate ``rejected`` audit row that
  a later valid attempt for the same batch id may supersede, so a rejection
  does not permanently poison an id.

Single-authority write (``InventoryStore.write_batch``)
-------------------------------------------------------

1. Check the ledger inside the transaction for an idempotent replay.
2. Insert all child rows in one multi-row ``INSERT ... FROM unnest``.
3. Insert the parent registration.
4. Insert the ``committed`` ledger row.
5. ``SET CONSTRAINTS ALL IMMEDIATE`` to force deferred checks at a controlled
   point, then ``COMMIT``.

Error classification:

* integrity violations (foreign key, not-null, check, unique, data) are
  definitive rejections: roll back, audit ``rejected``, raise
  ``BatchRejected``.  No row of the batch becomes visible.
* connection/protocol errors are ``WriterUnavailable``: the commit status is
  unknown, so the caller must reconcile instead of guessing.

Dual write (``DualWriter``)
---------------------------

Cutover stages ``OLD_ONLY`` -> ``DUAL`` -> ``NEW_ONLY`` select the required
authorities.  A batch succeeds only when every required authority has its own
durable commit; target validation alone never counts.  Partial results are
returned as a `StageReport` (committed / rejected / unknown), and
``reconcile_batch`` replays idempotently until every side is definite.

Reconciliation (``reconcile.sweep``)
------------------------------------

* child rows without a committed parent are orphans and are deleted (the
  batch was never confirmed);
* ledger ``committed`` rows whose parent or item count does not match are
  reported as incomplete committed data for replay, never silently deleted.

Latency
=======

Pools are kept warm with a borrow-time health check so failover happens at
checkout, not inside a business transaction.  Each batch uses one pooled
connection and a single multi-row insert regardless of item count, keeping
the hot path to a constant number of round trips.  The demo measures p99 over
independent batches and asserts it stays below 100 ms.
