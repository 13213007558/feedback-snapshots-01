.. _device_index:

Version-aware device index migration
====================================

The ``plyvel.device_index`` module is a reference implementation for the
situation where a Plyvel database keeps using the *same custom comparator
name* but the comparator's ordering semantics change between deployments.

LevelDB stores the comparator name in the MANIFEST and only checks that name
when a database is opened.  A same-named comparator with different
semantics therefore opens without an error, while existing SST files and the
range-scan/compaction assumptions still follow the old ordering.  With a tiny
sample the data may still live in the WAL and memtable and reads look correct;
after background compaction and a reopen, new-order range seeks skip boundary
keys (and a merged scan can surface duplicates).

The device index key layout is:

* metadata keys: ``b"\x00meta/..."`` -- bytewise ordered and first in both
  comparator generations;
* device keys: ``b"\\x01" + class_tag + b"\\x1f" + device_id``.

Generation 1 (``order_rule=1``, :func:`plyvel.device_index.legacy_compare`)
packed business-equivalent classes into shared rank buckets
(``sensor``/``sensorpro``, ``gateway``/``gw``, ``controller``).  Generation 2
(``order_rule=2``,
:func:`plyvel.device_index.current_compare`) uses canonical full-key
bytewise order.

Version detection and safe opening
----------------------------------

A current database carries an in-key marker
(``plyvel.device_index.FORMAT_MARKER_KEY``) and an atomic sidecar file
(``DEVICE_INDEX_FORMAT``).  :func:`plyvel.device_index.inspect_format`
classifies a directory without opening LevelDB, so the 100k-item reopen path
only reads a small sidecar and performs one point lookup:

.. code-block:: python

    from plyvel import device_index as di

    info = di.inspect_format("/var/lib/device-index")
    if info.state == di.STATE_CURRENT:
        index = di.DeviceIndex.open("/var/lib/device-index")   # strict gate
    elif info.state == di.STATE_LEGACY:
        # Raises LegacyFormatError instead of silently reading with the
        # wrong ordering.  Use di.open_legacy(...) for forensic reads.
        report = di.migrate_device_index("/var/lib/device-index")

``DeviceIndex.open`` refuses a legacy directory with
:class:`plyvel.device_index.LegacyFormatError` before any LevelDB open, so
the wrong comparator can never trigger WAL recovery/compaction against the
old-ordered files.

Migration
---------

:func:`plyvel.device_index.migrate_device_index` copies every committed
key/value through the **source generation's** comparator (the ordering the
existing SSTs and replayed WAL obey) into a fresh current-order database.
The copy uses a snapshot for the bulk load, optionally calls a ``quiesce``
callback to stop concurrent writers, then performs a final full
reconciliation pass.  It verifies the complete key/value map and the boundary
windows by real reads, writes the format marker and sidecar, and performs an
atomic ``staging -> backup -> swap`` cutover with a JSON journal; the legacy
directory is retained as ``<name>.legacy-backup-<timestamp>`` and
:func:`plyvel.device_index.rollback_migration` /
:func:`plyvel.device_index.recover_cutover` handle rollback and interrupted
cutovers.

For two independent timelines (two directories, each with its own SST and
WAL) that receive concurrent updates to a few old-order boundary keys, pass
the live source handle and a quiesce callback to
:func:`plyvel.device_index.migrate_database` with separate destinations.

Command line
------------

.. code-block:: sh

    python -m plyvel.device_index inspect  /path/to/index [--json]
    python -m plyvel.device_index migrate /path/to/index [--to DIR] [--progress]
    python -m plyvel.device_index verify  /path/to/index
    python -m plyvel.device_index benchmark /path/to/index [--repeats N]
    python -m plyvel.device_index rollback /path/to/index

Acceptance scenario and tests
-----------------------------

The end-to-end scenario reproduces the incident on a sacrificial copy,
exercises the rejection and migration paths, two concurrent timelines with
SST/WAL and SIGKILL/torn-WAL recovery, boundary reconciliation, and the
100,000-item reopen budget (guarded extra median well below 300 ms):

.. code-block:: sh

    python scripts/w13_device_index_acceptance.py --root /tmp/w13-accept
    python -m pytest test/test_device_index_w13.py -q

The C extension's ``DB.close`` releases the GIL while deleting the native DB
so that background compaction threads invoking a Python comparator cannot
deadlock against a close that waits for them.
