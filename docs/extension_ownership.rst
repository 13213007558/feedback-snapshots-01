==========================================
 Extension Field Ownership and Archiving
==========================================

The transaction extension dictionary (``transaction.extension``, and the
legacy ``transaction._extension`` alias) is a shared metadata bag: the
application writes markers into it, and the data managers joined to a
transaction read and write their own markers.  A data manager that acts as
an archiver may persist those markers together with the commit.

Because every party used to share one unrestricted dictionary, a name
written by one party could be overwritten or claimed by another, and an
archiver consuming ``transaction.extension`` directly could persist
application-local or unclassified markers.  The transaction now provides
an explicit **field ownership** layer that decides, for every extension
name, which party may write it and whether it is approved for the archive.

Ownership and archival classification
-------------------------------------

Each extension field name has at most one owner, identified by a party
string (for example ``"application"`` or a data manager name).  A party
claims a name with
:meth:`transaction.interfaces.ITransaction.declareExtensionField`::

    txn = transaction.begin()
    txn.declareExtensionField("app.trace_id", "application",
                               archivable=True)
    txn.declareExtensionField("app.ui_hint", "application",
                               archivable=False)
    txn.declareExtensionField("archive.checksum", "archive-dm",
                               archivable=True)

The first declaration wins.  Declaring the same name for a different owner
raises :class:`transaction.interfaces.ExtensionFieldConflict`; a name
already declared by one party cannot be taken over by another.
Re-declaring the same name by the same owner is idempotent and updates the
``archivable`` classification.

The ``archivable`` flag is the archival decision:

- ``archivable=True`` marks a marker as approved to appear in an archive.
- ``archivable=False`` (the default) marks a marker as local to the current
  application/transaction; it is never handed to an archiver through the
  ownership-aware projection.

Writing markers
---------------

Owners write declared fields through the attributed form of
:meth:`transaction.interfaces.ITransaction.setExtendedInfo`::

    txn.setExtendedInfo("app.trace_id", "trace-001", owner="application")
    txn.setExtendedInfo("archive.checksum", "sha256:...",
                         owner="archive-dm")

A write attributed to a party that does not own the name raises
:class:`transaction.interfaces.ExtensionOwnershipError` and leaves the
previous value untouched.  Data managers that prefer dictionary-style
access can use an owner-scoped view::

    view = txn.extensionView("ledger-dm")
    view["ledger.sequence"] = 42

Legacy dictionary entries are part of the decision
---------------------------------------------------

For backwards compatibility ``transaction.extension`` remains a ``dict``
subclass and the old write forms keep working for names that were never
declared::

    txn.extension["legacy.channel"] = "old-style-entry"
    txn._extension = {"legacy.bulk": "value"}

Such entries are recorded as *legacy (unclaimed)* markers with
``owner=None`` and ``archivable=False``; the safe default is that they do
not reach an archive.  If a party later declares a name that already has a
legacy value, the declaration adopts that entry (its source becomes
``declared+legacy``).

All legacy mutation entry points are adjudicated by the same ownership
registry: ``extension[name] = value``, ``extension.update(...)``,
``extension.setdefault(...)``, ``del extension[name]``, direct
``txn.extension = {...}`` assignment and the back-compat
``txn._extension = {...}`` replacement.  An unattributed legacy write to a
name that has already been declared is rejected with
:class:`transaction.interfaces.ExtensionOwnershipError`.  This closes the
bypass where a pre-commit hook could overwrite an owned marker through the
raw dictionary and the archiver would persist the unapproved value.

Querying approved markers and the archiver payload
--------------------------------------------------

Use :meth:`transaction.interfaces.ITransaction.queryExtensionMarkers` to
inspect every marker with its current value and ownership decision, with
optional ``owner`` and ``archivable`` filters.
:meth:`transaction.interfaces.ITransaction.approvedExtensionMarkers`
returns the queryable markers approved for archival, and
:meth:`transaction.interfaces.ITransaction.archivableExtension` returns a
plain ``{name: value}`` snapshot containing exactly those markers::

    approved = txn.approvedExtensionMarkers()
    # [ExtensionMarker(name='app.trace_id', value='trace-001',
    #                   owner='application', archivable=True, ...), ...]

    payload = txn.archivableExtension()
    # {'app.trace_id': 'trace-001', 'archive.checksum': 'sha256:...'}

An archiver data manager should persist this projection (for example from
its ``commit(transaction)`` phase) instead of serializing the unrestricted
``transaction.extension`` dictionary.  The returned mapping is a copy, so
later hook or resource writes do not mutate the captured archive payload.

Rejection and the transaction result
------------------------------------

When an ownership rule is violated inside a before-commit hook, the
exception propagates out of ``Transaction.commit`` before the two-phase
commit starts: the hook registrations are consumed, no data manager enters
``tpc_begin``, and the transaction remains active so the application can
call ``abort`` to roll the participating data managers back.  A rejection
raised from a data manager's ``tpc_vote`` instead drives the normal
commit-failure path: the transaction becomes ``Commit failed``, resources
are cleaned up with ``abort``/``tpc_abort``, and further commit attempts
raise :class:`transaction.interfaces.TransactionFailedError` until the
transaction is aborted.

Runnable acceptance walkthrough
-------------------------------

The repository ships a self-contained scenario with two in-memory data
managers (one archiver), a before-commit hook that reads and writes
extension fields, the approved-versus-archived comparison, and the rejected
legacy takeover::

    python -m transaction.tests.extension_ownership_scenario

The same walkthrough is asserted in
``src/transaction/tests/test_extension_ownership.py``.
