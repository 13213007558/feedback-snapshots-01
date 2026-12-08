
API Reference
=============

.. module:: aiosqlite

Connection
----------

.. autofunction:: connect

.. autoclass:: Connection
    :special-members: __aenter__, __aexit__, __await__

Cursors
-------

.. autoclass:: aiosqlite.cursor.Cursor
    :special-members: __aiter__, __anext__, __aenter__, __aexit__

Online backup
-------------

The classic :meth:`Connection.backup` runs the whole SQLite online backup
loop inside a single worker-thread job, so queued requests wait for the
entire copy.  :meth:`Connection.backup_cooperative` instead copies one page
slice per worker-thread job, letting short queries interleave between
slices, and publishes the destination atomically only after the copy
finishes and ``PRAGMA integrity_check`` passes.

.. automethod:: Connection.backup_cooperative

.. autoattribute:: Connection.worker_tid

.. autoclass:: aiosqlite.BackupControl
    :members:

.. autoclass:: aiosqlite.BackupResult
    :members:

.. autoclass:: aiosqlite.BackupEvent
    :members:

.. autofunction:: aiosqlite.backup.cooperative_backup

Errors
------

.. autoexception:: Warning
    :members:

.. autoexception:: Error
    :members:

.. autoexception:: DatabaseError
    :members:

.. autoexception:: IntegrityError
    :members:

.. autoexception:: ProgrammingError
    :members:

.. autoexception:: OperationalError
    :members:

.. autoexception:: NotSupportedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter

