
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

Atomic Backups
--------------

.. autofunction:: publish_backup

.. autoclass:: BackupApproval
    :members:

.. autoclass:: BackupResult
    :members:

.. autoclass:: BackupState
    :members:

.. autoclass:: StagingKind
    :members:

.. autoexception:: BackupError
    :members:

.. autoexception:: BackupRevokedError
    :members:

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter

