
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

Schema
------

Structure-only descriptions of a database. Use
:meth:`Connection.iter_schema` to share a table structure without exposing any
row data or internal configuration held in restricted default values.

.. autoclass:: aiosqlite.schema.ColumnSchema
    :members:

.. autofunction:: aiosqlite.schema.classify_default

.. autofunction:: aiosqlite.schema.is_restricted_column

.. autodata:: aiosqlite.ALLOWED

.. autodata:: aiosqlite.RESTRICTED

.. autodata:: aiosqlite.NO_DEFAULT

.. autodata:: aiosqlite.REDACTED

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

