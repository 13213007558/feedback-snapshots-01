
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

Advanced
--------

.. autofunction:: register_adapter

.. autofunction:: register_converter

Request Authorization
---------------------

Optional per-request access control shared by one connection. A policy is
checked when a statement reaches the front of the worker queue, when SQLite
performs a write (including trigger-driven writes), and on every row a cursor
fetches.

.. autoclass:: aiosqlite.access.Capability
    :members:

.. autoclass:: aiosqlite.access.Scope
    :members:

.. autoclass:: aiosqlite.access.Request
    :members:

.. autoclass:: aiosqlite.access.RequestAuthorizer
    :members:

.. autoclass:: aiosqlite.access.TablePolicy
    :members:

.. autofunction:: aiosqlite.access.table_scope

.. autoexception:: aiosqlite.access.AuthorizationError
    :members:

