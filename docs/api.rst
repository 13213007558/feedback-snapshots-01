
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

    Cursors expose an optional per-cursor projection of the result columns.
    The projection is matched against the column labels SQLite actually
    returned, including aliases and repeated labels, and is applied to each
    row before the cursor's ``row_factory`` is called.  A cursor without a
    projection keeps returning complete rows, and the connection-wide
    ``row_factory`` is never modified.

    .. attribute:: projection

        The current public column allowlist, or ``None`` for the complete
        result.  Assigning a label list or a single label updates both the
        public rows and the public ``description``.

    .. automethod:: project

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

