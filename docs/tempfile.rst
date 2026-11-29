Asynchronous Temporary File and Directory
=========================================

.. py:currentmodule:: anyio

This module provides asynchronous wrappers for handling temporary files and directories
using the :mod:`tempfile` module. The asynchronous methods execute blocking operations in worker threads.

Temporary File
--------------

:class:`TemporaryFile` creates a temporary file that is automatically deleted upon closure.

**Example:**

.. literalinclude:: snippets/tempfile/temporary_file.py

Handing Off a Temporary File
----------------------------

:class:`HandoffTemporaryFile` is a temporary file whose contents can be handed off to an
independent consumer. The producer calls :meth:`~HandoffTemporaryFile.handoff` to obtain
a one-shot :class:`HandoffTicket`; an independent task (or a task in another task group)
can call :meth:`~HandoffTicket.accept` to receive a :class:`HandoffFile`.

The consumer's handle is opened from the file descriptor itself, not from the file name.
Its identity is verified against the descriptor using the device and inode numbers, so a
different file that happens to share a name (or a name prefix) is never mistaken for the
handed-off one. The consumer's handle is read-only, has its own file position, and owns
closing the file and removing it from the file system.

If the producing context exits (normally, by exception, or by cancellation) before the
ticket is accepted, the ticket is revoked and the file is closed and removed. Accepting
a revoked ticket raises :exc:`~HandoffRevoked`.

**Example:**

.. literalinclude:: snippets/tempfile/handoff_temporary_file.py

Named Temporary File
--------------------

:class:`NamedTemporaryFile` works similarly to :class:`TemporaryFile`, but the file has a visible name in the filesystem.

**Example:**

.. literalinclude:: snippets/tempfile/named_temporary_file.py

Spooled Temporary File
----------------------

:class:`SpooledTemporaryFile` is useful when temporary data is small and should be kept in memory rather than written to disk.

**Example:**

.. literalinclude:: snippets/tempfile/spooled_temporary_file.py

Temporary Directory
-------------------

The :class:`TemporaryDirectory` provides an asynchronous way to create temporary directories.

**Example:**

.. literalinclude:: snippets/tempfile/temporary_directory.py

Low-Level Temporary File and Directory Creation
-----------------------------------------------

For more control, the module provides lower-level functions:

- :func:`mkstemp` - Creates a temporary file and returns a tuple of file descriptor and path.
- :func:`mkdtemp` - Creates a temporary directory and returns the directory path.
- :func:`gettempdir` - Returns the path of the default temporary directory.
- :func:`gettempdirb` - Returns the path of the default temporary directory in bytes.

**Example:**

.. literalinclude:: snippets/tempfile/mkstemp_mkdtemp.py

.. note::
    Using these functions requires manual cleanup of the created files and directories.

.. seealso::

    - Python Standard Library: :mod:`tempfile` (`official documentation <https://docs.python.org/3/library/tempfile.html>`_)
