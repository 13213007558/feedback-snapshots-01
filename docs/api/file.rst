File Backend
============

.. automodule:: cachelib.file
   :members:
   :undoc-members:
   :show-inheritance:

Versioned Updates
-----------------

``FileSystemCache`` keeps the regular ``get``/``set`` API unchanged. For
read-modify-write patterns that must not lose concurrent updates, an optional
versioned entry point is available.

``get_versioned(key)`` returns ``(value, version)``. The version token is taken
from the exact file that was read, so an entry replaced by another instance
cannot be mistaken for the value that was returned. ``update_versioned``
replaces the entry only while that version is still current. A stale token,
an expired entry, or a recreated key is refused without writing anything.
It returns ``False`` without writing anything when the file was replaced,
deleted, expired, or recreated as a new generation. With ``timeout=None`` a
committed update keeps the expiration of the version that was read.

.. code-block:: python

    from cachelib import FileSystemCache

    cache = FileSystemCache("/tmp/cache")
    cache.set("counter", 0, timeout=60)

    value, version = cache.get_versioned("counter")

    if version is not None:
        # This only commits if no other writer replaced the read value.
        cache.update_versioned("counter", version, value + 1)

Use the ``time_func`` constructor argument to supply a controlled clock in
tests. Expiration checks, timeout normalization and versioned updates all use
it instead of the system wall clock.
