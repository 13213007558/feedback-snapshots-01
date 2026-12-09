#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

"""Live admission capacity shared by the arbiter and its workers.

The arbiter creates one anonymous mapping before it forks its workers, so
every worker sees the same limit. The control socket writes it while the
server runs; no listener is created, replaced or closed and no worker is
restarted, so the listener file objects, the process ids and the connections
already accepted stay in place.

A limit of ``-1`` means the standing value, ``worker_connections``.
"""

import mmap
import struct

_MAGIC = 0x47504943  # "GPIC"
_VERSION = 1
_LAYOUT = struct.Struct('=IIqQ')  # magic, version, limit, change counter
_SIZE = max(_LAYOUT.size, mmap.PAGESIZE)


class Admission:
    """A limit stored in a mapping inherited by every worker after fork.

    Writes are small and aligned; a reader either sees the previous value or
    the new one. Only the limit and its counter are shared: workers keep
    their own count of connections that are actually being served.
    """

    def __init__(self, mapping=None):
        if mapping is None:
            mapping = mmap.mmap(-1, _SIZE)
            _LAYOUT.pack_into(mapping, 0, _MAGIC, _VERSION, -1, 0)
        self._map = mapping
        magic, version, _, _ = _LAYOUT.unpack_from(self._map, 0)
        if magic != _MAGIC or version != _VERSION:
            raise ValueError("admission mapping has an unknown layout")

    @classmethod
    def create(cls):
        return cls()

    def limit(self, standing):
        """The limit in force, or ``standing`` while it is not overridden."""
        limit = _LAYOUT.unpack_from(self._map, 0)[2]
        return standing if limit < 0 else limit

    def set(self, limit):
        limit = int(limit)
        if limit < 1:
            raise ValueError("the ingress limit must be at least 1")
        _, _, _, changes = _LAYOUT.unpack_from(self._map, 0)
        _LAYOUT.pack_into(self._map, 0, _MAGIC, _VERSION, limit,
                          (changes + 1) & 0xFFFFFFFFFFFFFFFF)

    def reset(self):
        """Go back to the standing value."""
        _, _, _, changes = _LAYOUT.unpack_from(self._map, 0)
        _LAYOUT.pack_into(self._map, 0, _MAGIC, _VERSION, -1,
                          (changes + 1) & 0xFFFFFFFFFFFFFFFF)

    def temporary(self):
        return _LAYOUT.unpack_from(self._map, 0)[2] >= 0
