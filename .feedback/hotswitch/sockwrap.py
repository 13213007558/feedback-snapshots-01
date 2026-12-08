"""A thin socket wrapper that counts bytes read, without touching the fd.

Python's :class:`socket.socket` is a C type with no per-instance ``__dict__``, so
the counter cannot monkey-patch ``recv`` onto it. :class:`CountingSocket` wraps
the real socket and overrides only the two read entry points the parsers use;
every other attribute and method delegates transparently, and the wrapped file
descriptor is the same one the kernel delivers bytes on. The wrapper is fully
duck-typed, so the library's parser and :class:`SocketBuffer` treat it as the
real socket.
"""

from __future__ import annotations

import socket
from typing import Callable


class CountingSocket:
    def __init__(self, real: socket.socket, on_read: Callable[[str, int], None]):
        # Bypass __setattr__ for the wrapped state.
        object.__setattr__(self, "_real", real)
        object.__setattr__(self, "_on_read", on_read)

    def recv(self, size, *args, **kwargs):
        chunk = self._real.recv(size, *args, **kwargs)
        self._on_read("recv", len(chunk))
        return chunk

    def recv_into(self, buffer, nbytes=0, *args, **kwargs):
        count = self._real.recv_into(buffer, nbytes, *args, **kwargs)
        self._on_read("recv_into", count)
        return count

    def fileno(self):
        return self._real.fileno()

    def settimeout(self, value):
        return self._real.settimeout(value)

    def gettimeout(self):
        return self._real.gettimeout()

    def setsockopt(self, *args, **kwargs):
        return self._real.setsockopt(*args, **kwargs)

    def getsockopt(self, *args, **kwargs):
        return self._real.getsockopt(*args, **kwargs)

    def getpeername(self):
        return self._real.getpeername()

    def getsockname(self):
        return self._real.getsockname()

    def setblocking(self, flag):
        return self._real.setblocking(flag)

    def shutdown(self, how):
        return self._real.shutdown(how)

    def close(self):
        return self._real.close()

    def sendall(self, *args, **kwargs):
        return self._real.sendall(*args, **kwargs)

    def send(self, *args, **kwargs):
        return self._real.send(*args, **kwargs)

    @property
    def type(self):
        return self._real.type

    @property
    def family(self):
        return self._real.family

    @property
    def proto(self):
        return self._real.proto

    def __getattr__(self, name):
        return getattr(self._real, name)
