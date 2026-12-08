#
# This file is part of gunicorn released under the MIT license.
# See the NOTICE for more information.

import os
import threading
import time
import platform
import tempfile

from gunicorn import util

PLATFORM = platform.system()
IS_CYGWIN = PLATFORM.startswith('CYGWIN')


class WorkerTmp:

    def __init__(self, cfg):
        old_umask = os.umask(cfg.umask)
        fdir = cfg.worker_tmp_dir
        if fdir and not os.path.isdir(fdir):
            raise RuntimeError("%s doesn't exist. Can't create workertmp." % fdir)
        fd, name = tempfile.mkstemp(prefix="wgunicorn-", dir=fdir)
        os.umask(old_umask)

        # change the owner and group of the file if the worker will run as
        # a different user or group, so that the worker can modify the file
        if cfg.uid != os.geteuid() or cfg.gid != os.getegid():
            util.chown(name, cfg.uid, cfg.gid)

        # unlink the file so we don't leak temporary files
        try:
            if not IS_CYGWIN:
                util.unlink(name)
            # In Python 3.8, open() emits RuntimeWarning if buffering=1 for binary mode.
            # Because we never write to this file, pass 0 to switch buffering off.
            self._tmp = os.fdopen(fd, 'w+b', 0)
        except Exception:
            os.close(fd)
            raise

        # Serialises notify() against a concurrent relocation swap so a
        # heartbeat never touches a descriptor that is being closed.
        self._lock = threading.Lock()

    @classmethod
    def open_in(cls, directory, umask, uid, gid):
        """Create a heartbeat file in ``directory`` without a full config.

        The arbiter uses this while relocating a live worker: it opens the
        replacement file on the target medium and passes its descriptor to the
        worker over the heartbeat channel. The returned object owns the
        descriptor until the arbiter hands it off.
        """
        if not os.path.isdir(directory):
            raise RuntimeError(
                "%s doesn't exist. Can't create workertmp." % directory)
        old_umask = os.umask(umask)
        try:
            fd, name = tempfile.mkstemp(prefix="wgunicorn-", dir=directory)
            if uid != os.geteuid() or gid != os.getegid():
                util.chown(name, uid, gid)
            if not IS_CYGWIN:
                util.unlink(name)
        finally:
            os.umask(old_umask)

        instance = cls.__new__(cls)
        instance._tmp = os.fdopen(fd, 'w+b', 0)
        instance._lock = threading.Lock()
        return instance

    @classmethod
    def adopt(cls, fd):
        """Wrap a heartbeat descriptor received over the heartbeat channel."""
        instance = cls.__new__(cls)
        # os.fdopen takes ownership of ``fd``; it is closed when the wrapper
        # is closed, so the caller must not close it separately.
        instance._tmp = os.fdopen(fd, 'w+b', 0)
        instance._lock = threading.Lock()
        return instance

    def fileno_swap(self, replacement):
        """Atomically replace the backing file with ``replacement``.

        Returns the previous backing file object so the caller can close it
        once the arbiter has stopped reading from it.
        """
        with self._lock:
            previous = self._tmp
            self._tmp = replacement._tmp
            replacement._tmp = None
            return previous

    def notify(self):
        with self._lock:
            new_time = time.monotonic()
            os.utime(self._tmp.fileno(), (new_time, new_time))

    def last_update(self):
        with self._lock:
            return os.fstat(self._tmp.fileno()).st_mtime

    def fileno(self):
        with self._lock:
            return self._tmp.fileno()

    def close(self):
        with self._lock:
            if self._tmp is None:
                return None
            return self._tmp.close()
