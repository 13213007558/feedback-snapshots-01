import datetime as dt
import errno
import hashlib
import logging
import os
import platform
import stat
import struct
import tempfile
import typing as _t
from contextlib import contextmanager
from pathlib import Path
from time import sleep
from time import time

from cachelib.base import BaseCache
from cachelib.serializers import FileSystemSerializer

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]


class CacheVersion(_t.NamedTuple):
    """Identity of one committed version of a cache file.

    The fields come from ``os.fstat`` on the descriptor that was read, so
    they describe the bytes actually returned by :meth:`FileSystemCache.get`
    rather than whatever a later lookup through the path might find after an
    atomic replacement. A new generation is created whenever the file is
    replaced through :meth:`FileSystemCache.set` or expires and is rebuilt.

    :param generation: inode number of the opened cache file. On POSIX
        filesystems an atomic replace or a re-created entry gets a new inode,
        so a new generation is distinguishable even when it starts from the
        same value.
    :param expires_at: expiration timestamp stored in the file header. A
        value of ``0`` means the entry never expires.
    :param size: size of the inspected file in bytes.
    :param mtime_ns: modification time of the inspected file in nanoseconds.
    """

    generation: int
    expires_at: int
    size: int
    mtime_ns: int


class FileSystemCache(BaseCache):
    """A cache that stores the items on the file system.  This cache depends
    on being the only user of the ``cache_dir``.  Make absolutely sure that
    nobody but this cache stores files there or otherwise the cache will
    randomly delete files therein.

    :param cache_dir: the directory where cache files are stored.
    :param threshold: the maximum number of items the cache stores before
        it starts deleting some. A threshold value of 0
        indicates no threshold.
    :param default_timeout: the default timeout that is used if no timeout is
        specified on :meth:`~.BaseCache.set`. Either a number of seconds or a
        :class:`datetime.timedelta`. A timeout of
        0 indicates that the cache never expires.

        .. versionchanged:: 0.17.0
            Accepts a :class:`datetime.timedelta`.
    :param mode: the file mode wanted for the cache files, default 0600
    :param hash_method: Default :func:`~hashlib.sha256`. The hash method used to
        generate the filename for cached results.
    :param ignore_delete_many_errors: If False, delete_many() will raise
        a RuntimeError if any key fails to delete. Keys that do not
        exist are considered successfully deleted and do not raise.

        .. versionadded:: 0.16.0
    :param time_func: callable returning the current wall-clock time as
        fractional seconds, mirroring :func:`time.time`. Every expiration
        check, timeout normalization and versioned update uses it, so tests
        can drive the cache with a controlled clock. When omitted, the module
        clock is read at call time.

        .. versionadded:: 0.18.0
    """

    #: used for temporary files by the FileSystemCache
    _fs_transaction_suffix = ".__wz_cache"
    #: keep amount of files in a cache element
    _fs_count_file = "__wz_cache_count"

    serializer = FileSystemSerializer()

    def __init__(
        self,
        cache_dir: str,
        threshold: int = 500,
        default_timeout: int | dt.timedelta = 300,
        mode: int | None = None,
        hash_method: _t.Any = hashlib.sha256,
        ignore_delete_many_errors: bool = True,
        time_func: _t.Callable[[], float] | None = None,
    ):
        BaseCache.__init__(
            self, default_timeout, ignore_delete_many_errors=ignore_delete_many_errors
        )
        self._path = cache_dir
        self._threshold = threshold
        self._hash_method = hash_method
        self._time_func = time_func

        # Mode set by user takes precedence. If no mode has
        # been given, we need to set the correct default based
        # on user platform.
        self._mode = mode
        if self._mode is None:
            self._mode = self._get_compatible_platform_mode()

        try:
            os.makedirs(self._path)
        except OSError as ex:
            if ex.errno != errno.EEXIST:
                raise

        # If there are many files and a zero threshold,
        # the list_dir can slow initialisation massively
        if self._threshold != 0:
            self._update_count(value=len(list(self._list_dir())))

    def _get_compatible_platform_mode(self) -> int:
        mode = 0o600  # nix systems
        if platform.system() == "Windows":
            mode = stat.S_IWRITE
        return mode

    @property
    def _file_count(self) -> int:
        return self.get(self._fs_count_file) or 0

    def _update_count(self, delta: int | None = None, value: int | None = None) -> None:
        # If we have no threshold, don't count files
        if self._threshold == 0:
            return
        if delta:
            new_count = self._file_count + delta
        else:
            new_count = value or 0
        self.set(self._fs_count_file, new_count, mgmt_element=True)

    def _normalize_timeout(self, timeout: int | dt.timedelta | None) -> int:
        normalized_timeout = BaseCache._normalize_timeout(self, timeout)
        if normalized_timeout != 0:
            normalized_timeout = int(self._now()) + normalized_timeout
        return int(normalized_timeout)

    def _now(self) -> float:
        """Current cache clock. All expiration decisions go through here so
        tests can advance time without touching the system wall clock."""
        if self._time_func is None:
            return time()
        return self._time_func()

    def _is_mgmt(self, name: str) -> bool:
        fshash = self._get_filename(self._fs_count_file).split(os.sep)[-1]
        return name == fshash or name.endswith(self._fs_transaction_suffix)

    def _list_dir(self) -> _t.Generator[str, None, None]:
        """return a list of (fully qualified) cache filenames"""
        return (
            os.path.join(self._path, fn)
            for fn in os.listdir(self._path)
            if not self._is_mgmt(fn)
        )

    def _over_threshold(self) -> bool:
        return self._threshold != 0 and self._file_count > self._threshold

    def _remove_expired(self, now: float) -> None:
        for fname in self._list_dir():
            try:
                with self._safe_stream_open(fname, "rb") as f:
                    expires = struct.unpack("I", f.read(4))[0]
                if expires != 0 and expires < now:
                    os.remove(fname)
                    self._update_count(delta=-1)
            except FileNotFoundError:
                pass
            except (OSError, EOFError, struct.error):
                logging.warning(
                    "Exception raised while handling cache file '%s'",
                    fname,
                    exc_info=True,
                )

    def _remove_older(self) -> bool:
        exp_fname_tuples = []
        for fname in self._list_dir():
            try:
                with self._safe_stream_open(fname, "rb") as f:
                    timestamp = struct.unpack("I", f.read(4))[0]
                    exp_fname_tuples.append((timestamp, fname))
            except FileNotFoundError:
                pass
            except (OSError, EOFError, struct.error):
                logging.warning(
                    "Exception raised while handling cache file '%s'",
                    fname,
                    exc_info=True,
                )
        fname_sorted = (
            fname for _, fname in sorted(exp_fname_tuples, key=lambda item: item[0])
        )
        for fname in fname_sorted:
            try:
                os.remove(fname)
                self._update_count(delta=-1)
            except FileNotFoundError:
                pass
            except OSError:
                logging.warning(
                    "Exception raised while handling cache file '%s'",
                    fname,
                    exc_info=True,
                )
                return False
            if not self._over_threshold():
                break
        return True

    def _prune(self) -> None:
        if self._over_threshold():
            self._remove_expired(self._now())
        # if still over threshold
        if self._over_threshold():
            self._remove_older()

    def clear(self) -> bool:
        for i, fname in enumerate(self._list_dir()):
            try:
                os.remove(fname)
            except FileNotFoundError:
                pass
            except OSError:
                logging.warning(
                    "Exception raised while handling cache file '%s'",
                    fname,
                    exc_info=True,
                )
                self._update_count(delta=-i)
                return False
        self._update_count(value=0)
        return True

    def _get_filename(self, key: str | _t.Any) -> str:
        if isinstance(key, str):
            bkey = key.encode("utf-8")  # XXX unicode review
            bkey_hash = self._hash_method(bkey).hexdigest()
        else:
            raise TypeError(f"Key must be a string, received type {type(key)}")
        return os.path.join(self._path, bkey_hash)

    def get(self, key: str) -> _t.Any:
        return self._get_versioned(key)[0]

    def get_versioned(self, key: str) -> tuple[_t.Any, CacheVersion | None]:
        """Return ``(value, version)`` for a key, reading one file version.

        The value has the same semantics as :meth:`get`. ``version``
        identifies the exact file bytes that were inspected and can be
        handed back to :meth:`update_versioned` to apply a read-modify-write
        update only while that version is still current. It is ``None`` for
        a missing, expired, unreadable or unserializable entry, and for a
        value that cannot be tied to a committed file version.

        A stored ``None`` is returned as ``(None, version)``, so it can still
        be updated through its token; its value is indistinguishable from a
        miss, exactly as with :meth:`get`.

        .. versionadded:: 0.18.0
        """
        return self._get_versioned(key)

    def _get_versioned(self, key: str) -> tuple[_t.Any, CacheVersion | None]:
        filename = self._get_filename(key)
        try:
            with self._safe_stream_open(filename, "rb") as f:
                version = self._file_version(f)
                if version.expires_at == 0 or version.expires_at >= self._now():
                    return self.serializer.load(f), version
        except FileNotFoundError:
            pass
        except (OSError, EOFError, struct.error):
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
        return None, None

    def _file_version(self, f: _t.IO[bytes]) -> CacheVersion:
        """Describe the open file version without re-reading through the
        path, so an atomic replacement cannot change what was inspected."""
        stat_result = os.fstat(f.fileno())
        expires_at = struct.unpack("I", f.read(4))[0]
        return CacheVersion(
            generation=stat_result.st_ino,
            expires_at=expires_at,
            size=stat_result.st_size,
            mtime_ns=stat_result.st_mtime_ns,
        )

    def _version_is_current(self, filename: str, expected: CacheVersion) -> bool:
        """Check whether ``filename`` still holds exactly ``expected``, and
        that the entry is still readable and not expired."""
        try:
            with self._safe_stream_open(filename, "rb") as f:
                stat_result = os.fstat(f.fileno())
                pickle_time = struct.unpack("I", f.read(4))[0]
        except (FileNotFoundError, OSError, EOFError, struct.error):
            return False

        actual = CacheVersion(
            generation=stat_result.st_ino,
            expires_at=pickle_time,
            size=stat_result.st_size,
            mtime_ns=stat_result.st_mtime_ns,
        )
        if actual != expected:
            return False
        return bool(pickle_time == 0 or pickle_time >= self._now())

    def _discard(self, filename: str) -> None:
        """Remove a temporary file that will not be committed."""
        try:
            os.remove(filename)
        except FileNotFoundError:
            pass
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )

    @contextmanager
    def _cache_lock(self) -> _t.Generator[None, None, None]:
        """Serialize versioned writes in this cache directory.

        The same lock also serializes the publish step of :meth:`set`, so a
        versioned replacement cannot interleave between ``set`` publishing a
        new file and the matching entry-count maintenance.

        The lock is held on the directory descriptor itself, so it does not
        add cache files, resolves to the same lock for every
        :class:`FileSystemCache` instance sharing the directory, and keeps
        working when individual cache files are removed or replaced. Threads
        and separate processes observe the same lock; a thread must not
        re-enter while the lock is held.
        On platforms without ``fcntl`` (Windows) concurrent writers are not
        serialized beyond each replace being atomic.
        """
        if fcntl is None:
            yield
            return

        fd = os.open(self._path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def add(
        self, key: str, value: _t.Any, timeout: int | dt.timedelta | None = None
    ) -> bool:
        filename = self._get_filename(key)
        if not os.path.exists(filename):
            return self.set(key, value, timeout)
        return False

    def set(
        self,
        key: str,
        value: _t.Any,
        timeout: int | dt.timedelta | None = None,
        mgmt_element: bool = False,
    ) -> bool:
        # Management elements have no timeout
        if mgmt_element:
            timeout = 0
        # Don't prune on management element update, to avoid loop
        else:
            self._prune()

        normalized_timeout = self._normalize_timeout(timeout)
        filename = self._get_filename(key)
        overwrite = os.path.isfile(filename)

        try:
            fd, tmp = tempfile.mkstemp(
                suffix=self._fs_transaction_suffix, dir=self._path
            )
            with os.fdopen(fd, "wb") as f:
                f.write(struct.pack("I", normalized_timeout))
                self.serializer.dump(value, f)

            with self._cache_lock():
                self._run_safely(os.replace, tmp, filename)
                self._run_safely(os.chmod, filename, self._mode)

            fsize = Path(filename).stat().st_size
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
            return False
        else:
            # Management elements should not count towards threshold
            if not overwrite and not mgmt_element:
                self._update_count(delta=1)
            return fsize > 0  # function should fail if file is empty

    def update_versioned(
        self,
        key: str,
        expected: CacheVersion,
        value: _t.Any,
        timeout: int | dt.timedelta | None = None,
    ) -> bool:
        """Replace ``key`` with ``value`` only if ``expected`` is still
        current.

        ``expected`` is a :class:`CacheVersion` returned by
        :meth:`get_versioned`. The replacement is conditional on the file
        still being the exact version that was read: if the file was
        overwritten, deleted, expired, or recreated as a new generation
        since then, the update is refused and returns ``False`` without
        writing anything.

        With ``timeout=None`` a committed update keeps the expiration of
        ``expected``, so a counter update cannot extend the window it belongs
        to. An explicit timeout establishes the expiration for the new version
        while the expected version is still current. A refused update never
        creates a new entry or changes any existing one.

        This is an optional, explicit entry point for lost-update
        protection. Regular :meth:`get`/:meth:`set` keep their existing
        behavior and serialization support.

        The replacement is refused when the entry expired, because an expired
        entry has ended its generation even if its bytes are still present and
        a later :meth:`set` recreates the key as a new generation. An older
        version token can therefore never revive a finished count.

        .. versionadded:: 0.18.0

        :param key: the key to update.
        :param expected: the version returned with the value being updated.
        :param value: the new value to store, using the same serializer as
            :meth:`set`.
        :param timeout: the timeout for the replacement. ``None`` keeps the
            expiration of ``expected``, so a counter update cannot extend the
            window it belongs to. An explicit timeout is normalized from the
            current clock; ``0`` means the entry never expires.
        :returns: ``True`` if the replacement was committed, ``False`` if
            the expected version is no longer current or the write failed.
            A refusal writes nothing: no new entry appears and the existing
            entry keeps its value and expiration.
        """
        filename = self._get_filename(key)

        # Prune before measuring the entry so maintenance writes cannot
        # invalidate the version between the check and our own write.
        self._prune()

        if timeout is None:
            # A versioned update modifies the counter of the current window;
            # it must not extend the window just because it succeeds.
            expires_at = expected.expires_at
        else:
            expires_at = self._normalize_timeout(timeout)

        try:
            fd, tmp = tempfile.mkstemp(
                suffix=self._fs_transaction_suffix, dir=self._path
            )
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
            return False

        counted_before = os.path.isfile(filename)
        committed = False
        try:
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(struct.pack("I", expires_at))
                    self.serializer.dump(value, f)
                    size = f.tell()
            except BaseException:
                self._discard(tmp)
                raise

            with self._cache_lock():
                if not self._version_is_current(filename, expected):
                    return False

                # Set the mode on the unpublished temporary file so a
                # successful replace is the only visible effect. If the
                # replacement does not happen, the old file remains intact.
                self._run_safely(os.chmod, tmp, self._mode)
                self._run_safely(os.replace, tmp, filename)
                if os.path.exists(tmp):
                    # ``_run_safely`` may return None without performing the
                    # replacement after exhausting its retries.
                    return False
                # Reflect a replacement in the file count, consistent with
                # ``set``. An existing entry stays counted; a recreated
                # generation after expiration becomes a new entry.
                if not counted_before and self._threshold != 0:
                    self._update_count(delta=1)
                committed = True
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
            return False
        finally:
            if not committed:
                self._discard(tmp)

        return size > 0

    def delete(self, key: str, mgmt_element: bool = False) -> bool:
        try:
            os.remove(self._get_filename(key))
        except FileNotFoundError:  # if file doesn't exist we consider it deleted
            return True
        except OSError:
            logging.warning("Exception raised while handling cache file", exc_info=True)
            return False
        else:
            # Management elements should not count towards threshold
            if not mgmt_element:
                self._update_count(delta=-1)
            return True

    def has(self, key: str) -> bool:
        filename = self._get_filename(key)
        try:
            with self._safe_stream_open(filename, "rb") as f:
                pickle_time = struct.unpack("I", f.read(4))[0]
                if pickle_time == 0 or pickle_time >= self._now():
                    return True
                else:
                    return False
        except FileNotFoundError:  # if there is no file there is no key
            return False
        except (OSError, EOFError, struct.error):
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
            return False

    def _run_safely(
        self, fn: _t.Callable[..., _t.Any], *args: _t.Any, **kwargs: _t.Any
    ) -> _t.Any:
        """On some filesystems (e.g. SMB/CIFS on Linux, NTFS on Windows)
        os.replace, os.chmod and open can yield PermissionError when executed
        by two different processes concurrently. Retries with exponential
        backoff on all platforms."""
        output = None
        wait_step = 0.001
        max_sleep_time = 10.0
        total_sleep_time = 0.0

        while total_sleep_time < max_sleep_time:
            try:
                output = fn(*args, **kwargs)
            except PermissionError:
                sleep(wait_step)
                total_sleep_time += wait_step
                wait_step *= 2
            else:
                break

        return output

    @contextmanager
    def _safe_stream_open(
        self, path: str, mode: str
    ) -> _t.Generator[_t.Any, None, None]:
        fs = self._run_safely(open, path, mode)
        if fs is None:
            raise OSError
        try:
            yield fs
        finally:
            fs.close()
