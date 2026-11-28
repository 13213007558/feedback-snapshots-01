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


class ReadStatus:
    """Classification of a single key in a forensic batch read.

    The values are stable public strings suitable for ticket reports; they
    never contain cache keys or serialized business data.
    """

    #: the key was absent at inspection time
    missing = "missing"
    #: the inspected file version was already expired
    expired = "expired"
    #: the cache file existed but could not be opened or parsed
    unreadable = "unreadable"
    #: the payload of the inspected file version could not be deserialized
    deserialize_failed = "deserialize_failed"
    #: the file was readable and yielded a genuine value (including ``None``)
    ok = "ok"


class FileVersion(_t.NamedTuple):
    """Identity clues of the exact file version that was inspected.

    Every field is taken from ``os.fstat`` on the open file descriptor, so
    the clues describe the bytes actually read rather than whatever a later
    lookup through the path might find after an atomic replacement.
    """

    device: int
    inode: int
    size: int
    mtime_ns: int


class KeyReadEvidence(_t.NamedTuple):
    """Reconcilable, data-free forensic record for one requested key.

    Records stay aligned with the request position: the evidence list
    returned by a forensic batch read follows the requested key order.

    :param key_marker: hash of the key, matching the cache file name, so
        tickets can be reconciled without exposing the key itself.
    :param status: one of the :class:`ReadStatus` values.
    :param observed_at: value of the cache clock when the key was inspected.
    :param expires_at: expiration timestamp stored in the inspected file
        header, or ``None`` when the header could not be read. A value of
        ``0`` means the entry never expires.
    :param version: identity of the inspected file version, or ``None`` when
        the file could not be opened.
    :param error_type: exception class name for a deserialization failure.
    """

    key_marker: str
    status: str
    observed_at: int
    expires_at: int | None
    version: FileVersion | None
    error_type: str | None


class BatchReadReport(_t.NamedTuple):
    """Result of a forensic batch read.

    :param values: the same list :meth:`FileSystemCache.get_many` would
        return, in the requested key order.
    :param evidence: one :class:`KeyReadEvidence` per requested key, in the
        same order.
    """

    values: list[_t.Any]
    evidence: list[KeyReadEvidence]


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
        fractional seconds, mirroring :func:`time.time`. It drives every
        expiration check and is injectable mainly for deterministic tests.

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
        time_func: _t.Callable[[], float] = time,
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
        return self._time_func()

    def _after_header_read(self, key: str, filename: str) -> None:
        """Hook invoked after the four-byte expiration header of ``key`` has
        been read but before it is evaluated.

        The default implementation is a no-op. Tests override it to model
        another process atomically replacing the file mid-read; the open
        descriptor still points at the version whose header was inspected.
        """

    def _key_marker(self, key: str) -> str:
        """Non-reversible key identifier matching the cache file name."""
        return self._get_filename(key).split(os.sep)[-1]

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
            now = self._now()
            self._remove_expired(now)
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
        value, _evidence = self._read_key(key)
        return value

    def get_many(  # type: ignore[override]
        self, *keys: str, evidence: bool = False
    ) -> list[_t.Any] | BatchReadReport:
        """Returns a list of values for the given keys, keeping the legacy
        return value and key order.

        :param keys: the keys to read, in the order used for the result list.
        :param evidence: when True, return a BatchReadReport whose evidence
            entry for each request position explains why the value is present
            or None. The evidence is derived from the exact file version
            inspected for that key; a file replaced concurrently cannot be
            re-fetched through its path to fill in missing clues. No key text
            or serialized payload is included.
        """
        results = [self._read_key(key) for key in keys]
        values = [value for value, _item in results]
        if not evidence:
            return values
        return BatchReadReport(
            values=values,
            evidence=[item for _value, item in results],
        )

    def _read_key(self, key: str) -> tuple[_t.Any, KeyReadEvidence]:
        """Read one key and classify the result from the inspected file
        version. The returned evidence never contains the key itself or any
        business payload."""
        filename = self._get_filename(key)
        key_marker = self._key_marker(key)
        try:
            with self._safe_stream_open(filename, "rb") as f:
                stat_result = os.fstat(f.fileno())
                version = FileVersion(
                    device=stat_result.st_dev,
                    inode=stat_result.st_ino,
                    size=stat_result.st_size,
                    mtime_ns=stat_result.st_mtime_ns,
                )
                header = f.read(4)
                pickle_time = struct.unpack("I", header)[0]
                self._after_header_read(key, filename)
                now = int(self._now())
                if pickle_time != 0 and pickle_time < now:
                    return None, KeyReadEvidence(
                        key_marker=key_marker,
                        status=ReadStatus.expired,
                        observed_at=now,
                        expires_at=pickle_time,
                        version=version,
                        error_type=None,
                    )
                load_checked = getattr(self.serializer, "load_checked", None)
                if load_checked is None:
                    # Serializers predating the forensic API only expose
                    # load(), which turns failures into None; keep their
                    # legacy behavior and report successful reads as ok.
                    value = self.serializer.load(f)
                    load_error = None
                else:
                    value, load_error = load_checked(f)
                if load_error is not None:
                    return None, KeyReadEvidence(
                        key_marker=key_marker,
                        status=ReadStatus.deserialize_failed,
                        observed_at=now,
                        expires_at=pickle_time,
                        version=version,
                        error_type=type(load_error).__name__,
                    )
                return value, KeyReadEvidence(
                    key_marker=key_marker,
                    status=ReadStatus.ok,
                    observed_at=now,
                    expires_at=pickle_time,
                    version=version,
                    error_type=None,
                )
        except FileNotFoundError:
            status = ReadStatus.missing
            version = None
            expires_at = None
            error_type = None
        except (OSError, EOFError, struct.error):
            status = ReadStatus.unreadable
            version = None
            expires_at = None
            error_type = None
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
        return None, KeyReadEvidence(
            key_marker=key_marker,
            status=status,
            observed_at=int(self._now()),
            expires_at=expires_at,
            version=version,
            error_type=error_type,
        )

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
