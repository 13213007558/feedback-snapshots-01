import datetime as dt
import errno
import hashlib
import io
import logging
import os
import platform
import stat
import struct
import tempfile
import typing as _t
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from time import sleep
from time import time

from cachelib.base import BaseCache
from cachelib.serializers import FileSystemSerializer

#: Categories reported by :meth:`FileSystemCache.get_many_with_evidence`.
#: A readable entry whose value is not ``None``.
READ_VALUE = "value"
#: A readable entry whose stored value is ``None``.
READ_NULL = "null"
#: The stored expiration was in the past when the file header was checked.
READ_EXPIRED = "expired"
#: No file exists for the key.
READ_MISSING = "missing"
#: The file could not be opened, or its header could not be read.
READ_UNREADABLE = "unreadable"
#: The file header was valid but the payload could not be deserialized.
READ_DESERIALIZE_ERROR = "deserialize_error"

READ_CATEGORIES = frozenset(
    {
        READ_VALUE,
        READ_NULL,
        READ_EXPIRED,
        READ_MISSING,
        READ_UNREADABLE,
        READ_DESERIALIZE_ERROR,
    }
)


@dataclass(frozen=True)
class ReadEvidence:
    """What one position of an evidence-mode batch read actually observed.

    The record is built from the open file descriptor that was used for
    the read.  Its version clues are ``fstat`` metadata from that
    descriptor, so a concurrent atomic replacement of the path cannot
    change them.

    ``key`` is the requested key kept for internal correlation.  Use
    :meth:`ticket` for the value-free, shareable view.
    """

    position: int
    key: str
    category: str
    checked_at: float
    expires_at: int | None = None
    version: str | None = None
    size: int | None = None
    mtime_ns: int | None = None
    error_type: str | None = None

    @property
    def status(self) -> str:
        """Alias for :attr:`category`."""
        return self.category

    @property
    def classification(self) -> str:
        """Alias for :attr:`category`."""
        return self.category

    @property
    def is_hit(self) -> bool:
        """Whether a usable value (including an actual ``None``) was read."""
        return self.category in (READ_VALUE, READ_NULL)

    @property
    def key_tag(self) -> str:
        """Stable marker for the key, suitable for a public ticket."""
        return _key_tag(self.key)

    def as_dict(self) -> dict[str, _t.Any]:
        """Return all fields of this record, including the key.

        This is the internal view. Use :meth:`ticket` for the shareable
        projection.
        """
        return {
            "position": self.position,
            "key": self.key,
            "category": self.category,
            "checked_at": self.checked_at,
            "version": self.version,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "expires_at": self.expires_at,
            "error_type": self.error_type,
        }

    def __getitem__(self, name: str) -> _t.Any:
        try:
            return self.as_dict()[name]
        except KeyError:
            raise KeyError(name) from None

    def get(self, name: str, default: _t.Any = None) -> _t.Any:
        return self.as_dict().get(name, default)

    def ticket(self) -> dict[str, _t.Any]:
        """Return the value-free fields that may be shared in a ticket.

        Only the request position, a reconcilable key marker, the
        classification, and version clues are included.  The key itself
        and the stored value never appear.
        """
        return {
            "position": self.position,
            "key": self.key_tag,
            "category": self.category,
            "checked_at": self.checked_at,
            "version": self.version,
            "size": self.size,
            "mtime_ns": self.mtime_ns,
            "expires_at": self.expires_at,
        }


class BatchReadResult(list[_t.Any]):
    """A list-compatible result of an evidence-mode batch read.

    Iteration, indexing, length, key order, and equality behave exactly
    like the legacy :meth:`FileSystemCache.get_many` list.  The aligned
    :attr:`evidence` records and the value-free :meth:`ticket` view are
    additional attributes.
    """

    def __init__(
        self,
        keys: _t.Iterable[str],
        values: _t.Iterable[_t.Any],
        evidence: _t.Iterable[ReadEvidence],
    ) -> None:
        super().__init__(values)
        self.keys = tuple(keys)
        self.evidence = list(evidence)

    @property
    def values(self) -> list[_t.Any]:
        """The legacy return value, in the requested key order."""
        return self

    @property
    def entries(self) -> list[ReadEvidence]:
        """Alias for :attr:`evidence`."""
        return self.evidence

    @property
    def records(self) -> list[ReadEvidence]:
        """Alias for :attr:`evidence`."""
        return self.evidence

    @property
    def categories(self) -> list[str]:
        """One category per requested position, in request order."""
        return [item.category for item in self.evidence]

    @property
    def reasons(self) -> list[str]:
        """Alias for :attr:`categories`."""
        return self.categories

    def ticket(self) -> list[dict[str, _t.Any]]:
        """Return one value-free ticket row per requested position."""
        return [item.ticket() for item in self.evidence]

    def to_ticket(self) -> list[dict[str, _t.Any]]:
        """Alias for :meth:`ticket`."""
        return self.ticket()

    def public_ticket(self) -> list[dict[str, _t.Any]]:
        """Alias for :meth:`ticket`."""
        return self.ticket()

    def evidence_for(self, key: str) -> ReadEvidence | None:
        """Return the evidence for ``key`` in this batch, if requested."""
        try:
            index = self.keys.index(key)
        except ValueError:
            return None
        return self.evidence[index]

    def __repr__(self) -> str:
        return f"{type(self).__name__}({list.__repr__(self)})"


def _key_tag(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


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
    :param time_func: Optional callable returning the current POSIX
        timestamp. It lets callers supply a controlled clock for
        expiration checks. The default uses :func:`time.time`.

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

    def _now(self) -> float:
        if self._time_func is None:
            return time()
        return float(self._time_func())

    def _after_header_read(self, key: str, position: int) -> None:
        """Extension point between the header and payload reads.

        It is a no-op by default.  Subclasses may override it to
        interleave a writer while the descriptor is open.
        """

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
        filename = self._get_filename(key)
        try:
            with self._safe_stream_open(filename, "rb") as f:
                pickle_time = struct.unpack("I", f.read(4))[0]
                if pickle_time == 0 or pickle_time >= self._now():
                    return self.serializer.load(f)
        except FileNotFoundError:
            pass
        except (OSError, EOFError, struct.error):
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
        return None

    def _stat_version(self, st: os.stat_result) -> tuple[str, int, int]:
        file_id = f"{st.st_dev}:{st.st_ino}"
        version = hashlib.sha256(
            f"{file_id}:{st.st_size}:{st.st_mtime_ns}".encode("ascii")
        ).hexdigest()[:16]
        return version, st.st_size, st.st_mtime_ns

    def _read_evidence(
        self, key: str, position: int, filename: str
    ) -> tuple[_t.Any, ReadEvidence]:
        """Read one key and describe the exact version that was read.

        A single open descriptor is the source of both the returned value
        and the evidence.  Version clues come from ``fstat`` on that
        descriptor, so a concurrent atomic replacement of the path cannot
        change the record.  The version is a digest of file identity and
        metadata only; it never includes payload bytes, so a ticket can be
        shared without becoming a probe for the stored value.
        """
        checked_at = self._now()
        version: str | None = None
        size: int | None = None
        mtime_ns: int | None = None
        expires_clue: int | None = None
        try:
            with self._safe_stream_open(filename, "rb") as f:
                st = os.fstat(f.fileno())
                version, size, mtime_ns = self._stat_version(st)
                header = f.read(4)
                if len(header) != 4:
                    raise EOFError("cache file header is truncated")
                expires_at = struct.unpack("I", header)[0]
                expires_clue = expires_at or None
                if expires_at != 0 and expires_at < checked_at:
                    return None, ReadEvidence(
                        position=position,
                        key=key,
                        category=READ_EXPIRED,
                        checked_at=checked_at,
                        expires_at=expires_clue,
                        version=version,
                        size=size,
                        mtime_ns=mtime_ns,
                    )
                self._after_header_read(key, position)
                payload = f.read()
                value, error = self.serializer.load_with_status(io.BytesIO(payload))
                if error is not None:
                    category = READ_DESERIALIZE_ERROR
                elif value is None:
                    category = READ_NULL
                else:
                    category = READ_VALUE
                return value, ReadEvidence(
                    position=position,
                    key=key,
                    category=category,
                    checked_at=checked_at,
                    expires_at=expires_clue,
                    version=version,
                    size=size,
                    mtime_ns=mtime_ns,
                    error_type=type(error).__name__ if error is not None else None,
                )
        except FileNotFoundError:
            return None, ReadEvidence(
                position=position,
                key=key,
                category=READ_MISSING,
                checked_at=checked_at,
            )
        except (OSError, EOFError, struct.error) as e:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
            return None, ReadEvidence(
                position=position,
                key=key,
                category=READ_UNREADABLE,
                checked_at=checked_at,
                expires_at=expires_clue,
                version=version,
                size=size,
                mtime_ns=mtime_ns,
                error_type=type(e).__name__,
            )

    def _get_many_records(
        self, keys: _t.Sequence[str]
    ) -> tuple[list[_t.Any], list[ReadEvidence]]:
        values = []
        evidence = []
        for position, key in enumerate(keys):
            value, record = self._read_evidence(key, position, self._get_filename(key))
            values.append(value)
            evidence.append(record)
        return values, evidence

    def _legacy_get_many(self, keys: _t.Sequence[str]) -> list[_t.Any]:
        return [self.get(key) for key in keys]

    def get_many_with_evidence(self, *keys: str) -> BatchReadResult:
        """Read multiple keys and report why each position returned a value.

        The returned object is a :class:`list` of the same values, in the
        same order, as :meth:`get_many`.  Its ``evidence`` attribute holds
        one :class:`ReadEvidence` per requested position, and ``ticket()``
        projects those records without keys or business values.

        Unlike :meth:`get`, evidence-mode reads do not mutate the cache
        and only consult the descriptor that was actually read.

        :param keys: The keys to read, as positional arguments.
        """
        values, evidence = self._get_many_records(keys)
        return BatchReadResult(keys, values, evidence)

    def get_many(
        self, *keys: str, with_evidence: bool = False
    ) -> list[_t.Any] | BatchReadResult:
        """Return a list of values for ``keys``, in the same order.

        By default this is the unchanged legacy batch read.  Passing
        ``with_evidence=True`` returns a :class:`BatchReadResult`, which
        still compares and iterates as the legacy list, and carries the
        per-position evidence from :meth:`get_many_with_evidence`.
        """
        if not with_evidence:
            return self._legacy_get_many(keys)
        return self.get_many_with_evidence(*keys)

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
