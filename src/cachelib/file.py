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
from dataclasses import dataclass
from pathlib import Path
from time import sleep
from time import time

from cachelib.base import BaseCache
from cachelib.serializers import FileSystemSerializer

#: Trailer appended to every record written by this version. Older readers
#: ignore it naturally: pickles stop at the end of the pickled object.
_RECORD_MAGIC = b"CBLFS01\x00"
_RECORD_VERSION = 1
_RECORD_KIND_DATA = 0
_RECORD_KIND_MGMT = 1
_RECORD_STRUCT = struct.Struct(">8sBB16s16s")
_RECORD_SIZE = _RECORD_STRUCT.size


class _PayloadReader:
    """A read-only view of the record payload, excluding the trailer."""

    def __init__(self, stream: _t.BinaryIO, limit: int):
        self._stream = stream
        self._left = limit

    def read(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = self._left
        else:
            size = min(size, self._left)
        data = self._stream.read(size)
        self._left -= len(data)
        return data

    def readline(self, size: int | None = -1) -> bytes:
        if size is None or size < 0:
            size = self._left
        else:
            size = min(size, self._left)
        data = self._stream.readline(size)
        self._left -= len(data)
        return data

    def readinto(self, buffer: _t.Any) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def __getattr__(self, name: str) -> _t.Any:
        return getattr(self._stream, name)


@dataclass(frozen=True)
class _RecordMeta:
    kind: int
    owner: str
    generation: str
    payload_size: int


@dataclass(frozen=True)
class _ScannedRecord:
    path: str
    expires: int
    size: int
    meta: _RecordMeta


@dataclass(frozen=True)
class CleanupEntry:
    """A record selected by a cleanup plan.

    ``generation`` identifies the exact version that was scanned. It is
    checked again immediately before removal so a concurrently renewed
    value is left alone.
    """

    path: str
    reason: str
    kind: int
    expires: int
    generation: str
    size: int


@dataclass(frozen=True)
class CleanupPlan:
    """A reviewable list of records selected for removal."""

    reason: str
    created_at: float
    entries: tuple[CleanupEntry, ...]
    owned_data_count: int

    def __bool__(self) -> bool:
        return bool(self.entries)

    def __len__(self) -> int:
        return len(self.entries)

    def as_dict(self) -> dict[str, _t.Any]:
        return {
            "reason": self.reason,
            "created_at": self.created_at,
            "planned": len(self.entries),
            "owned_data_count": self.owned_data_count,
            "entries": [
                {
                    "path": os.path.basename(entry.path),
                    "reason": entry.reason,
                    "kind": "data" if entry.kind == _RECORD_KIND_DATA else "mgmt",
                    "expires": entry.expires,
                    "generation": entry.generation,
                    "size": entry.size,
                }
                for entry in self.entries
            ],
        }


@dataclass(frozen=True)
class CleanupReport:
    """What a plan actually did, including the count reconciliation."""

    plan: CleanupPlan
    deleted: tuple[CleanupEntry, ...]
    skipped: tuple[tuple[CleanupEntry, str], ...]
    failed: tuple[tuple[CleanupEntry, str], ...]
    not_attempted: tuple[CleanupEntry, ...]
    count_before: int
    count_after: int

    @property
    def ok(self) -> bool:
        return not self.failed

    def __bool__(self) -> bool:
        return self.ok

    def as_dict(self) -> dict[str, _t.Any]:
        return {
            "reason": self.plan.reason,
            "planned": len(self.plan.entries),
            "deleted": len(self.deleted),
            "skipped": [
                {"path": os.path.basename(entry.path), "reason": reason}
                for entry, reason in self.skipped
            ],
            "failed": [
                {"path": os.path.basename(entry.path), "reason": reason}
                for entry, reason in self.failed
            ],
            "not_attempted": len(self.not_attempted),
            "count_before": self.count_before,
            "count_after": self.count_after,
            "accounted": len(self.plan.entries)
            == len(self.deleted)
            + len(self.skipped)
            + len(self.failed)
            + len(self.not_attempted),
        }


class FileSystemCache(BaseCache):
    """A cache that stores the items on the file system.

    Records written by this version carry an ownership trailer, so multiple
    writers with different ``hash_method`` values may share a directory
    during a migration. Cleanup and pruning only remove records whose
    filename namespace and trailer owner match, and every deletion re-checks
    the record generation so a value renewed by another legitimate call
    survives. Files that were not written by this cache, such as imported
    files, are never counted or removed.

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

    .. versionchanged:: 0.18.0
        Added ownership tracking. Cleanup, pruning and file counting now
        ignore records owned by another writer and files that were not
        written by this cache.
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
    ):
        BaseCache.__init__(
            self, default_timeout, ignore_delete_many_errors=ignore_delete_many_errors
        )
        self._path = cache_dir
        self._threshold = threshold
        self._hash_method = hash_method
        probe = hash_method(b"").digest()
        #: Hex length of filenames produced by ``hash_method``.
        self._digest_size = len(probe.hex())
        #: Stable identity of this hashing namespace, stored in each record.
        self._owner = hashlib.sha256(probe).digest()[:16]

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
            self._update_count(value=self._owned_count())

    def _get_compatible_platform_mode(self) -> int:
        mode = 0o600  # nix systems
        if platform.system() == "Windows":
            mode = stat.S_IWRITE
        return mode

    @property
    def owner(self) -> str:
        """The identity used to decide which records this writer owns."""
        return self._owner.hex()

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
            normalized_timeout = int(time()) + normalized_timeout
        return int(normalized_timeout)

    def _scan(
        self, name: str, *, owned_only: bool, check_name: bool = True
    ) -> _ScannedRecord | None:
        """Validate one directory entry without trusting its name.

        A record is only recognised when its filename matches this cache's
        digest namespace, it is a regular file, and its trailer carries
        valid metadata. With ``owned_only`` the trailer owner must also match
        this writer. Legacy files without a trailer, imported files and the
        other writer's records all return ``None``.
        """
        if check_name:
            stem, suffix = os.path.splitext(name)
            if suffix or len(stem) != self._digest_size:
                return None
        path = os.path.join(self._path, name)
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode):
                return None
            with self._safe_stream_open(path, "rb") as f:
                header = f.read(4)
                if len(header) != 4:
                    logging.warning(
                        "Exception raised while handling cache file '%s'", path
                    )
                    return None
                expires = struct.unpack("I", header)[0]
                if info.st_size < 4 + _RECORD_SIZE:
                    return None
                f.seek(info.st_size - _RECORD_SIZE)
                trailer = f.read(_RECORD_SIZE)
        except FileNotFoundError:
            return None
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'", path, exc_info=True
            )
            return None

        magic, version, kind, owner, generation = _RECORD_STRUCT.unpack(trailer)
        if (
            magic != _RECORD_MAGIC
            or version != _RECORD_VERSION
            or kind not in (_RECORD_KIND_DATA, _RECORD_KIND_MGMT)
        ):
            # Legacy or foreign file: readable, but not owned.
            return None
        if owned_only and owner != self._owner:
            return None
        meta = _RecordMeta(
            kind=kind,
            owner=owner.hex(),
            generation=generation.hex(),
            payload_size=info.st_size - 4 - _RECORD_SIZE,
        )
        return _ScannedRecord(path=path, expires=expires, size=info.st_size, meta=meta)

    def _iter_owned(self) -> _t.Generator[_ScannedRecord, None, None]:
        """Yield only records this writer can prove it owns."""
        counter = os.path.basename(self._get_filename(self._fs_count_file))
        try:
            names = os.listdir(self._path)
        except FileNotFoundError:
            return
        for name in sorted(names):
            if name == counter or name.endswith(self._fs_transaction_suffix):
                continue
            record = self._scan(name, owned_only=True)
            if record is not None:
                yield record

    def _owned_count(self) -> int:
        return sum(
            1 for record in self._iter_owned() if record.meta.kind == _RECORD_KIND_DATA
        )

    def _list_dir(self) -> _t.Generator[str, None, None]:
        """Return the filenames owned by this writer.

        Another writer's records, legacy files without ownership metadata,
        imported files, the maintenance counter and temporary transaction
        files are all excluded.
        """
        return (record.path for record in self._iter_owned())

    def _over_threshold(self) -> bool:
        return self._threshold != 0 and self._file_count > self._threshold

    def plan_cleanup(
        self, reason: str = "clear", *, now: float | None = None
    ) -> CleanupPlan:
        """Build a cleanup plan without deleting anything.

        ``reason="clear"`` selects every record this writer owns, including
        its management records. ``reason="expired"`` selects owned records
        whose timeout has passed as of ``now``. Another writer's records,
        legacy files without an ownership trailer and free-standing files
        are never selected.
        """
        if reason not in ("clear", "expired"):
            raise ValueError(f"unknown cleanup reason {reason!r}")
        now = time() if now is None else now
        records = list(self._iter_owned())
        entries = []
        for record in records:
            if reason == "expired" and (record.expires == 0 or record.expires >= now):
                continue
            entries.append(
                CleanupEntry(
                    path=record.path,
                    reason=reason,
                    kind=record.meta.kind,
                    expires=record.expires,
                    generation=record.meta.generation,
                    size=record.size,
                )
            )
        entries.sort(
            key=lambda entry: (
                entry.kind != _RECORD_KIND_DATA,
                entry.expires,
                entry.path,
            )
        )
        return CleanupPlan(
            reason=reason,
            created_at=now,
            entries=tuple(entries),
            owned_data_count=sum(
                1 for record in records if record.meta.kind == _RECORD_KIND_DATA
            ),
        )

    def _delete_entry(self, entry: CleanupEntry) -> tuple[str, str]:
        """Compare-and-delete one planned record.

        The file is renamed aside atomically, then its trailer is re-read.
        Only a record whose generation and size still match the plan is
        unlinked. Anything else is moved back without overwriting a newer
        value, so a concurrent renewal survives.
        """
        name = os.path.basename(entry.path)
        if self._scan(name, owned_only=True) is None:
            return "skipped", "no longer owned"
        try:
            fd, aside = tempfile.mkstemp(
                suffix=self._fs_transaction_suffix, dir=self._path
            )
            os.close(fd)
            os.unlink(aside)
            os.rename(entry.path, aside)
        except FileNotFoundError:
            return "skipped", "already gone"
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                entry.path,
                exc_info=True,
            )
            return "failed", "remove failed"
        record = self._scan(os.path.basename(aside), owned_only=True, check_name=False)
        if (
            record is None
            or record.meta.generation != entry.generation
            or record.size != entry.size
        ):
            try:
                self._restore_aside(aside, entry.path)
            except OSError:
                logging.warning(
                    "Exception raised while restoring cache file '%s'",
                    entry.path,
                    exc_info=True,
                )
                return "failed", "restore failed"
            return "skipped", "renewed since plan"
        try:
            os.unlink(aside)
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                entry.path,
                exc_info=True,
            )
            try:
                self._restore_aside(aside, entry.path)
            except OSError:
                pass
            return "failed", "remove failed"
        return "deleted", ""

    def apply_cleanup(self, plan: CleanupPlan) -> CleanupReport:
        """Delete the planned records whose generation is still current.

        Each record is re-validated and removed by :meth:`_delete_entry`.
        A value renewed after the plan was made is skipped, so a legitimate
        concurrent call is never lost.
        """
        count_before = self._file_count
        deleted: list[CleanupEntry] = []
        skipped: list[tuple[CleanupEntry, str]] = []
        failed: list[tuple[CleanupEntry, str]] = []
        not_attempted: list[CleanupEntry] = []
        remaining = iter(plan.entries)
        for entry in remaining:
            status, reason = self._delete_entry(entry)
            if status == "deleted":
                deleted.append(entry)
            elif status == "skipped":
                skipped.append((entry, reason))
            else:
                failed.append((entry, reason))
                not_attempted.extend(remaining)
                break

        if self._threshold != 0 and deleted:
            self._update_count(value=self._owned_count())
        return CleanupReport(
            plan=plan,
            deleted=tuple(deleted),
            skipped=tuple(skipped),
            failed=tuple(failed),
            not_attempted=tuple(not_attempted),
            count_before=count_before,
            count_after=self._file_count,
        )

    def _restore_aside(self, aside: str, target: str) -> None:
        """Put a record back without overwriting a newer value at target."""
        if os.path.lexists(target):
            os.unlink(aside)
            return
        try:
            os.link(aside, target)
        except FileExistsError:
            os.unlink(aside)
        except OSError:
            if os.path.lexists(target):
                os.unlink(aside)
            else:
                os.rename(aside, target)
        else:
            os.unlink(aside)

    def _evict_oldest(self) -> bool:
        """Remove owned data records, oldest first, until under threshold.

        The plan is built once; each candidate is still re-checked before
        removal. Foreign records and free-standing files are never touched,
        even when that means staying over the threshold.
        """
        if not self._over_threshold():
            return True
        plan = self.plan_cleanup("clear")
        for entry in plan.entries:
            if not self._over_threshold():
                return True
            if entry.kind != _RECORD_KIND_DATA:
                continue
            status, _ = self._delete_entry(entry)
            if status == "failed":
                return False
            if status == "deleted" and self._threshold != 0:
                self._update_count(delta=-1)
        return True

    def _prune(self) -> None:
        if self._threshold == 0:
            return
        # Expired records are removed once the directory reaches the
        # threshold; eviction of live records only starts above it.
        if self._file_count >= self._threshold:
            self._remove_expired(time())
        if self._over_threshold():
            self._evict_oldest()

    def _remove_expired(self, now: float) -> None:
        self.apply_cleanup(self.plan_cleanup("expired", now=now))

    def clear(self) -> bool:
        """Remove records owned by this writer.

        Another writer sharing the directory, imported files that were not
        written by :class:`FileSystemCache`, and the other writer's
        maintenance counter are left untouched.
        """
        return self.apply_cleanup(self.plan_cleanup("clear")).ok

    def _get_filename(self, key: str | _t.Any) -> str:
        if isinstance(key, str):
            bkey = key.encode("utf-8")  # XXX unicode review
            bkey_hash = self._hash_method(bkey).hexdigest()
        else:
            raise TypeError(f"Key must be a string, received type {type(key)}")
        return os.path.join(self._path, bkey_hash)

    @contextmanager
    def _open_record(
        self, filename: str
    ) -> _t.Generator[tuple[int, _t.Any, _RecordMeta | None], None, None]:
        """Open a record, yielding its expiry, payload stream and trailer.

        The payload stream is bounded so serializers that read to EOF (for
        example the JSON one) cannot consume the ownership trailer.
        """
        fs = self._run_safely(open, filename, "rb")
        if fs is None:
            raise OSError
        try:
            header = fs.read(4)
            if len(header) != 4:
                raise EOFError
            expires = struct.unpack("I", header)[0]
            size = os.fstat(fs.fileno()).st_size
            body_size = size - 4
            meta = None
            if body_size >= _RECORD_SIZE:
                fs.seek(size - _RECORD_SIZE)
                trailer = fs.read(_RECORD_SIZE)
                magic, version, kind, owner, generation = _RECORD_STRUCT.unpack(trailer)
                if (
                    magic == _RECORD_MAGIC
                    and version == _RECORD_VERSION
                    and kind in (_RECORD_KIND_DATA, _RECORD_KIND_MGMT)
                ):
                    meta = _RecordMeta(
                        kind=kind,
                        owner=owner.hex(),
                        generation=generation.hex(),
                        payload_size=body_size - _RECORD_SIZE,
                    )
                    body_size -= _RECORD_SIZE
            fs.seek(4)
            yield expires, _PayloadReader(fs, body_size), meta
        finally:
            fs.close()

    def get(self, key: str) -> _t.Any:
        filename = self._get_filename(key)
        try:
            with self._open_record(filename) as (expires, payload, _):
                if expires == 0 or expires >= time():
                    return self.serializer.load(payload)
        except FileNotFoundError:
            pass
        except (OSError, EOFError, struct.error):
            logging.warning(
                "Exception raised while handling cache file '%s'",
                filename,
                exc_info=True,
            )
        return None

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
        previous = self._scan(os.path.basename(filename), owned_only=False)
        previous_owned = (
            previous is not None and previous.meta.owner == self._owner.hex()
        )
        kind = _RECORD_KIND_MGMT if mgmt_element else _RECORD_KIND_DATA

        try:
            fd, tmp = tempfile.mkstemp(
                suffix=self._fs_transaction_suffix, dir=self._path
            )
            with os.fdopen(fd, "wb") as f:
                f.write(struct.pack("I", normalized_timeout))
                self.serializer.dump(value, f)
                f.write(
                    _RECORD_STRUCT.pack(
                        _RECORD_MAGIC,
                        _RECORD_VERSION,
                        kind,
                        self._owner,
                        os.urandom(16),
                    )
                )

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
            # Management elements and foreign files must not be counted.
            if kind == _RECORD_KIND_DATA:
                if not previous_owned:
                    self._update_count(delta=1)
            elif (
                previous_owned
                and previous is not None
                and previous.meta.kind == _RECORD_KIND_DATA
            ):
                self._update_count(delta=-1)
            return fsize > 0  # function should fail if file is empty

    def delete(self, key: str, mgmt_element: bool = False) -> bool:
        filename = self._get_filename(key)
        was_owned_data = (
            not mgmt_element
            and (record := self._scan(os.path.basename(filename), owned_only=True))
            is not None
            and record.meta.kind == _RECORD_KIND_DATA
        )
        try:
            os.remove(filename)
        except FileNotFoundError:  # if file doesn't exist we consider it deleted
            return True
        except OSError:
            logging.warning("Exception raised while handling cache file", exc_info=True)
            return False
        else:
            if was_owned_data:
                self._update_count(delta=-1)
            return True

    def has(self, key: str) -> bool:
        filename = self._get_filename(key)
        try:
            with self._open_record(filename) as (expires, _, _):
                return expires == 0 or expires >= time()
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
