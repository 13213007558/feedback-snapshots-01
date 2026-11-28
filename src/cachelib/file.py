import datetime as dt
import errno
import hashlib
import io
import json
import logging
import os
import pickle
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
from cachelib.serializers import BaseSerializer
from cachelib.serializers import FileSystemSerializer
from cachelib.serializers import JSONSerializer

#: Sentinel key that marks an on-disk record as the approved JSON format.
JSON_MARKER = "__wz_json__"
#: Byte form of :data:`JSON_MARKER` for scanning raw record bytes.
JSON_MARKER_BYTES = JSON_MARKER.encode("utf-8")
#: Current JSON envelope format version.
JSON_FORMAT_VERSION = 1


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
    """

    #: used for temporary files by the FileSystemCache
    _fs_transaction_suffix = ".__wz_cache"
    #: keep amount of files in a cache element
    _fs_count_file = "__wz_cache_count"

    serializer: BaseSerializer = FileSystemSerializer()

    def __init__(
        self,
        cache_dir: str,
        threshold: int = 500,
        default_timeout: int | dt.timedelta = 300,
        mode: int | None = None,
        hash_method: _t.Any = hashlib.sha256,
        ignore_delete_many_errors: bool = True,
        restricted: bool = False,
    ):
        BaseCache.__init__(
            self, default_timeout, ignore_delete_many_errors=ignore_delete_many_errors
        )
        self._path = cache_dir
        self._threshold = threshold
        self._hash_method = hash_method
        # When restricted, the cache only ever decodes records in the
        # approved JSON format. Legacy pickle records are never deserialized
        # and are treated as absent.
        self._restricted = restricted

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
            normalized_timeout = int(time()) + normalized_timeout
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

    def _read_expires(self, fname: str) -> int | None:
        """Return the absolute expiry timestamp stored in a cache file.

        Returns ``None`` when the file cannot be inspected (e.g. a legacy
        record seen by a restricted cache) or is unreadable.
        """
        try:
            with self._safe_stream_open(fname, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return None
        except OSError:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                fname,
                exc_info=True,
            )
            return None
        if self._is_json_record(raw):
            try:
                return int(self._decode_json_record(raw)[0])
            except (ValueError, TypeError):
                logging.warning(
                    "Exception raised while handling cache file '%s'",
                    fname,
                    exc_info=True,
                )
                return None
        if self._restricted:
            return None
        try:
            return int(struct.unpack("I", raw[:4])[0])
        except struct.error:
            logging.warning(
                "Exception raised while handling cache file '%s'",
                fname,
                exc_info=True,
            )
            return None

    def _remove_expired(self, now: float) -> None:
        for fname in self._list_dir():
            try:
                expires = self._read_expires(fname)
                if expires is not None and expires != 0 and expires < now:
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

    def _remove_older(self) -> bool:
        exp_fname_tuples = []
        for fname in self._list_dir():
            timestamp = self._read_expires(fname)
            if timestamp is not None:
                exp_fname_tuples.append((timestamp, fname))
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
            now = time()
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

    def _is_json_record(self, raw: bytes) -> bool:
        """Detect the JSON on-disk format without decoding any value.

        A JSON record is a JSON object whose first key is the sentinel
        ``__wz_json__``. Legacy records start with a 4 byte binary header and
        never begin with a ``{`` byte.
        """
        return raw[:1] == b"{" and JSON_MARKER_BYTES in raw[:64]

    def _decode_json_record(self, raw: bytes) -> tuple[int, _t.Any]:
        """Decode an approved JSON record.

        :returns: a ``(expires, value)`` tuple where ``expires`` is the
            absolute expiry timestamp (``0`` means the record never expires).
        """
        envelope = json.loads(raw.decode("utf-8"))
        return int(envelope["expires"]), envelope["value"]

    def _decode_legacy_record(self, stream: _t.BinaryIO) -> tuple[int, _t.Any]:
        """Decode a legacy binary-header plus serializer record.

        :returns: a ``(expires, value)`` tuple. This is the only entry point
            that may invoke the serializer (which can be pickle based), so it
            must never be reached while ``_restricted`` is set.
        """
        expires = struct.unpack("I", stream.read(4))[0]
        return expires, self.serializer.load(stream)

    def get(self, key: str) -> _t.Any:
        filename = self._get_filename(key)
        try:
            with self._safe_stream_open(filename, "rb") as f:
                raw = f.read()
            now = time()
            if self._is_json_record(raw):
                expires, value = self._decode_json_record(raw)
                if expires == 0 or expires >= now:
                    return value
            elif not self._restricted:
                expires, value = self._decode_legacy_record(io.BytesIO(raw))
                if expires == 0 or expires >= now:
                    return value
        except FileNotFoundError:
            pass
        except (OSError, EOFError, struct.error, ValueError, TypeError):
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
        overwrite = os.path.isfile(filename)

        try:
            fd, tmp = tempfile.mkstemp(
                suffix=self._fs_transaction_suffix, dir=self._path
            )
            with os.fdopen(fd, "wb") as f:
                self._write_payload(f, normalized_timeout, value)

            self._run_safely(os.replace, tmp, filename)
            self._run_safely(os.chmod, filename, self._mode)

            fsize = Path(filename).stat().st_size
        except (OSError, TypeError, ValueError):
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

    def _write_payload(self, stream: _t.IO[bytes], expires: int, value: _t.Any) -> None:
        """Write the legacy on-disk payload: a 4 byte expiry header followed
        by the serializer output."""
        stream.write(struct.pack("I", expires))
        self.serializer.dump(value, stream)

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
                raw = f.read()
            now = time()
            if self._is_json_record(raw):
                expires, _value = self._decode_json_record(raw)
                return expires == 0 or expires >= now
            if self._restricted:
                return False
            pickle_time = struct.unpack("I", raw[:4])[0]
            if pickle_time == 0 or pickle_time >= now:
                return True
            return False
        except FileNotFoundError:  # if there is no file there is no key
            return False
        except (OSError, EOFError, struct.error, ValueError, TypeError):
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


class JSONFileSystemCache(FileSystemCache):
    """A file system cache that writes records in an approved JSON envelope.

    The on-disk record is a single JSON object::

        {"__wz_json__": 1, "expires": 1700000000, "value": <payload>}

    where ``expires`` is the absolute expiry timestamp (``0`` means the record
    never expires) and ``value`` is the JSON encoded cached value.

    Legacy records written by :class:`FileSystemCache` (a binary header plus
    a serializer, often pickle) can still be read by a normal instance so that
    old writers remaining online during a rollout keep working. A restricted
    process must instead be created with ``restricted=True``: such an instance
    only decodes approved JSON records and never invokes the legacy decoder,
    so un-migrated records are simply invisible to it.

    :param restricted: when ``True`` the cache only decodes JSON records and
        never deserializes legacy (potentially pickle) data.
    """

    serializer = JSONSerializer()

    def _decode_legacy_record(self, stream: _t.BinaryIO) -> tuple[int, _t.Any]:
        """Decode a legacy record using pickle regardless of the JSON
        serializer, since legacy records were written by the pickle based
        :class:`FileSystemSerializer`."""
        expires = struct.unpack("I", stream.read(4))[0]
        return expires, pickle.load(stream)

    def _write_payload(self, stream: _t.IO[bytes], expires: int, value: _t.Any) -> None:
        """Write a record as a single JSON envelope object."""
        envelope = {
            JSON_MARKER: JSON_FORMAT_VERSION,
            "expires": int(expires),
            "value": value,
        }
        stream.write(json.dumps(envelope, separators=(",", ":")).encode("utf-8"))


@dataclass(frozen=True)
class PendingMigration:
    """A legacy record staged for migration.

    :param key: the cache key the record belongs to.
    :param filename: the on-disk file holding the legacy record.
    :param expires: the original absolute expiry timestamp, preserved as-is.
    :param value: the decoded legacy value.
    :param fingerprint: a hash of the legacy bytes, used at commit time to
        detect that the same key was rewritten after staging.
    """

    key: str
    filename: str
    expires: int
    value: _t.Any
    fingerprint: str


@dataclass(frozen=True)
class MigrationResult:
    """The outcome of migrating a single key.

    :param key: the cache key that was processed.
    :param migrated: ``True`` when a JSON record was committed.
    :param reason: a machine readable outcome code (see the ``REASON_*``
        attributes on :class:`FileSystemCacheMigrator`).
    :param expires: the expiry that was or would have been written, or
        ``None`` when no legacy record was available.
    """

    key: str
    migrated: bool
    reason: str
    expires: int | None = None


class FileSystemCacheMigrator:
    """A standalone entry point that migrates legacy records to JSON.

    The migrator intentionally lives outside the restricted read path: it is
    the privileged component allowed to decode legacy (pickle) data. It is
    used in two phases so that records rewritten by a still-running old writer
    are not clobbered:

    1. :meth:`prepare` (or :meth:`prepare_all`) decodes legacy records and
       fingerprints their raw bytes.
    2. :meth:`commit` re-checks each fingerprint before writing JSON, keeping
       the original absolute expiry. If the file changed, disappeared, or was
       already replaced by a JSON record, the commit is rejected.
    """

    #: the legacy record was committed as JSON
    REASON_MIGRATED = "migrated"
    #: the same key was rewritten after the record was staged
    REASON_CONFLICT = "conflict"
    #: the legacy record had already expired
    REASON_EXPIRED = "expired"
    #: there is no file for the key (deleted or never written)
    REASON_MISSING = "missing"
    #: the target already holds an approved JSON record
    REASON_ALREADY_JSON = "already_json"
    #: the staged record is unknown to this migrator
    REASON_UNKNOWN_PENDING = "unknown_pending"

    def __init__(
        self,
        cache_dir: str,
        mode: int | None = None,
        hash_method: _t.Any = hashlib.sha256,
        now: _t.Callable[[], float] = time,
    ):
        # A non-restricted cache is used purely to read legacy records; the
        # migrator never serves restricted traffic.
        self._reader = FileSystemCache(
            cache_dir, threshold=0, mode=mode, hash_method=hash_method
        )
        self._writer = JSONFileSystemCache(
            cache_dir,
            threshold=0,
            mode=mode,
            hash_method=hash_method,
            restricted=True,
        )
        self._hash_method = hash_method
        self._now = now

    def _fingerprint(self, raw: bytes) -> str:
        return str(self._hash_method(raw).hexdigest())

    def prepare(self, key: str) -> PendingMigration | None:
        """Stage a single legacy record for migration.

        Returns ``None`` when there is no readable legacy record, the target
        already holds JSON, or the record has already expired.
        """
        filename = self._reader._get_filename(key)
        try:
            with open(filename, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return None
        if self._reader._is_json_record(raw):
            return None
        expires, value = self._reader._decode_legacy_record(io.BytesIO(raw))
        if expires != 0 and expires < self._now():
            return None
        return PendingMigration(
            key=key,
            filename=filename,
            expires=expires,
            value=value,
            fingerprint=self._fingerprint(raw),
        )

    def prepare_all(self) -> list[PendingMigration]:
        """Stage every migratable legacy record in the cache directory."""
        pending: list[PendingMigration] = []
        for filename in self._reader._list_dir():
            try:
                with open(filename, "rb") as f:
                    raw = f.read()
            except FileNotFoundError:
                continue
            if self._reader._is_json_record(raw):
                continue
            try:
                expires, value = self._reader._decode_legacy_record(io.BytesIO(raw))
            except (OSError, EOFError, struct.error, ValueError, TypeError):
                logging.warning(
                    "Skipping unreadable legacy cache file '%s'",
                    filename,
                    exc_info=True,
                )
                continue
            if expires != 0 and expires < self._now():
                continue
            key = self._key_from_filename(filename)
            pending.append(
                PendingMigration(
                    key=key,
                    filename=filename,
                    expires=expires,
                    value=value,
                    fingerprint=self._fingerprint(raw),
                )
            )
        return pending

    def _key_from_filename(self, filename: str) -> str:
        return os.path.basename(filename)

    def commit(self, pending: PendingMigration) -> MigrationResult:
        """Commit a staged record, rejecting it when the key changed.

        The fingerprint is recomputed from the current file. A mismatch means
        the same key was rewritten (or removed, or converted to JSON) after
        :meth:`prepare`, so the stale migration is not committed.
        """
        if not isinstance(pending, PendingMigration):
            return MigrationResult(
                key=getattr(pending, "key", "<unknown>"),
                migrated=False,
                reason=self.REASON_UNKNOWN_PENDING,
            )
        try:
            with open(pending.filename, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return MigrationResult(
                key=pending.key,
                migrated=False,
                reason=self.REASON_MISSING,
                expires=pending.expires,
            )
        if self._reader._is_json_record(raw):
            return MigrationResult(
                key=pending.key,
                migrated=False,
                reason=self.REASON_ALREADY_JSON,
                expires=pending.expires,
            )
        if self._fingerprint(raw) != pending.fingerprint:
            return MigrationResult(
                key=pending.key,
                migrated=False,
                reason=self.REASON_CONFLICT,
                expires=pending.expires,
            )
        self._write_json_record(pending)
        return MigrationResult(
            key=pending.key,
            migrated=True,
            reason=self.REASON_MIGRATED,
            expires=pending.expires,
        )

    def _write_json_record(self, pending: PendingMigration) -> None:
        """Write the JSON record directly so the original absolute expiry is
        preserved without going through timeout normalization."""
        filename = pending.filename
        fd, tmp = tempfile.mkstemp(
            suffix=self._writer._fs_transaction_suffix, dir=self._writer._path
        )
        try:
            with os.fdopen(fd, "wb") as f:
                self._writer._write_payload(f, pending.expires, pending.value)
            self._writer._run_safely(os.replace, tmp, filename)
            self._writer._run_safely(os.chmod, filename, self._writer._mode)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise

    def migrate(self, key: str) -> MigrationResult:
        """Convenience helper to prepare and commit a single key."""
        filename = self._reader._get_filename(key)
        try:
            with open(filename, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return MigrationResult(key=key, migrated=False, reason=self.REASON_MISSING)
        if self._reader._is_json_record(raw):
            return MigrationResult(
                key=key, migrated=False, reason=self.REASON_ALREADY_JSON
            )
        try:
            expires, _value = self._reader._decode_legacy_record(io.BytesIO(raw))
        except (OSError, EOFError, struct.error, ValueError, TypeError):
            logging.warning(
                "Unreadable legacy cache file '%s'", filename, exc_info=True
            )
            return MigrationResult(key=key, migrated=False, reason=self.REASON_MISSING)
        if expires != 0 and expires < self._now():
            return MigrationResult(
                key=key,
                migrated=False,
                reason=self.REASON_EXPIRED,
                expires=expires,
            )
        pending = self.prepare(key)
        if pending is None:
            return MigrationResult(key=key, migrated=False, reason=self.REASON_MISSING)
        return self.commit(pending)

    def migrate_all(self) -> list[MigrationResult]:
        """Prepare and commit every migratable legacy record."""
        return [self.commit(pending) for pending in self.prepare_all()]
