"""Frozen compare views and replay-safe conditional batches on Plyvel.

Two index business lines read a group of related keys from one consistent
snapshot and then submit updates conditioned on the versions they observed.
Raw Plyvel/LevelDB provides two primitives that do not cover that contract
by themselves:

* ``Snapshot`` is a read-only consistent view;
* ``WriteBatch`` is atomic, but it has no conditional read.

A naive read-compare-write sequence races: another batch can commit between
the read and the write, and a retry after a crash may re-read the *current*
keys -- including a competing line's higher versions -- and rebuild its
comparison conditions from those mixed values.  The retry then compares
against a different observable version than the one its own transaction was
based on.

``CompareBatchStore`` keeps the compare view attached to the local batch and
replays that frozen view:

1. :meth:`capture` reads every related key from one snapshot and records each
   key's monotonic version (and optionally its value) in a
   :class:`CompareView`.
2. :meth:`prepare` durably stores the view -- comparison checks *and* intended
   writes -- in one synchronous write batch.  That record is the local batch
   used by every later replay.
3. :meth:`replay` (also available as :meth:`commit` and :meth:`retry`) first
   reads the durable receipt.  An already committed batch returns its stored
   result without writing again.  Otherwise it re-validates the *frozen*
   checks against current state under one per-namespace lock and commits all
   data, new versions and the receipt in a single atomic synchronous
   ``WriteBatch``.  If any check moved, :class:`CompareConflict` is raised and
   the whole group writes nothing.

Each key has a per-key monotonic version stored next to its value, so the
comparison condition and the transaction result share one version chain: a
check ``(key, expected=v)`` matches state at version ``v`` and a successful
commit records the new version ``v + 1`` in the receipt.

Crash windows:

* exit before the frozen view is written -> no batch record, nothing to
  replay;
* exit after the view is durable but before the commit batch lands ->
  :meth:`recover` reports a pending view and :meth:`replay` reuses the
  original checks instead of fresh reads;
* exit after the atomic commit -> data, versions and receipt are all durable
  and the next replay is a duplicate with exactly one real effect.

The native write seam is :meth:`_write`; crash probes may replace it (for
example to call ``batch.write()`` and then ``os._exit()``).
"""

import base64
import json
import threading
import time
import weakref
from dataclasses import dataclass

from ._plyvel import CorruptionError, DB, Error

__all__ = [
    "CompareBatchStore",
    "CompareView",
    "CompareCheck",
    "CompareConflictItem",
    "CompareReceipt",
    "CompareBatchResult",
    "CompareState",
    "CompareRecoveryReport",
    "CompareStoreError",
    "CompareConflict",
    "CompareBatchIdConflict",
    "VersionedValue",
]

_VIEW_FORMAT = 1
_RECEIPT_FORMAT = 1
_VERSION_LIMIT = 10 ** 18

_LOCK_REGISTRY = weakref.WeakValueDictionary()
_REGISTRY_GUARD = threading.Lock()


class CompareStoreError(Error):
    """Base class for compare-batch store errors."""


class CompareBatchIdConflict(CompareStoreError):
    """A batch id was prepared with a different frozen compare view."""


class CompareConflict(CompareStoreError):
    """A frozen compare view no longer matches the current key state.

    The whole batch is rejected before any data key is written, so the
    conflicting group has no partial effect.
    """

    def __init__(self, conflicts):
        self.conflicts = tuple(conflicts)
        details = "; ".join(
            "key=%r expected_version=%s actual_version=%s"
            % (item.key, item.expected_version, item.actual_version)
            + (
                " expected_value=%r actual_value=%r"
                % (item.expected_value, item.actual_value)
                if item.expected_value is not None or item.actual_value is not None
                else ""
            )
            for item in self.conflicts
        )
        super().__init__("compare view conflict: " + details)


@dataclass(frozen=True)
class CompareCheck:
    """One comparison condition on a related key.

    ``version`` is the monotonic per-key version observed in the batch's
    compare view.  When ``value`` is not ``None`` the exact observed content
    is also compared ("confirm the current contents").
    """

    key: bytes
    version: int
    value: bytes | None = None

    def matches(self, actual_version, actual_value):
        if type(actual_version) is not int or actual_version != self.version:
            return False
        if self.value is not None and actual_value != self.value:
            return False
        return True


@dataclass(frozen=True)
class CompareConflictItem:
    """One failed comparison condition."""

    key: bytes
    expected_version: int
    actual_version: int
    expected_value: bytes | None
    actual_value: bytes | None


@dataclass(frozen=True)
class CompareView:
    """A frozen local batch: the compare view plus its intended writes."""

    batch_id: bytes
    checks: tuple
    writes: tuple

    def check_for(self, key):
        for check in self.checks:
            if check.key == key:
                return check
        return None

    def write_for(self, key):
        for write_key, value in self.writes:
            if write_key == key:
                return value
        return None


@dataclass(frozen=True)
class CompareReceipt:
    """Durable acknowledgement tying a batch id to its compare view and result."""

    batch_id: bytes
    view: CompareView
    versions: dict


@dataclass(frozen=True)
class CompareBatchResult:
    """Outcome of a prepare/commit/replay call."""

    batch_id: bytes
    duplicate: bool
    wrote: bool
    view: CompareView
    versions: dict
    elapsed: float
    conflicts: tuple = ()

    @property
    def committed(self):
        return True

    @property
    def compare_versions(self):
        """The versions the batch's comparison conditions were built from."""
        return {check.key: check.version for check in self.view.checks}


@dataclass(frozen=True)
class VersionedValue:
    """Current value of one versioned key."""

    version: int
    value: bytes


@dataclass(frozen=True)
class CompareState:
    """A consistent snapshot of all versioned index keys."""

    versions: dict
    values: dict
    elapsed: float

    def get(self, key):
        key = _as_bytes(key, "key")
        if key not in self.values:
            return None
        return VersionedValue(self.versions[key], self.values[key])


@dataclass(frozen=True)
class CompareRecoveryReport:
    """Result of scanning the compare-batch namespace."""

    views: int
    receipts: int
    pending: int
    data_keys: int
    version_keys: int
    pending_ids: tuple
    errors: tuple
    elapsed: float

    @property
    def consistent(self):
        return not self.errors


def _as_bytes(value, what):
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, memoryview):
        return bytes(value)
    raise TypeError("%s must be a byte string" % what)


def _batch_id_bytes(batch_id):
    if isinstance(batch_id, bytes):
        return batch_id
    if isinstance(batch_id, bytearray):
        return bytes(batch_id)
    if isinstance(batch_id, memoryview):
        return bytes(batch_id)
    if isinstance(batch_id, str):
        return batch_id.encode("utf-8")
    if type(batch_id) is int:
        return str(batch_id).encode("ascii")
    raise TypeError("batch_id must be bytes, str, int, or a bytes-like object")


def _b64_encode(raw):
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(text, what):
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeError) as exc:
        raise CorruptionError("invalid base64 in %s: %s" % (what, exc))


def _decode_version_raw(raw, what):
    if raw is None:
        return 0
    try:
        version = int(raw)
    except (TypeError, ValueError) as exc:
        raise CorruptionError("invalid version for %s: %r" % (what, raw)) from exc
    if type(version) is not int or version < 0 or version > _VERSION_LIMIT:
        raise CorruptionError("version out of range for %s: %r" % (what, raw))
    return version


def _view_payload(view):
    return {
        "v": _VIEW_FORMAT,
        "id": _b64_encode(view.batch_id),
        "c": [
            [
                _b64_encode(check.key),
                check.version,
                _b64_encode(check.value) if check.value is not None else None,
            ]
            for check in view.checks
        ],
        "w": [[_b64_encode(key), _b64_encode(value)] for key, value in view.writes],
    }


def _encode_view(view):
    return json.dumps(
        _view_payload(view), sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def _view_from_payload(payload, *, expected_id=None):
    if not isinstance(payload, dict) or payload.get("v") != _VIEW_FORMAT:
        raise CorruptionError("unsupported compare view format")
    try:
        batch_id = _b64_decode(payload["id"], "compare view id")
        checks = []
        seen = set()
        for item in payload["c"]:
            key = _b64_decode(item[0], "compare check key")
            version = item[1]
            if type(version) is not int or version < 0 or version > _VERSION_LIMIT:
                raise CorruptionError("invalid compare check version")
            value = _b64_decode(item[2], "compare check value") if item[2] is not None else None
            if key in seen:
                raise CorruptionError("duplicate compare check key %r" % (key,))
            seen.add(key)
            checks.append(CompareCheck(key=key, version=version, value=value))
        writes = []
        written = set()
        for item in payload["w"]:
            key = _b64_decode(item[0], "batch write key")
            value = _b64_decode(item[1], "batch write value")
            if key in written:
                raise CorruptionError("duplicate batch write key %r" % (key,))
            written.add(key)
            writes.append((key, value))
    except (KeyError, IndexError, TypeError) as exc:
        raise CorruptionError("malformed compare view payload: %s" % exc) from exc

    checks.sort(key=lambda check: check.key)
    writes.sort(key=lambda pair: pair[0])
    view = CompareView(batch_id=batch_id, checks=tuple(checks), writes=tuple(writes))
    if expected_id is not None and batch_id != expected_id:
        raise CorruptionError(
            "compare view id %r does not match storage id %r" % (batch_id, expected_id)
        )
    return view


def _decode_view(raw, *, expected_id=None):
    try:
        payload = json.loads(raw.decode("ascii"))
    except (AttributeError, ValueError, UnicodeError) as exc:
        raise CorruptionError("invalid compare view record: %s" % exc) from exc
    return _view_from_payload(payload, expected_id=expected_id)


def _encode_receipt(batch_id, view, versions):
    payload = {
        "v": _RECEIPT_FORMAT,
        "id": _b64_encode(batch_id),
        "view": _view_payload(view),
        "results": {_b64_encode(key): version for key, version in versions.items()},
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")


def _decode_receipt(raw, *, expected_id=None):
    try:
        payload = json.loads(raw.decode("ascii"))
    except (AttributeError, ValueError, UnicodeError) as exc:
        raise CorruptionError("invalid compare receipt: %s" % exc) from exc
    if not isinstance(payload, dict) or payload.get("v") != _RECEIPT_FORMAT:
        raise CorruptionError("unsupported compare receipt format")
    try:
        batch_id = _b64_decode(payload["id"], "receipt id")
        view = _view_from_payload(payload["view"], expected_id=batch_id)
        versions = {}
        for encoded_key, version in payload["results"].items():
            key = _b64_decode(encoded_key, "receipt result key")
            if type(version) is not int or version < 1 or version > _VERSION_LIMIT:
                raise CorruptionError("invalid receipt result version")
            versions[key] = version
    except (KeyError, IndexError, TypeError) as exc:
        raise CorruptionError("malformed compare receipt payload: %s" % exc) from exc
    if expected_id is not None and batch_id != expected_id:
        raise CorruptionError(
            "receipt id %r does not match storage id %r" % (batch_id, expected_id)
        )
    if view.batch_id != batch_id:
        raise CorruptionError("receipt and embedded view have different batch ids")
    return CompareReceipt(batch_id=batch_id, view=view, versions=dict(versions))


def _shared_lock(db, prefix):
    key = (id(db), prefix)
    with _REGISTRY_GUARD:
        lock = _LOCK_REGISTRY.get(key)
        if lock is None:
            lock = threading.RLock()
            _LOCK_REGISTRY[key] = lock
        return lock


class CompareBatchStore:
    """Versioned index with frozen compare views and replay-safe batches.

    All conditional commits for one ``(db, prefix)`` share a process-wide
    reentrant lock, so the validate-then-write critical section is
    serialized between threads and every committed batch observes the
    versions produced by earlier commits.  LevelDB itself makes each
    ``WriteBatch`` atomic and durable when ``sync=True``.
    """

    def __init__(self, db, *, prefix=b"cmp", sync=True):
        if not isinstance(db, DB):
            raise TypeError("db must be a plyvel.DB instance")
        self.db = db
        self.prefix = _as_bytes(prefix, "prefix")
        self.sync = bool(sync)
        self._lock = _shared_lock(db, self.prefix)
        self._data_prefix = self.prefix + b"\x00d\x00"
        self._version_prefix = self.prefix + b"\x00v\x00"
        self._view_prefix = self.prefix + b"\x00view\x00"
        self._receipt_prefix = self.prefix + b"\x00rcpt\x00"

    # -- key layout -------------------------------------------------------

    def _data_key(self, key):
        return self._data_prefix + key

    def _version_key(self, key):
        return self._version_prefix + key

    def _view_key(self, batch_id):
        return self._view_prefix + batch_id

    def _receipt_key(self, batch_id):
        return self._receipt_prefix + batch_id

    def _write(self, batch):
        """Native write seam; crash probes monkeypatch this method."""
        batch.write()

    # -- normalization ----------------------------------------------------

    @staticmethod
    def _coerce_check(check):
        if isinstance(check, CompareCheck):
            return check
        if isinstance(check, (tuple, list)):
            if len(check) == 2:
                key, version = check
                value = None
            elif len(check) == 3:
                key, version, value = check
            else:
                raise TypeError("compare check must be (key, version) or (key, version, value)")
            key = _as_bytes(key, "compare key")
            if type(version) is not int or version < 0:
                raise TypeError("compare version must be a non-negative integer")
            if value is not None:
                value = _as_bytes(value, "compare value")
            return CompareCheck(key=key, version=version, value=value)
        raise TypeError("compare check must be a CompareCheck or a (key, version[, value]) tuple")

    @staticmethod
    def _normalize_writes(writes):
        if writes is None:
            return ()
        if hasattr(writes, "items"):
            writes = writes.items()
        entries = {}
        for pair in writes:
            key, value = pair
            key = _as_bytes(key, "write key")
            value = _as_bytes(value, "write value")
            if key in entries:
                raise ValueError("duplicate write key %r" % (key,))
            entries[key] = value
        return tuple(sorted(entries.items(), key=lambda pair: pair[0]))

    def _make_view(self, batch_id, checks, writes):
        batch_id = _batch_id_bytes(batch_id)
        check_list = [self._coerce_check(check) for check in checks]
        seen = set()
        for check in check_list:
            if check.key in seen:
                raise ValueError("duplicate compare check key %r" % (check.key,))
            seen.add(check.key)
        check_list.sort(key=lambda check: check.key)
        write_tuple = self._normalize_writes(writes)
        return CompareView(
            batch_id=batch_id,
            checks=tuple(check_list),
            writes=write_tuple,
        )

    def _coerce_view(self, first, checks=None, writes=None):
        if isinstance(first, CompareView):
            if checks is not None or writes is not None:
                raise TypeError("pass a CompareView or (batch_id, checks, writes), not both")
            return self._make_view(first.batch_id, first.checks, first.writes)
        if checks is None:
            raise TypeError("checks are required when constructing a view from a batch id")
        return self._make_view(first, checks, writes)

    # -- reads ------------------------------------------------------------

    def _current_version(self, key, reader=None):
        reader = self.db if reader is None else reader
        return _decode_version_raw(reader.get(self._version_key(key)), key)

    def read_version(self, key):
        """Return the current monotonic version of ``key`` (0 if unseen)."""
        return self._current_version(_as_bytes(key, "key"))

    def read_value(self, key):
        """Return the current value of ``key``, or ``None`` if absent."""
        return self.db.get(self._data_key(_as_bytes(key, "key")))

    def get_versioned(self, key):
        """Return a :class:`VersionedValue` for ``key`` or ``None`` if absent."""
        key = _as_bytes(key, "key")
        value = self.db.get(self._data_key(key))
        if value is None:
            return None
        return VersionedValue(self._current_version(key), value)

    def get(self, key, default=None):
        value = self.db.get(self._data_key(_as_bytes(key, "key")))
        return default if value is None else value

    # -- compare view capture --------------------------------------------

    def capture(self, keys, *, writes=None, include_values=True, snapshot=None, batch_id=b""):
        """Build a frozen :class:`CompareView` from one consistent snapshot.

        Every related key is read through the same snapshot, so all recorded
        versions (and values) are interpretable as one observable version.
        ``writes`` are the intended effects attached to the batch; they are
        replayed verbatim when the frozen view is retried.
        """
        key_list = [_as_bytes(key, "key") for key in keys]
        own_snapshot = snapshot is None
        reader = snapshot if snapshot is not None else self.db.snapshot()
        try:
            checks = []
            for key in key_list:
                version = _decode_version_raw(reader.get(self._version_key(key)), key)
                value = reader.get(self._data_key(key)) if include_values else None
                checks.append(CompareCheck(key=key, version=version, value=value))
        finally:
            if own_snapshot:
                reader.close()
        return self._make_view(batch_id, checks, writes)

    read_view = capture

    def check_view(self, view):
        """Return the tuple of :class:`CompareConflictItem` for ``view`` now.

        An empty tuple means the frozen compare conditions still hold.  This
        is a read-only diagnostic; :meth:`replay` performs the same check
        inside its commit critical section.
        """
        view = self._coerce_view(view)
        with self._lock:
            return self._find_conflicts(view)

    conflicts = check_view

    def _find_conflicts(self, view):
        items = []
        for check in view.checks:
            actual_version = self._current_version(check.key)
            actual_value = (
                self.db.get(self._data_key(check.key))
                if check.value is not None
                else None
            )
            if not check.matches(actual_version, actual_value):
                items.append(
                    CompareConflictItem(
                        key=check.key,
                        expected_version=check.version,
                        actual_version=actual_version,
                        expected_value=check.value,
                        actual_value=actual_value,
                    )
                )
        return tuple(items)

    # -- prepare / commit / replay --------------------------------------

    def prepare(self, view):
        """Durably freeze a compare view as the local batch replay record.

        Preparing the same batch id with the same canonical view is
        idempotent.  Reusing a batch id with different checks or writes is
        rejected so a retry can never silently swap in fresh mixed reads.
        """
        view = self._coerce_view(view)
        payload = _encode_view(view)
        with self._lock:
            existing_raw = self.db.get(self._view_key(view.batch_id))
            if existing_raw is not None:
                existing = _decode_view(existing_raw, expected_id=view.batch_id)
                if existing != view:
                    raise CompareBatchIdConflict(
                        "batch id %r already has a frozen compare view with different "
                        "checks or writes; retry must reuse the original view"
                        % (view.batch_id,)
                    )
                return existing
            batch = self.db.write_batch(sync=self.sync)
            batch.put(self._view_key(view.batch_id), payload)
            self._write(batch)
        return view

    stage = prepare

    def submit(self, first, checks=None, writes=None):
        """Submit a business batch with its compare view in one atomic write.

        ``first`` is either a :class:`CompareView` (typically produced by
        :meth:`capture`) or the batch id; when an id is given, ``checks``
        (and optionally ``writes``) describe the batch.

        The frozen view, the new key values/versions and the receipt are all
        placed in a single synchronous ``WriteBatch``.  A batch id already
        committed with the same view returns the stored duplicate result;
        the same id with a different view raises
        :class:`CompareBatchIdConflict`.  For the explicit two-phase
        crash-replay flow use :meth:`prepare` followed by :meth:`commit`.
        """
        view = self._coerce_view(first, checks, writes)
        started = time.perf_counter()
        with self._lock:
            receipt_raw = self.db.get(self._receipt_key(view.batch_id))
            if receipt_raw is not None:
                receipt = _decode_receipt(receipt_raw, expected_id=view.batch_id)
                if receipt.view != view:
                    raise CompareBatchIdConflict(
                        "batch id %r was already committed with a different compare view"
                        % (view.batch_id,)
                    )
                return CompareBatchResult(
                    batch_id=view.batch_id,
                    duplicate=True,
                    wrote=False,
                    view=receipt.view,
                    versions=dict(receipt.versions),
                    elapsed=time.perf_counter() - started,
                )

            view_raw = self.db.get(self._view_key(view.batch_id))
            if view_raw is not None:
                existing = _decode_view(view_raw, expected_id=view.batch_id)
                if existing != view:
                    raise CompareBatchIdConflict(
                        "batch id %r already has a frozen compare view with different "
                        "checks or writes; retry must reuse the original view"
                        % (view.batch_id,)
                    )
            versions = self._atomic_commit_locked(view, view_raw)

        return CompareBatchResult(
            batch_id=view.batch_id,
            duplicate=False,
            wrote=True,
            view=view,
            versions=versions,
            elapsed=time.perf_counter() - started,
        )

    compare_commit = submit

    def receipt(self, batch_id):
        """Return the durable :class:`CompareReceipt` for ``batch_id`` or None."""
        batch_id = _batch_id_bytes(batch_id)
        raw = self.db.get(self._receipt_key(batch_id))
        if raw is None:
            return None
        return _decode_receipt(raw, expected_id=batch_id)

    def is_committed(self, batch_id):
        return self.receipt(batch_id) is not None

    def _atomic_commit_locked(self, view, view_raw=None):
        """Validate ``view`` and write view+data+versions+receipt atomically.

        The caller must hold :attr:`_lock`.  Raises :class:`CompareConflict`
        before any write when a frozen check no longer matches current state.
        Returns the mapping of written keys to their new versions.
        """
        conflicts = self._find_conflicts(view)
        if conflicts:
            raise CompareConflict(conflicts)

        new_versions = {}
        batch = self.db.write_batch(sync=self.sync)
        batch.put(
            self._view_key(view.batch_id),
            view_raw if view_raw is not None else _encode_view(view),
        )
        for key, value in view.writes:
            new_version = self._current_version(key) + 1
            new_versions[key] = new_version
            batch.put(self._data_key(key), value)
            batch.put(self._version_key(key), str(new_version).encode("ascii"))
        batch.put(
            self._receipt_key(view.batch_id),
            _encode_receipt(view.batch_id, view, new_versions),
        )
        self._write(batch)
        return new_versions

    def commit(self, batch_id):
        """Validate the frozen view and atomically commit the prepared batch.

        This is the retry entry point after a crash or reopen.  It never
        rebuilds comparison conditions from current reads: the checks and
        writes come from the durable view stored by :meth:`prepare`.

        Returns a :class:`CompareBatchResult`.  An already committed batch
        returns ``duplicate=True, wrote=False`` with the stored result.  A
        failed comparison raises :class:`CompareConflict` without writing
        any group key.
        """
        batch_id = _batch_id_bytes(batch_id)
        started = time.perf_counter()
        with self._lock:
            receipt_raw = self.db.get(self._receipt_key(batch_id))
            if receipt_raw is not None:
                receipt = _decode_receipt(receipt_raw, expected_id=batch_id)
                return CompareBatchResult(
                    batch_id=batch_id,
                    duplicate=True,
                    wrote=False,
                    view=receipt.view,
                    versions=dict(receipt.versions),
                    elapsed=time.perf_counter() - started,
                )

            view_raw = self.db.get(self._view_key(batch_id))
            if view_raw is None:
                raise CompareStoreError(
                    "no frozen compare view for batch %r; call prepare() or submit() first"
                    % (batch_id,)
                )
            view = _decode_view(view_raw, expected_id=batch_id)
            new_versions = self._atomic_commit_locked(view, view_raw)

        return CompareBatchResult(
            batch_id=batch_id,
            duplicate=False,
            wrote=True,
            view=view,
            versions=new_versions,
            elapsed=time.perf_counter() - started,
        )

    replay = commit
    retry = commit

    # -- unconditional versioned writes (setup / independent batches) -----

    def put(self, key, value):
        """Atomically write one key with its next monotonic version."""
        key = _as_bytes(key, "key")
        value = _as_bytes(value, "value")
        with self._lock:
            version = self._current_version(key) + 1
            batch = self.db.write_batch(sync=self.sync)
            batch.put(self._data_key(key), value)
            batch.put(self._version_key(key), str(version).encode("ascii"))
            self._write(batch)
        return VersionedValue(version=version, value=value)

    def put_many(self, items):
        """Atomically write several keys, assigning each its next version."""
        entries = self._normalize_writes(items)
        results = {}
        with self._lock:
            batch = self.db.write_batch(sync=self.sync)
            for key, value in entries:
                version = self._current_version(key) + 1
                results[key] = VersionedValue(version=version, value=value)
                batch.put(self._data_key(key), value)
                batch.put(self._version_key(key), str(version).encode("ascii"))
            self._write(batch)
        return results

    # -- consistent state and recovery ------------------------------------

    def state(self):
        """Read all versioned keys from one snapshot into a CompareState."""
        started = time.perf_counter()
        versions = {}
        values = {}
        with self.db.snapshot() as snapshot:
            for stored_key, value in snapshot.iterator(prefix=self._data_prefix):
                key = stored_key[len(self._data_prefix):]
                values[key] = value
                raw_version = snapshot.get(self._version_key(key))
                versions[key] = _decode_version_raw(raw_version, key)
            for stored_key, raw in snapshot.iterator(prefix=self._version_prefix):
                key = stored_key[len(self._version_prefix):]
                if key not in versions:
                    versions[key] = _decode_version_raw(raw, key)
        return CompareState(
            versions=versions,
            values=values,
            elapsed=time.perf_counter() - started,
        )

    snapshot_state = state

    def recover(self):
        """Scan the namespace and verify views, receipts and key versions.

        A frozen view without a receipt is a pending replay (a crash between
        prepare and commit), not corruption.  Returns a
        :class:`CompareRecoveryReport`.
        """
        started = time.perf_counter()
        errors = []
        views = {}
        receipts = {}
        data_keys = set()
        version_keys = set()

        with self.db.snapshot() as snapshot:
            view_prefix_len = len(self._view_prefix)
            for stored_key, raw in snapshot.iterator(prefix=self._view_prefix):
                batch_id = stored_key[view_prefix_len:]
                try:
                    views[batch_id] = _decode_view(raw, expected_id=batch_id)
                except CorruptionError as exc:
                    errors.append(str(exc))

            receipt_prefix_len = len(self._receipt_prefix)
            for stored_key, raw in snapshot.iterator(prefix=self._receipt_prefix):
                batch_id = stored_key[receipt_prefix_len:]
                try:
                    receipts[batch_id] = _decode_receipt(raw, expected_id=batch_id)
                except CorruptionError as exc:
                    errors.append(str(exc))

            data_prefix_len = len(self._data_prefix)
            for stored_key, _value in snapshot.iterator(prefix=self._data_prefix):
                data_keys.add(stored_key[data_prefix_len:])

            version_prefix_len = len(self._version_prefix)
            for stored_key, raw in snapshot.iterator(prefix=self._version_prefix):
                key = stored_key[version_prefix_len:]
                version_keys.add(key)
                try:
                    _decode_version_raw(raw, key)
                except CorruptionError as exc:
                    errors.append(str(exc))

            # Cross-check data/version pairing and receipt result chains.
            for key in data_keys:
                if key not in version_keys:
                    errors.append("data key %r has no version record" % (key,))
            for key in version_keys:
                if key not in data_keys:
                    errors.append("version record for %r has no data key" % (key,))

            current_versions = {}
            for key in data_keys & version_keys:
                raw = snapshot.get(self._version_key(key))
                current_versions[key] = _decode_version_raw(raw, key)

            for batch_id, receipt in receipts.items():
                if batch_id not in views:
                    errors.append("receipt for batch %r has no frozen view" % (batch_id,))
                elif views[batch_id] != receipt.view:
                    errors.append("receipt for batch %r does not match its frozen view" % (batch_id,))
                for key, result_version in receipt.versions.items():
                    current = current_versions.get(key)
                    if current is None:
                        errors.append(
                            "receipt %r records key %r but the data key is missing"
                            % (batch_id, key)
                        )
                    elif current < result_version:
                        errors.append(
                            "receipt %r records version %d for %r but current version is %d"
                            % (batch_id, result_version, key, current)
                        )

        pending_ids = tuple(
            sorted(batch_id for batch_id in views if batch_id not in receipts)
        )
        return CompareRecoveryReport(
            views=len(views),
            receipts=len(receipts),
            pending=len(pending_ids),
            data_keys=len(data_keys),
            version_keys=len(version_keys),
            pending_ids=pending_ids,
            errors=tuple(errors),
            elapsed=time.perf_counter() - started,
        )
