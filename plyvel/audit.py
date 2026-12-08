"""
Consistent snapshot leases and long-lived audit cursors for Plyvel.

Background
----------
A slow audit scan over an offline queue must read one point-in-time view
while other threads/processes keep putting new values, deleting keys and
running compactions.  In LevelDB (and therefore Plyvel):

* a ``plyvel.Snapshot`` registers a sequence number with the DB; the native
  iterator created from it pins that sequence for its whole lifetime;
* a native iterator also pins the ``Version`` (and the immutable table
  files) it was created from, so files that a later compaction makes
  obsolete stay on disk (and open) until that iterator is destroyed;
* LevelDB deletes obsolete table files inside its obsolete-file sweep,
  which only runs at the end of a compaction, flush or DB open.  Closing
  the last cursor releases the pinned version but does *not* by itself
  schedule a sweep -- this is why old files can remain on disk for a long
  time after an audit ends.

The failure mode reported from production is an application that returns
its snapshot handle to a caller and closes it early, while a paged audit
cursor keeps creating reads/iterators from the live DB; later pages then
observe newer values and the scan is no longer a consistent audit.

This module enforces the lifetime rule at the API boundary:

* :class:`SnapshotLease` owns exactly one ``plyvel.Snapshot`` for the whole
  scan.  Iterators used by an audit are created from that lease and are
  tracked; the raw snapshot is never handed to application code that could
  release it independently.
* :class:`AuditCursor` is a single streaming scan over one leased snapshot
  (no per-page iterator re-creation), so every row belongs to the same
  frozen sequence.
* :meth:`SnapshotLease.close` closes child cursors/iterators *first* and
  releases the snapshot afterwards.  ``close()`` is idempotent; closing
  twice is a no-op and operations on a closed lease/cursor raise
  ``RuntimeError`` with a clear message.
* :class:`LeaseRegistry` tracks live leases and can wait for all audit
  cursors to be collected.
* :func:`reclaim_candidates` runs an explicit bounded compaction over the
  audited range (which triggers the obsolete-file sweep) and polls until
  the pinned candidate files disappear, with a caller-supplied deadline
  (the acceptance criterion is 2 seconds).

The module is pure Python on top of the public Plyvel API.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator as TypingIterator, Iterable

import plyvel

__all__ = [
    "AuditError",
    "ReclaimTimeout",
    "byte_increment",
    "prefix_bounds",
    "list_table_files",
    "find_open_table_files",
    "wait_for_files_released",
    "reclaim_candidates",
    "LeaseRegistry",
    "SnapshotLease",
    "AuditCursor",
    "OfflineAuditQueue",
    "percentile",
    "LatencyRecorder",
    "audit_scan",
]


class AuditError(RuntimeError):
    """Base class for audit-lease lifecycle errors."""


class ReclaimTimeout(AuditError):
    """Raised when pinned candidate files are not released in time."""


_lease_counter = 0
_cursor_counter = 0
_counter_lock = threading.Lock()


def _next_lease_label() -> str:
    global _lease_counter
    with _counter_lock:
        _lease_counter += 1
        return "snapshot-lease-%d" % _lease_counter


def _next_cursor_label() -> str:
    global _cursor_counter
    with _counter_lock:
        _cursor_counter += 1
        return "audit-cursor-%d" % _cursor_counter


def byte_increment(data: bytes) -> bytes | None:
    """Return the lexicographic successor of a byte-string prefix.

    The last byte that is not ``0xff`` is incremented and any trailing
    ``0xff`` bytes are dropped, matching Plyvel's internal helper.  Returns
    ``None`` when every byte is ``0xff`` (no finite upper bound).
    """
    buf = bytearray(data)
    for index in range(len(buf) - 1, -1, -1):
        if buf[index] != 0xFF:
            buf[index] += 1
            return bytes(buf[: index + 1])
    return None


def prefix_bounds(prefix: bytes) -> tuple[bytes, bytes | None]:
    """Return ``(start, stop)`` for an exclusive-stop prefix scan."""
    if not isinstance(prefix, (bytes, bytearray)):
        raise TypeError("prefix must be bytes")
    prefix = bytes(prefix)
    return prefix, byte_increment(prefix)


def list_table_files(db_path: str) -> list[str]:
    """List absolute paths of LevelDB table files (``.ldb``/``.sst``)."""
    names: list[str] = []
    try:
        entries = os.listdir(db_path)
    except FileNotFoundError:
        return names
    for name in entries:
        if name.endswith(".ldb") or name.endswith(".sst"):
            names.append(os.path.join(db_path, name))
    names.sort()
    return names


def find_open_table_files(
    db_path: str, *, use_lsof: bool = True
) -> dict[int, set[str]]:
    """Return ``{pid: {table basename, ...}}`` for processes holding tables.

    Best-effort and cross-platform: uses ``lsof`` when available (macOS and
    Linux), otherwise scans ``/proc/<pid>/fd`` on Linux.  Files that have
    been unlinked but are still open are reported under their basename with
    a ``(deleted)`` marker stripped here; callers mainly use this as
    supporting "file occupation" evidence.
    """
    target = os.path.abspath(db_path)
    holders: dict[int, set[str]] = {}

    def add(pid: int, path: str) -> None:
        if target not in os.path.abspath(os.path.dirname(path)) and not path.startswith(
            target + os.sep
        ):
            return
        base = os.path.basename(path)
        if base.endswith(".ldb") or base.endswith(".sst"):
            holders.setdefault(pid, set()).add(base)

    if use_lsof:
        import shutil
        import subprocess

        lsof = shutil.which("lsof")
        if lsof:
            try:
                proc = subprocess.run(
                    [lsof, "-n", "-P", "+D", target],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                proc = None
            if proc is not None and proc.returncode in (0, 1):
                for line in proc.stdout.splitlines()[1:]:
                    parts = line.split()
                    if len(parts) < 9:
                        continue
                    try:
                        pid = int(parts[1])
                    except ValueError:
                        continue
                    path = parts[-1]
                    if path.endswith("(deleted)"):
                        path = path[: -len("(deleted)")].rstrip()
                    add(pid, path)
                return holders

    proc_root = "/proc"
    if os.path.isdir(proc_root):
        for pid_name in os.listdir(proc_root):
            if not pid_name.isdigit():
                continue
            fd_dir = os.path.join(proc_root, pid_name, "fd")
            try:
                fds = os.listdir(fd_dir)
            except OSError:
                continue
            for fd_name in fds:
                try:
                    link = os.readlink(os.path.join(fd_dir, fd_name))
                except OSError:
                    continue
                add(int(pid_name), link)
    return holders


def wait_for_files_released(
    db_path: str,
    candidates: Iterable[str],
    *,
    timeout: float = 2.0,
    poll_interval: float = 0.01,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> float:
    """Poll until every candidate table basename is gone.

    Returns the elapsed seconds.  Raises :class:`ReclaimTimeout` when the
    deadline (default 2 seconds, matching the acceptance criterion) expires.
    """
    wanted = {os.path.basename(name) for name in candidates}
    start = clock()
    deadline = start + timeout
    while True:
        present = {os.path.basename(path) for path in list_table_files(db_path)}
        if not (wanted & present):
            return clock() - start
        remaining = wanted & present
        now = clock()
        if now >= deadline:
            raise ReclaimTimeout(
                "candidate files still present after %.3fs: %s"
                % (timeout, sorted(remaining)[:10])
            )
        sleep(min(poll_interval, max(0.0, deadline - clock())))


@dataclass
class ReclaimResult:
    sweep_seconds: float
    release_seconds: float
    candidates: tuple[str, ...]
    remaining: tuple[str, ...] = ()

    @property
    def total_seconds(self) -> float:
        return self.sweep_seconds + self.release_seconds


def reclaim_candidates(
    db: "plyvel.DB",
    db_path: str,
    candidates: Iterable[str],
    ranges: Iterable[tuple[bytes, bytes | None]] = (),
    *,
    timeout: float = 2.0,
    poll_interval: float = 0.01,
) -> ReclaimResult:
    """Trigger the obsolete-file sweep and wait for candidate release.

    Closing an audit cursor only drops the pinned ``Version``; LevelDB's
    :func:`DeleteObsoleteFiles` sweep runs at compaction/flush/open time.
    A bounded ``CompactRange`` over the audited ranges performs that sweep
    deterministically.  The sweep deletes *all* files that are no longer
    referenced by any live version, not just files in ``ranges``.
    """
    candidate_tuple = tuple(candidates)
    sweep_start = time.monotonic()
    for start, stop in ranges:
        db.compact_range(start=start, stop=stop)
    sweep_seconds = time.monotonic() - sweep_start

    release_start = time.monotonic()
    try:
        wait_for_files_released(
            db_path,
            candidate_tuple,
            timeout=timeout,
            poll_interval=poll_interval,
        )
    except ReclaimTimeout as exc:
        present = {os.path.basename(p) for p in list_table_files(db_path)}
        remaining = tuple(sorted(set(candidate_tuple) & present))
        raise ReclaimTimeout(str(exc)) from exc
    release_seconds = time.monotonic() - release_start
    return ReclaimResult(
        sweep_seconds=sweep_seconds,
        release_seconds=release_seconds,
        candidates=candidate_tuple,
        remaining=(),
    )


class LeaseRegistry:
    """Thread-safe bookkeeping for live :class:`SnapshotLease` objects.

    The registry is optional but lets an application (and the acceptance
    harness) prove that every old cursor/lease has been collected before it
    expects file reclamation.
    """

    def __init__(self, name: str = "audit") -> None:
        self.name = name
        self._lock = threading.RLock()
        self._leases: set[SnapshotLease] = set()

    def _register(self, lease: "SnapshotLease") -> None:
        with self._lock:
            self._leases.add(lease)

    def _unregister(self, lease: "SnapshotLease") -> None:
        with self._lock:
            self._leases.discard(lease)

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for lease in self._leases if not lease.closed)

    def active_labels(self) -> list[str]:
        with self._lock:
            return [lease.label for lease in self._leases if not lease.closed]

    def snapshot(self) -> list["SnapshotLease"]:
        with self._lock:
            return [lease for lease in self._leases if not lease.closed]

    def wait_drained(
        self, *, timeout: float = 5.0, poll_interval: float = 0.01
    ) -> bool:
        """Wait until no lease is open.  Returns ``True`` if drained."""
        deadline = time.monotonic() + timeout
        while self.active_count() > 0:
            if time.monotonic() >= deadline:
                return False
            time.sleep(poll_interval)
        return True

    def __repr__(self) -> str:
        return "<LeaseRegistry %r active=%d>" % (self.name, self.active_count())


class SnapshotLease:
    """Owns one Plyvel snapshot for the lifetime of an audit scan.

    Instances are created via :meth:`OfflineAuditQueue.audit_lease`,
    :func:`audit_scan`, or directly.  The lease is the *single* owner of the
    underlying ``plyvel.Snapshot``; application code should create
    :class:`AuditCursor` objects from it instead of touching
    :attr:`snapshot` and closing it independently.
    """

    def __init__(
        self,
        db: "plyvel.DB",
        *,
        label: str | None = None,
        registry: LeaseRegistry | None = None,
        snapshot: "plyvel.Snapshot | None" = None,
    ) -> None:
        if db is None or getattr(db, "closed", False):
            raise RuntimeError("cannot create snapshot lease on a closed database")
        self._db = db
        self._registry = registry
        self.label = label or _next_lease_label()
        self._lock = threading.RLock()
        self._closed = False
        self._snapshot = snapshot if snapshot is not None else db.snapshot()
        self._cursors: weakref.WeakSet[AuditCursor] = weakref.WeakSet()
        self._native_iterators: weakref.WeakSet[Any] = weakref.WeakSet()
        self.created_at = time.monotonic()
        if registry is not None:
            registry._register(self)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def snapshot(self) -> "plyvel.Snapshot":
        """The wrapped Plyvel snapshot.  Do not close it directly."""
        return self._snapshot

    @property
    def registry(self) -> LeaseRegistry | None:
        return self._registry

    def _ensure_open(self) -> None:
        if self._closed or self._snapshot is None:
            raise RuntimeError("snapshot lease %r is closed" % self.label)

    def get(self, key: bytes, default: Any = None) -> Any:
        """Point read against the leased frozen snapshot."""
        self._ensure_open()
        return self._snapshot.get(key, default)

    def create_iterator(self, **kwargs: Any) -> Any:
        """Create a raw Plyvel iterator bound to this lease's snapshot.

        The iterator is tracked so :meth:`close` releases it deterministically.
        Prefer :class:`AuditCursor` for full scans.
        """
        self._ensure_open()
        iterator = self._snapshot.iterator(**kwargs)
        with self._lock:
            self._native_iterators.add(iterator)
        return iterator

    def _register_cursor(self, cursor: "AuditCursor") -> None:
        with self._lock:
            self._cursors.add(cursor)

    def _unregister_cursor(self, cursor: "AuditCursor") -> None:
        # WeakSet discards automatically; the hook exists for symmetry and
        # for future strong tracking.
        return None

    def close(self) -> bool:
        """Release all child cursors/iterators and then the snapshot.

        Idempotent: the first call performs shutdown and returns ``True``;
        subsequent calls are no-ops returning ``False``.  Child handles are
        closed before the snapshot so no iterator outlives its view.
        """
        with self._lock:
            if self._closed:
                return False
            self._closed = True

            for cursor in list(self._cursors):
                with contextlib.suppress(Exception):
                    cursor.close()
            self._cursors.clear()

            for iterator in list(self._native_iterators):
                close = getattr(iterator, "close", None)
                if close is not None:
                    with contextlib.suppress(Exception):
                        close()
            self._native_iterators.clear()

            snapshot = self._snapshot
            self._snapshot = None
        if snapshot is not None:
            with contextlib.suppress(Exception):
                snapshot.close()

        if self._registry is not None:
            self._registry._unregister(self)
        return True

    def __enter__(self) -> "SnapshotLease":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return "<SnapshotLease %r %s>" % (self.label, state)


class AuditCursor:
    """A streaming, consistently-snapshotted audit cursor.

    The cursor wraps a *single* native Plyvel iterator created from the
    lease's snapshot.  Rows are yielded in key order (forward by default);
    because the native iterator is bound to one snapshot sequence and pins
    the backing Version, background writes, deletes and compactions cannot
    change what the scan observes.

    Lifecycle:

    * :meth:`close` closes the native iterator and detaches from the lease;
      it is idempotent (repeat calls return ``False``).
    * Iterating or calling :func:`next` after close raises ``RuntimeError``.
    * Closing the owning :class:`SnapshotLease` closes the cursor as well.
    """

    def __init__(
        self,
        lease: SnapshotLease,
        *,
        start: bytes | None = None,
        stop: bytes | None = None,
        prefix: bytes | None = None,
        reverse: bool = False,
        label: str | None = None,
        **iterator_kwargs: Any,
    ) -> None:
        if not isinstance(lease, SnapshotLease):
            raise TypeError("AuditCursor requires a SnapshotLease")
        self._lease = lease
        self.label = label or _next_cursor_label()
        self._lock = threading.Lock()
        self._closed = False
        self.rows_read = 0
        self._native = lease.create_iterator(
            start=start,
            stop=stop,
            prefix=prefix,
            reverse=reverse,
            **iterator_kwargs,
        )
        lease._register_cursor(self)

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def lease(self) -> SnapshotLease:
        return self._lease

    def __iter__(self) -> "AuditCursor":
        return self

    def __next__(self) -> tuple[bytes, bytes]:
        with self._lock:
            if self._closed or self._native is None:
                raise RuntimeError("audit cursor %r is closed" % self.label)
            native = self._native
        try:
            row = next(native)
        except StopIteration:
            raise
        self.rows_read += 1
        return row

    def close(self) -> bool:
        """Close the native iterator.  Idempotent; returns whether it closed."""
        with self._lock:
            if self._closed:
                return False
            self._closed = True
            native = self._native
            self._native = None
        if native is not None:
            with contextlib.suppress(Exception):
                native.close()
        return True

    def __enter__(self) -> "AuditCursor":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self.close()
        return False

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return "<AuditCursor %r %s rows=%d>" % (self.label, state, self.rows_read)


@contextlib.contextmanager
def audit_scan(
    db: "plyvel.DB",
    *,
    prefix: bytes | None = None,
    start: bytes | None = None,
    stop: bytes | None = None,
    registry: LeaseRegistry | None = None,
    lease_label: str | None = None,
    cursor_label: str | None = None,
) -> TypingIterator[AuditCursor]:
    """Context manager yielding an :class:`AuditCursor` plus its lease.

    The lease is owned by the context and closed on exit (child cursor
    first).  Example::

        with audit_scan(db, prefix=b"queue:msg:") as cursor:
            for key, value in cursor:
                audit(key, value)
    """
    registry = registry or LeaseRegistry("audit-scan")
    lease = SnapshotLease(db, label=lease_label, registry=registry)
    cursor: AuditCursor | None = None
    try:
        cursor = AuditCursor(
            lease, prefix=prefix, start=start, stop=stop, label=cursor_label
        )
        yield cursor
    finally:
        if cursor is not None:
            cursor.close()
        lease.close()


class OfflineAuditQueue:
    """Minimal offline-queue domain helper used by the acceptance scenario.

    Key layout:

    * ``queue:msg:<8-digit id>`` -- queued message payloads;
    * ``queue:hot`` -- hot key served by the online read path;
    * ``conf:<writer>:k<5-digit seq>`` -- synchronously confirmed writes
      whose durability across processes is checked.

    The online serving path uses the live DB directly (ordinary point
    reads); only the slow audit path uses snapshot leases.
    """

    MESSAGE_PREFIX = b"queue:msg:"
    HOT_KEY = b"queue:hot"
    CONFIRMED_PREFIX = b"conf:"

    def __init__(self, db: "plyvel.DB", registry: LeaseRegistry | None = None) -> None:
        self.db = db
        self.registry = registry or LeaseRegistry("offline-queue")

    def message_key(self, message_id: int) -> bytes:
        return self.MESSAGE_PREFIX + ("%08d" % message_id).encode("ascii")

    def publish(self, message_id: int, payload: bytes, *, sync: bool = False) -> None:
        self.db.put(self.message_key(message_id), payload, sync=sync)

    def acknowledge(self, message_id: int) -> None:
        self.db.delete(self.message_key(message_id))

    def hot_get(self) -> bytes | None:
        return self.db.get(self.HOT_KEY)

    def set_hot(self, value: bytes, *, sync: bool = False) -> None:
        self.db.put(self.HOT_KEY, value, sync=sync)

    def confirmed_key(self, writer_id: int, sequence: int) -> bytes:
        return b"conf:w%d:k%05d" % (writer_id, sequence)

    def write_confirmed(
        self, writer_id: int, sequence: int, value: bytes, *, sync: bool = True
    ) -> bytes:
        key = self.confirmed_key(writer_id, sequence)
        self.db.put(key, value, sync=sync)
        return key

    def audit_lease(self, *, label: str | None = None) -> SnapshotLease:
        return SnapshotLease(self.db, label=label, registry=self.registry)

    def audit_cursor(
        self,
        lease: SnapshotLease | None = None,
        *,
        prefix: bytes = MESSAGE_PREFIX,
        label: str | None = None,
    ) -> tuple[SnapshotLease, AuditCursor]:
        lease = lease or self.audit_lease(label="queue-audit-lease")
        cursor = AuditCursor(lease, prefix=prefix, label=label or "queue-audit-cursor")
        return lease, cursor


def percentile(samples: list[float] | tuple[float, ...], pct: float) -> float:
    """Nearest-rank percentile for a sequence of numeric samples."""
    if not samples:
        raise ValueError("cannot compute percentile of empty sample set")
    ordered = sorted(samples)
    if pct <= 0:
        return ordered[0]
    if pct >= 100:
        return ordered[-1]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    fraction = rank - low
    return ordered[low] * (1.0 - fraction) + ordered[high] * fraction


@dataclass
class LatencyRecorder:
    """Collects per-operation latencies in seconds and reports percentiles."""

    samples: list[float] = field(default_factory=list)
    clock: Callable[[], float] = time.perf_counter

    def record(self, seconds: float) -> None:
        self.samples.append(seconds)

    def time(self, operation: Callable[[], Any]) -> Any:
        start = self.clock()
        try:
            return operation()
        finally:
            self.samples.append(self.clock() - start)

    def summary(self) -> dict[str, float]:
        if not self.samples:
            return {"count": 0}
        return {
            "count": len(self.samples),
            "p50_us": percentile(self.samples, 50) * 1e6,
            "p95_us": percentile(self.samples, 95) * 1e6,
            "p99_us": percentile(self.samples, 99) * 1e6,
            "p999_us": percentile(self.samples, 99.9) * 1e6,
            "max_us": max(self.samples) * 1e6,
            "mean_us": (sum(self.samples) / len(self.samples)) * 1e6,
        }
