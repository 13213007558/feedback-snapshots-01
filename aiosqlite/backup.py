# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Cooperative, runtime-throttlable online SQLite backup.

``Connection.backup`` runs the complete SQLite online backup loop as a single
job on the connection worker thread.  While that job is in flight the worker
cannot drain its operation queue, so short requests queued behind a multi
megabyte copy wait for the whole backup to finish -- the head-of-line blocking
seen most clearly near completion, when the destination file already exists
but is not yet a usable database.

This module drives the raw SQLite Online Backup API
(``sqlite3_backup_init`` / ``_step`` / ``_finish``) one page slice at a time,
and every slice is executed as its own worker-thread job.  The worker returns
to its queue between slices, so ordinary queries keep advancing.  A
:class:`BackupControl` lets the caller lower the per-slice workload and add
yield gaps (or park the driver) while the source keeps being written.

The backup is always materialized at a private temporary path.  Only after
``sqlite3_backup_finish`` succeeds and ``PRAGMA integrity_check`` reports
``ok`` is the file atomically renamed to the caller's destination; the
published path therefore never exposes a partial or corrupt target.
"""

import asyncio
import ctypes
import ctypes.util
import logging
import os
import sqlite3
import threading
import time
import uuid
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional, Tuple, Union

__all__ = ["BackupControl", "BackupEvent", "BackupResult", "cooperative_backup"]

LOG = logging.getLogger("aiosqlite.backup")

SQLITE_OK = 0
SQLITE_ERROR = 1
SQLITE_BUSY = 5
SQLITE_LOCKED = 6
SQLITE_DONE = 101

SQLITE_OPEN_READONLY = 0x00000001
SQLITE_OPEN_READWRITE = 0x00000002
SQLITE_OPEN_CREATE = 0x00000004


def _load_sqlite_library() -> ctypes.CDLL:
    """Load the system SQLite shared library that exposes the backup API."""
    candidates = (
        "libsqlite3.so.0",
        "libsqlite3.so",
        "libsqlite3.dylib",
        "libsqlite3",
    )
    for name in candidates:
        try:
            return ctypes.CDLL(name)
        except OSError:
            continue
    found = ctypes.util.find_library("sqlite3")
    if found:
        return ctypes.CDLL(found)
    raise RuntimeError(
        "aiosqlite.backup could not load libsqlite3 with the online backup API"
    )


_sqlite = _load_sqlite_library()

_sqlite.sqlite3_open_v2.argtypes = [
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_int,
    ctypes.c_char_p,
]
_sqlite.sqlite3_open_v2.restype = ctypes.c_int

_sqlite.sqlite3_close_v2.argtypes = [ctypes.c_void_p]
_sqlite.sqlite3_close_v2.restype = ctypes.c_int

_sqlite.sqlite3_busy_timeout.argtypes = [ctypes.c_void_p, ctypes.c_int]
_sqlite.sqlite3_busy_timeout.restype = ctypes.c_int

_sqlite.sqlite3_errmsg.argtypes = [ctypes.c_void_p]
_sqlite.sqlite3_errmsg.restype = ctypes.c_char_p

_sqlite.sqlite3_backup_init.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_void_p,
    ctypes.c_char_p,
]
_sqlite.sqlite3_backup_init.restype = ctypes.c_void_p

_sqlite.sqlite3_backup_step.argtypes = [ctypes.c_void_p, ctypes.c_int]
_sqlite.sqlite3_backup_step.restype = ctypes.c_int

_sqlite.sqlite3_backup_finish.argtypes = [ctypes.c_void_p]
_sqlite.sqlite3_backup_finish.restype = ctypes.c_int

_sqlite.sqlite3_backup_remaining.argtypes = [ctypes.c_void_p]
_sqlite.sqlite3_backup_remaining.restype = ctypes.c_int

_sqlite.sqlite3_backup_pagecount.argtypes = [ctypes.c_void_p]
_sqlite.sqlite3_backup_pagecount.restype = ctypes.c_int


def _errmsg(handle: int) -> str:
    try:
        raw = _sqlite.sqlite3_errmsg(handle)
        return raw.decode("utf-8", "replace") if raw else "unknown sqlite error"
    except Exception:  # pragma: no cover - defensive
        return "unknown sqlite error"


def _open_database(path: str, flags: int, label: str) -> int:
    handle = ctypes.c_void_p()
    rc = _sqlite.sqlite3_open_v2(
        os.fsencode(path), ctypes.byref(handle), flags, None
    )
    value = handle.value or 0
    if rc != SQLITE_OK:
        message = _errmsg(value) if value else f"open failed rc={rc}"
        if value:
            with suppress(Exception):
                _sqlite.sqlite3_close_v2(value)
        raise sqlite3.DatabaseError(f"could not open backup {label} {path!r}: {message}")
    return value


def _fsync_directory(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


@dataclass
class BackupControl:
    """
    Runtime tuning handle for a :func:`cooperative_backup` run.

    All methods are safe to call from the event-loop thread while the backup
    coroutine is running.  The backup driver reads a snapshot of the tuning
    before each page slice; changing it never blocks the connection worker
    thread.

    ``throttle`` reduces the work performed per worker-thread slice (fewer
    pages) and inserts a yield gap between slices, leaving the worker queue
    free for short requests.  ``restore`` returns to full-speed slices.
    ``pause``/``resume`` provide a hard gate where no slices are scheduled.
    """

    FULL_PAGES: int = 256
    FULL_DELAY: float = 0.0
    THROTTLE_PAGES: int = 16
    THROTTLE_DELAY: float = 0.02

    def __init__(
        self,
        *,
        pages_per_slice: int = FULL_PAGES,
        delay: float = FULL_DELAY,
    ) -> None:
        self._lock = threading.Lock()
        self._pages = max(1, int(pages_per_slice))
        self._delay = max(0.0, float(delay))
        self._paused = False
        self._throttled = False

    def throttle(
        self,
        *,
        pages_per_slice: int = THROTTLE_PAGES,
        delay: float = THROTTLE_DELAY,
    ) -> None:
        """Temporarily lower backup workload and yield the worker queue."""
        with self._lock:
            self._pages = max(1, int(pages_per_slice))
            self._delay = max(0.0, float(delay))
            self._throttled = True
            self._paused = False

    def restore(
        self,
        *,
        pages_per_slice: Optional[int] = None,
        delay: Optional[float] = None,
    ) -> None:
        """Restore full-speed backup slices after a throttle episode."""
        with self._lock:
            self._pages = max(
                1, int(self.FULL_PAGES if pages_per_slice is None else pages_per_slice)
            )
            self._delay = max(
                0.0, float(self.FULL_DELAY if delay is None else delay)
            )
            self._throttled = False

    def pause(self) -> None:
        """Stop scheduling new slices until :meth:`resume`."""
        with self._lock:
            self._paused = True

    def resume(self) -> None:
        """Resume slice scheduling after :meth:`pause`."""
        with self._lock:
            self._paused = False

    @property
    def paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def throttled(self) -> bool:
        with self._lock:
            return self._throttled

    def tuning(self) -> Tuple[int, float, bool, str]:
        """Return ``(pages_per_slice, gap_delay, paused, mode)`` snapshot."""
        with self._lock:
            if self._paused:
                mode = "paused"
            elif self._throttled:
                mode = "throttle"
            else:
                mode = "full"
            return self._pages, self._delay, self._paused, mode


@dataclass
class BackupEvent:
    """Structured progress event emitted by a cooperative backup run."""

    kind: str
    ts: float
    wall: float
    rc: Optional[int] = None
    remaining: Optional[int] = None
    total: Optional[int] = None
    slices: int = 0
    mode: str = "full"
    message: str = ""


@dataclass
class BackupResult:
    """Successful, verified and atomically published backup."""

    path: Path
    temp_path: Path
    integrity: Optional[str]
    total_pages: int
    slices: int
    elapsed: float
    pid: int
    worker_tid: int


@dataclass
class _Session:
    """
    Raw backup handles owned by one cooperative run.

    Every ctypes call touching these handles is executed on the aiosqlite
    connection worker thread via ``Connection._execute`` jobs, so the SQLite
    connections stay thread-affine to that worker.
    """

    source_path: str
    temp_path: str
    final_path: str
    marker_path: Optional[str]
    marker_fd: Optional[int] = None
    src_db: int = 0
    dst_db: int = 0
    backup: int = 0
    total_pages: int = 0
    slices: int = 0
    worker_tid: int = 0
    last_phase: str = "full"


def _write_marker(session: _Session, token: str, **fields: Any) -> None:
    """
    Append a trace marker from the worker thread.

    The marker is a plain ``write(2)``-style syscall on the marker file
    descriptor; under ``strace -f -tt -s`` the worker TID's trace therefore
    carries the phase token and timestamp needed to correlate throttle,
    resume and completion.
    """
    fd = session.marker_fd
    if fd is None:
        return
    parts = [
        f"BKMARK {token}",
        f"pid={os.getpid()}",
        f"tid={threading.get_native_id()}",
        f"wall={time.time():.6f}",
    ]
    for key, value in fields.items():
        parts.append(f"{key}={value}")
    line = (" ".join(parts) + "\n").encode("utf-8", "replace")
    with suppress(OSError):
        os.write(fd, line)


def _main_database_path(connection: sqlite3.Connection) -> str:
    """Return the file path of the ``main`` database for a worker connection."""
    for row in connection.execute("PRAGMA database_list").fetchall():
        if len(row) >= 3 and row[1] == "main":
            return row[2] or ""
    return ""


def _open_session(
    source_path: str,
    temp_path: str,
    final_path: str,
    marker_path: Optional[str],
    busy_timeout_ms: int,
) -> _Session:
    session = _Session(
        source_path=source_path,
        temp_path=temp_path,
        final_path=final_path,
        marker_path=marker_path,
    )
    session.worker_tid = threading.get_native_id()

    if marker_path:
        session.marker_fd = os.open(
            marker_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644
        )

    _write_marker(
        session,
        "OPEN",
        source=source_path,
        temp=temp_path,
        final=final_path,
    )

    session.src_db = _open_database(source_path, SQLITE_OPEN_READONLY, "source")
    _sqlite.sqlite3_busy_timeout(session.src_db, int(busy_timeout_ms))

    session.dst_db = _open_database(
        temp_path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, "backup target"
    )
    _sqlite.sqlite3_busy_timeout(session.dst_db, int(busy_timeout_ms))

    backup = _sqlite.sqlite3_backup_init(
        session.dst_db, b"main", session.src_db, b"main"
    )
    if not backup:
        message = _errmsg(session.dst_db)
        with suppress(Exception):
            _sqlite.sqlite3_close_v2(session.dst_db)
        with suppress(Exception):
            _sqlite.sqlite3_close_v2(session.src_db)
        raise sqlite3.DatabaseError(f"sqlite3_backup_init failed: {message}")

    session.backup = backup
    session.total_pages = int(_sqlite.sqlite3_backup_pagecount(backup))
    _write_marker(session, "INIT", total=session.total_pages)
    return session


def _step_session(
    session: _Session, pages_per_slice: int, mode: str
) -> Tuple[int, int, int, int]:
    """Perform exactly one ``sqlite3_backup_step`` on the worker thread."""
    step_pages = -1 if pages_per_slice is None or pages_per_slice <= 0 else int(
        pages_per_slice
    )

    # Emit the phase boundary marker before the slice runs so the strace
    # timestamp marks the worker's transition into the new workload phase
    # (a full-pass convergence slice after resume can take a while under a
    # tracer).
    if mode in ("throttle", "full") and mode != session.last_phase:
        token = "THROTTLE" if mode == "throttle" else "RESUME"
        _write_marker(
            session,
            token,
            mode=mode,
            pages=step_pages,
            slices=session.slices + 1,
        )
        session.last_phase = mode

    rc = int(_sqlite.sqlite3_backup_step(session.backup, step_pages))
    remaining = int(_sqlite.sqlite3_backup_remaining(session.backup))
    total = int(_sqlite.sqlite3_backup_pagecount(session.backup))
    session.slices += 1

    if step_pages < 0 and rc in (SQLITE_OK, SQLITE_DONE):
        _write_marker(
            session,
            "CONVERGE",
            rc=rc,
            rem=remaining,
            total=total,
            slices=session.slices,
        )

    _write_marker(
        session,
        "STEP",
        n=session.slices,
        rc=rc,
        rem=remaining,
        total=total,
        mode=mode,
        pages=step_pages,
    )
    return rc, remaining, total, session.slices


def _finish_and_publish(session: _Session, verify: bool) -> dict:
    """Finish the backup, verify the target and atomically publish it."""
    finish_rc = int(_sqlite.sqlite3_backup_finish(session.backup))
    session.backup = 0
    if finish_rc != SQLITE_OK:
        raise sqlite3.DatabaseError(
            f"sqlite3_backup_finish failed with rc={finish_rc}: "
            f"{_errmsg(session.dst_db)}"
        )
    _write_marker(session, "FINISH", rc=finish_rc, slices=session.slices)

    rc_dst = int(_sqlite.sqlite3_close_v2(session.dst_db))
    session.dst_db = 0
    rc_src = int(_sqlite.sqlite3_close_v2(session.src_db))
    session.src_db = 0
    if rc_dst != SQLITE_OK or rc_src != SQLITE_OK:
        LOG.warning(
            "sqlite3_close_v2 returned dst=%s src=%s for backup session",
            rc_dst,
            rc_src,
        )

    integrity: Optional[str] = None
    if verify:
        check = sqlite3.connect(session.temp_path, timeout=30.0)
        try:
            row = check.execute("PRAGMA integrity_check").fetchone()
            integrity = str(row[0]) if row else None
            if integrity != "ok":
                raise sqlite3.DatabaseError(
                    f"backup target failed PRAGMA integrity_check: {integrity!r}"
                )
        finally:
            check.close()

    _write_marker(
        session,
        "VERIFY",
        integrity=integrity if integrity is not None else "skipped",
    )

    os.replace(session.temp_path, session.final_path)
    _fsync_directory(Path(session.final_path).parent)

    _write_marker(
        session,
        "PUBLISH",
        path=session.final_path,
        integrity=integrity if integrity is not None else "skipped",
    )
    _write_marker(
        session,
        "COMPLETE",
        slices=session.slices,
        total=session.total_pages,
        worker_tid=session.worker_tid,
    )

    if session.marker_fd is not None:
        with suppress(OSError):
            os.close(session.marker_fd)
        session.marker_fd = None

    return {
        "integrity": integrity,
        "slices": session.slices,
        "total_pages": session.total_pages,
        "worker_tid": session.worker_tid,
        "published": session.final_path,
    }


def _abort_session(session: _Session) -> None:
    """Release raw handles and remove the private partial target."""
    if session.backup:
        with suppress(Exception):
            _sqlite.sqlite3_backup_finish(session.backup)
        session.backup = 0
    for handle in (session.dst_db, session.src_db):
        if handle:
            with suppress(Exception):
                _sqlite.sqlite3_close_v2(handle)
    session.dst_db = 0
    session.src_db = 0
    if session.marker_fd is not None:
        with suppress(OSError):
            os.close(session.marker_fd)
        session.marker_fd = None
    with suppress(OSError):
        os.unlink(session.temp_path)


async def cooperative_backup(
    connection: "Any",
    destination: Union[str, os.PathLike],
    *,
    control: Optional[BackupControl] = None,
    pages_per_slice: Optional[int] = None,
    delay: Optional[float] = None,
    progress: Optional[Callable[[int, int, int], None]] = None,
    on_event: Optional[Callable[[BackupEvent], None]] = None,
    trace_path: Union[str, os.PathLike, None] = None,
    verify: bool = True,
    busy_timeout_ms: int = 5000,
    pause_tick: float = 0.005,
    max_busy_retries: int = 200,
) -> BackupResult:
    """
    Run a cooperative online backup of the connection's database.

    The backup is sliced into worker-thread jobs so queued requests on the
    same connection keep being served.  The run is driven by ``control``
    (see :class:`BackupControl`); the published ``destination`` path is only
    created after the copy is finished and verified.

    :param connection: an active :class:`aiosqlite.Connection`.
    :param destination: final path for the consistent backup database.
    :param control: optional runtime tuning handle; a default full-speed
        :class:`BackupControl` is created otherwise.
    :param pages_per_slice: initial slice size when ``control`` is omitted.
        ``0`` means one step copies every remaining page.
    :param delay: initial inter-slice yield gap in seconds.
    :param progress: optional ``progress(rc, remaining, total)`` callback
        invoked from the event-loop thread after each slice.
    :param on_event: optional callback receiving :class:`BackupEvent` records.
    :param trace_path: optional file path receiving worker-thread ``BKMARK``
        markers (useful for ``strace`` correlation).
    :param verify: run ``PRAGMA integrity_check`` on the target before publish.
    :param busy_timeout_ms: SQLite busy timeout for the backup's raw handles.
    :returns: a :class:`BackupResult` for the published, verified database.
    """
    if control is None:
        control = BackupControl(
            pages_per_slice=BackupControl.FULL_PAGES
            if pages_per_slice is None
            else pages_per_slice,
            delay=0.0 if delay is None else float(delay),
        )

    destination_path = Path(destination)
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = destination_path.with_name(
        f".{destination_path.name}.tmp-{os.getpid()}-{uuid.uuid4().hex[:10]}"
    )

    loop = asyncio.get_running_loop()
    started = loop.time()

    def emit(kind: str, **fields: Any) -> BackupEvent:
        event = BackupEvent(
            kind=kind,
            ts=loop.time() - started,
            wall=time.time(),
            **fields,
        )
        if on_event is not None:
            try:
                on_event(event)
            except Exception:  # noqa BLE001 - observability must not break backup
                LOG.exception("backup event callback raised")
        return event

    source_path = await connection._execute(
        _main_database_path, connection._connection
    )
    if not source_path:
        raise ValueError(
            "backup_cooperative() requires a file-backed database; "
            "use Connection.backup() for ':memory:' databases"
        )

    emit("start", message=f"source={source_path} destination={destination_path}")

    session = await connection._execute(
        _open_session,
        source_path,
        str(temp_path),
        str(destination_path),
        str(trace_path) if trace_path is not None else None,
        int(busy_timeout_ms),
    )

    busy_retries = 0
    prev_remaining: Optional[int] = None
    restarts = 0
    converge = False
    try:
        while True:
            pages, gap, paused, mode = control.tuning()

            if paused:
                emit("paused", mode=mode, slices=session.slices)
                await asyncio.sleep(pause_tick)
                continue

            # Under sustained source writes the Online Backup API restarts the
            # copy from page one whenever a committed write lands between
            # slices.  While the operator has throttled workload we honor the
            # small slices; once full speed is restored, a single all-pages
            # slice runs one complete pass as one worker job (the connection
            # queue cannot interleave another write on this thread during the
            # call), which converges the backup to SQLITE_DONE.
            eff_pages = 0 if (converge and mode == "full") else pages

            rc, remaining, total, slices = await connection._execute(
                _step_session, session, eff_pages, mode
            )
            emit(
                "step",
                rc=rc,
                remaining=remaining,
                total=total,
                slices=slices,
                mode=mode,
            )

            if progress is not None:
                try:
                    progress(rc, remaining, total)
                except Exception:  # noqa BLE001
                    LOG.exception("backup progress callback raised")

            if rc == SQLITE_DONE:
                break

            if rc in (SQLITE_BUSY, SQLITE_LOCKED):
                busy_retries += 1
                if busy_retries > max_busy_retries:
                    raise sqlite3.OperationalError(
                        "backup step stayed locked after "
                        f"{busy_retries} retries (rc={rc})"
                    )
                emit(
                    "busy",
                    rc=rc,
                    remaining=remaining,
                    total=total,
                    slices=slices,
                    mode=mode,
                )
                await asyncio.sleep(min(0.02 * busy_retries, 0.1))
                continue

            if rc != SQLITE_OK:
                detail = _errmsg(session.src_db) or _errmsg(session.dst_db)
                raise sqlite3.DatabaseError(
                    f"sqlite3_backup_step failed with rc={rc} ({detail})"
                )

            busy_retries = 0

            if (
                prev_remaining is not None
                and remaining > prev_remaining
            ):
                restarts += 1
                converge = True
                emit(
                    "restart",
                    rc=rc,
                    remaining=remaining,
                    total=total,
                    slices=slices,
                    mode=mode,
                    message=(
                        f"source write restarted the backup "
                        f"(restart #{restarts}); convergence pass armed"
                    ),
                )
            prev_remaining = remaining

            if converge and mode == "full":
                emit(
                    "converge",
                    remaining=remaining,
                    total=total,
                    slices=slices,
                    message="running one full-pass slice to finish the copy",
                )
                # The next iteration uses eff_pages=0 (all remaining pages).
                await asyncio.sleep(0)
            elif gap > 0:
                await asyncio.sleep(gap)
            else:
                # Yield once so queued short requests can run between slices.
                await asyncio.sleep(0)

        info = await connection._execute(_finish_and_publish, session, bool(verify))
    except BaseException:
        with suppress(Exception):
            await connection._execute(_abort_session, session)
        raise

    elapsed = loop.time() - started
    result = BackupResult(
        path=destination_path,
        temp_path=temp_path,
        integrity=info["integrity"],
        total_pages=info["total_pages"],
        slices=info["slices"],
        elapsed=elapsed,
        pid=os.getpid(),
        worker_tid=info["worker_tid"],
    )
    emit(
        "done",
        rc=SQLITE_DONE,
        total=result.total_pages,
        slices=result.slices,
        mode=mode,
        message=f"elapsed={elapsed:.4f}s published={result.path}",
    )
    return result
