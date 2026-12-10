#
#  Another Python Sqlite Wrapper
#
#  Crash-safe, point-in-time consistent online backups with explicit
#  delivery state.
#
#  See the accompanying LICENSE file.
#

"""Consistent, crash-safe backup orchestration for APSW/SQLite databases.

The :class:`apsw.Backup` object is a thin wrapper around the SQLite Online
Backup API (``sqlite3_backup_*``).  A correctly completed backup is always a
transactionally consistent image of *one* commit point that really existed in
the source database; SQLite restarts the page copy when a concurrent writer
invalidates already copied pages.

The field failure described for this module is therefore at the *delivery
boundary*, not inside the page copy itself:

* a segmented copy is written straight to the final destination path, so an
  abnormal exit leaves a file that opens but contains pages from several
  commit points (for example report pages and business confirmations tagged
  with different checkout batches);
* success is declared before the final step has completed, the destination
  transaction committed and the reopened copy cross-checked;
* unfinished candidates sit at (or next to) the deliverable path with no
  explicit state, so operators or automated readers pick them up;
* the backup itself checkpoints or changes the source journal mode and moves
  the snapshot that a long-lived old reader is still using.

This module adds the missing orchestration around the Online Backup API:

1. **One pinned source point.**  A single read transaction is opened on the
   source connection that is handed to the backup before the first step and
   kept until verification finishes.  In WAL mode every segmented step then
   reads the same frozen snapshot, so the multi-step copy cannot straddle
   commits and the backup never has to restart.  The point is identified with
   an optional ``point_sql`` marker query (for example the latest committed
   checkout sequence).
2. **Bounded, yielding copies.**  Each :meth:`Backup.step` copies at most
   ``chunk_pages`` pages; per-connection page caches are capped and ``mmap``
   is disabled.  A short pause between chunks lets concurrent writers run,
   keeping the extra resident memory and write latency impact small for a
   32 MiB source.
3. **Staging plus a durable state machine.**  The copy is written inside a
   per-attempt work directory (``.<destination>.backup-work/<pid>-<nonce>/``)
   as ``staging.db`` with an atomically updated ``state.json``
   (``started -> copying -> verifying -> complete -> published`` or
   ``failed``).  The final destination path is never written directly.
4. **Verification gate.**  Before publication the staged copy is normalized
   to rollback-journal mode (a single self-contained file), reopened and
   checked with ``PRAGMA integrity_check`` plus caller supplied checks.  The
   built-in :func:`correlation_check` enforces that the reconciliation rows,
   report pages and confirmed transactions share exactly the same checkout
   batch set in the copy *and* match the pinned source readings.
5. **Atomic publication and manifest.**  Only after every check passes is the
   staging file atomically ``os.replace``-ed onto the destination and a
   ``<destination>.manifest.json`` written with the source point, checks and
   a streaming SHA-256 of the delivered file.  A crash at any earlier point
   leaves the previous good destination (if any) untouched and an explicitly
   classified incomplete candidate in the work directory.
6. **Recovery and inspection.**  :func:`scan_candidates`,
   :func:`recover_work` and :func:`inspect_file` classify leftover candidates
   (running / interrupted / complete-unpublished / failed) and validate an
   arbitrary file against integrity and correlation rules, so a readable but
   mismatched leftover is never mistaken for a deliverable.

Typical usage::

    from apsw.consistent_backup import consistent_backup, reconciliation_check

    result = consistent_backup(
        "report.db",
        "backups/report-20261210.db",
        point_sql="SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1",
        check=reconciliation_check(
            reconcile_table="checkout_batches",
            page_table="report_pages",
            transaction_table="confirmed_transactions",
        ),
    )
    print(result.destination, result.point.value, result.sha256)

The module also has a small command line interface:

``python -m apsw.consistent_backup backup source.db dest.db \\
    --point-sql "SELECT batch_no FROM commit_marker ORDER BY seq DESC LIMIT 1" \\
    --group checkout_batches:batch_no --group report_pages:batch_no \\
    --group confirmed_transactions:batch_no``
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Sequence
from typing import Any

import apsw

__all__ = [
    "STATE_STARTED",
    "STATE_COPYING",
    "STATE_VERIFYING",
    "STATE_COMPLETE",
    "STATE_PUBLISHED",
    "STATE_FAILED",
    "STATE_INTERRUPTED",
    "CANDIDATE_RUNNING",
    "CANDIDATE_INTERRUPTED",
    "CANDIDATE_COMPLETE_UNPUBLISHED",
    "CANDIDATE_FAILED",
    "CANDIDATE_UNKNOWN",
    "CANDIDATE_PUBLISHED",
    "FORMAT_ID",
    "PointRef",
    "BackupResult",
    "CandidateInfo",
    "CandidateReport",
    "ConsistentBackupError",
    "BackupVerificationError",
    "BackupStateError",
    "quote_identifier",
    "correlation_check",
    "reconciliation_check",
    "consistent_backup",
    "inspect_file",
    "scan_candidates",
    "recover_work",
    "main",
]

# State machine statuses persisted in ``state.json``.
STATE_STARTED = "started"
STATE_COPYING = "copying"
STATE_VERIFYING = "verifying"
STATE_COMPLETE = "complete"
STATE_PUBLISHED = "published"
STATE_FAILED = "failed"
# Synthesized by recovery when a work directory was left by a dead process.
STATE_INTERRUPTED = "interrupted"

# Classification returned by :func:`scan_candidates`.
CANDIDATE_RUNNING = "running"
CANDIDATE_INTERRUPTED = "interrupted"
CANDIDATE_COMPLETE_UNPUBLISHED = "complete_unpublished"
CANDIDATE_FAILED = "failed"
CANDIDATE_UNKNOWN = "unknown"
CANDIDATE_PUBLISHED = "published"

FORMAT_ID = "apsw-consistent-backup/1"
STATE_FILENAME = "state.json"
STAGING_DB_NAME = "staging.db"
WORK_DIR_SUFFIX = ".backup-work"
QUARANTINE_SUFFIX = ".backup-quarantine"
MANIFEST_SUFFIX = ".manifest.json"

DEFAULT_CHUNK_PAGES = 64
DEFAULT_YIELD_SECONDS = 0.001
DEFAULT_BUSY_TIMEOUT_MS = 8000
DEFAULT_CACHE_PAGES = 128
HASH_CHUNK_BYTES = 256 * 1024

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_INTEGRITY_PRAGMAS = {"integrity_check", "quick_check"}


class ConsistentBackupError(apsw.Error):
    """Base class for consistent backup orchestration failures."""


class BackupVerificationError(ConsistentBackupError):
    """The staged copy failed integrity or cross-table correlation checks."""


class BackupStateError(ConsistentBackupError):
    """A backup candidate is in a state that cannot be delivered or recovered."""


@dataclasses.dataclass(frozen=True)
class PointRef:
    """Identifies the single source commit point captured by a backup.

    ``value`` is the (JSON serializable) result of the caller supplied
    ``point_sql`` marker query executed inside the pinned snapshot.
    """

    sql: str | None
    value: Any = None
    columns: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {"sql": self.sql, "columns": list(self.columns), "value": _json_safe(self.value)}


@dataclasses.dataclass
class BackupResult:
    """Outcome of :func:`consistent_backup`."""

    ok: bool
    status: str
    destination: pathlib.Path
    work_dir: pathlib.Path
    manifest_path: pathlib.Path | None = None
    staging_path: pathlib.Path | None = None
    point: PointRef | None = None
    page_count: int = 0
    chunks: int = 0
    bytes: int = 0
    sha256: str | None = None
    elapsed_seconds: float = 0.0
    journal_mode: str | None = None
    checks: list[str] = dataclasses.field(default_factory=list)
    manifest: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        for key in ("destination", "work_dir", "manifest_path", "staging_path"):
            if data.get(key) is not None:
                data[key] = str(data[key])
        if self.point is not None:
            data["point"] = self.point.to_json()
        return data


@dataclasses.dataclass(frozen=True)
class CandidateInfo:
    """A leftover backup attempt discovered under a work directory."""

    destination: str
    work_root: str
    attempt_dir: str
    classification: str
    status: str | None
    pid: int | None
    staging_path: str | None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class CandidateReport:
    """Validation result for an arbitrary SQLite file."""

    path: str
    exists: bool
    openable: bool = False
    integrity_ok: bool | None = None
    integrity_rows: list[str] = dataclasses.field(default_factory=list)
    correlation_ok: bool | None = None
    correlation_detail: dict[str, Any] = dataclasses.field(default_factory=dict)
    manifest: dict[str, Any] | None = None
    manifest_ok: bool | None = None
    sha256: str | None = None
    errors: list[str] = dataclasses.field(default_factory=list)

    @property
    def deliverable(self) -> bool:
        """True only when the file opens, passes integrity and correlation,
        and any sidecar manifest agrees with the actual file."""
        return (
            self.exists
            and self.openable
            and self.integrity_ok is True
            and self.correlation_ok is not False
            and self.manifest_ok is not False
        )

    def to_dict(self) -> dict[str, Any]:
        data = dataclasses.asdict(self)
        data["deliverable"] = self.deliverable
        return data


Check = Callable[[apsw.Connection, apsw.Connection, PointRef | None], None]


def _json_safe(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_b64__": __import__("base64").b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (tuple, list)):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    return value


def quote_identifier(name: str) -> str:
    """Quote a SQL identifier after a strict allow-list check."""
    if not isinstance(name, str) or not _IDENT_RE.match(name):
        raise ConsistentBackupError(f"unsafe SQL identifier: {name!r}")
    return '"' + name.replace('"', '""') + '"'


def _fsync_directory(directory: pathlib.Path) -> None:
    try:
        fd = os.open(str(directory), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        # Some platforms/filesystems do not support directory fsync; the
        # atomic rename itself still gives same-directory atomicity.
        pass
    finally:
        os.close(fd)


def _remove_empty_dir(directory: pathlib.Path) -> None:
    try:
        directory.rmdir()
    except OSError:
        pass


def _atomic_write_json(path: pathlib.Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".state-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _tune_connection(connection: apsw.Connection, busy_timeout_ms: int, cache_pages: int) -> None:
    connection.pragma("busy_timeout", int(busy_timeout_ms))
    # Bound the pager cache so a 32 MiB copy cannot grow a large page cache.
    connection.pragma("cache_size", int(cache_pages))
    connection.pragma("mmap_size", 0)


def _read_point(connection: apsw.Connection, point_sql: str) -> PointRef:
    cursor = connection.execute(point_sql)
    row = cursor.fetchone()
    if row is None:
        return PointRef(sql=point_sql, value=None)
    if len(row) == 1:
        value: Any = row[0]
    else:
        value = list(row)
    return PointRef(sql=point_sql, value=_json_safe(value))


def _run_integrity(connection: apsw.Connection, pragma_name: str) -> list[str]:
    if pragma_name not in _INTEGRITY_PRAGMAS:
        raise ConsistentBackupError(f"unsupported integrity pragma: {pragma_name!r}")
    rows = [str(row[0]) for row in connection.execute(f"PRAGMA {pragma_name}")]
    if not rows or rows[0] != "ok":
        raise BackupVerificationError(
            f"{pragma_name} failed for staged backup: {'; '.join(rows[:10]) or 'no result'}"
        )
    return rows


def _group_key(table: str, column: str) -> tuple[str, str]:
    return (table, column)


def _group_key_sql(table: str, column: str) -> tuple[str, str]:
    return f"{quote_identifier(table)}.{quote_identifier(column)}", quote_identifier(column)


def correlation_check(
    groups: Sequence[tuple[str, str]],
    *,
    compare_source: bool = True,
    name: str = "correlation",
) -> Check:
    """Build a verification check for a set of correlated tables.

    ``groups`` is a sequence of ``(table, batch_column)`` pairs such as
    ``[("checkout_batches", "batch_no"), ("report_pages", "batch_no"),
    ("confirmed_transactions", "batch_no")]``.

    The check asserts that the distinct key sets of every group are identical
    in the target copy (the reconciliation rows, report pages and confirmed
    transactions all describe the same checkout batches).  When
    ``compare_source`` is true and the source connection still holds the
    pinned snapshot, the per-key row counts must also match the source
    readings exactly.  Any mismatch raises :class:`BackupVerificationError`.
    """

    if not groups:
        raise ConsistentBackupError("correlation_check requires at least one (table, column) group")
    parsed = [(table, column, quote_identifier(table), quote_identifier(column)) for table, column in groups]

    def _read_groups(connection: apsw.Connection) -> dict[tuple[str, str], dict[Any, int]]:
        result: dict[tuple[str, str], dict[Any, int]] = {}
        for table, column, quoted_table, quoted_column in parsed:
            rows = connection.execute(
                f"SELECT {quoted_column}, count(*) FROM {quoted_table} "
                f"WHERE {quoted_column} IS NOT NULL GROUP BY {quoted_column}"
            ).fetchall()
            result[_group_key(table, column)] = {key: int(count) for key, count in rows}
        return result

    def check(source: apsw.Connection | None, target: apsw.Connection, point: PointRef | None) -> None:
        target_groups = _read_groups(target)
        base_key = _group_key(parsed[0][0], parsed[0][1])
        base = target_groups[base_key]
        base_keys = set(base)
        for key, counts in target_groups.items():
            keys = set(counts)
            if keys != base_keys:
                only_base = sorted(base_keys - keys, key=lambda item: str(item))[:10]
                only_here = sorted(keys - base_keys, key=lambda item: str(item))[:10]
                raise BackupVerificationError(
                    f"correlation mismatch for {key[0]}.{key[1]} versus "
                    f"{base_key[0]}.{base_key[1]} in backup: "
                    f"missing={only_base} extra={only_here}"
                )
        if compare_source and source is not None:
            source_groups = _read_groups(source)
            for key, target_counts in target_groups.items():
                source_counts = source_groups.get(key, {})
                if source_counts != target_counts:
                    differing = sorted(
                        key_item
                        for key_item in set(source_counts) | set(target_counts)
                        if source_counts.get(key_item) != target_counts.get(key_item)
                    )[:10]
                    raise BackupVerificationError(
                        f"backup readings for {key[0]}.{key[1]} do not match the pinned source "
                        f"commit point {getattr(point, 'value', None)!r}; differing keys={differing}"
                    )

    check.__name__ = name  # type: ignore[attr-defined]
    return check


def reconciliation_check(
    *,
    reconcile_table: str = "checkout_batches",
    batch_column: str = "batch_no",
    page_table: str | None = "report_pages",
    page_batch_column: str | None = None,
    transaction_table: str | None = "confirmed_transactions",
    transaction_batch_column: str | None = None,
    compare_source: bool = True,
) -> Check:
    """Convenience :func:`correlation_check` for the report/checkout schema.

    The three canonical tables are the reconciliation (核账) rows, report
    pages (报表页) and confirmed transactions (已确认交易).  Pass
    ``page_table=None`` or ``transaction_table=None`` to omit a side.
    """
    groups: list[tuple[str, str]] = [(reconcile_table, batch_column)]
    if page_table:
        groups.append((page_table, page_batch_column or batch_column))
    if transaction_table:
        groups.append((transaction_table, transaction_batch_column or batch_column))
    return correlation_check(groups, compare_source=compare_source, name="reconciliation")


class _AttemptState:
    """Durable JSON state for one backup attempt."""

    def __init__(self, attempt_dir: pathlib.Path, initial: dict[str, Any]):
        self.attempt_dir = attempt_dir
        self.state_path = attempt_dir / STATE_FILENAME
        self.data: dict[str, Any] = dict(initial)
        self.update()

    def update(self, **changes: Any) -> dict[str, Any]:
        self.data.update(changes)
        self.data["updated_at"] = time.time()
        _atomic_write_json(self.state_path, self.data)
        return self.data


def _work_root_for(destination: pathlib.Path, work_root: str | os.PathLike[str] | None) -> pathlib.Path:
    if work_root is not None:
        return pathlib.Path(work_root)
    return destination.parent / f".{destination.name}{WORK_DIR_SUFFIX}"


def _quarantine_root_for(destination: pathlib.Path) -> pathlib.Path:
    return destination.parent / f".{destination.name}{QUARANTINE_SUFFIX}"


def _connection_source_name(source: str | os.PathLike[str] | apsw.Connection) -> str:
    if isinstance(source, apsw.Connection):
        return source.filename or ":memory:"
    return os.fspath(source)


def consistent_backup(
    source: str | os.PathLike[str] | apsw.Connection,
    destination: str | os.PathLike[str],
    *,
    chunk_pages: int = DEFAULT_CHUNK_PAGES,
    yield_seconds: float = DEFAULT_YIELD_SECONDS,
    busy_timeout_ms: int = DEFAULT_BUSY_TIMEOUT_MS,
    cache_pages: int = DEFAULT_CACHE_PAGES,
    point_sql: str | None = None,
    pin_snapshot: bool = True,
    groups: Sequence[tuple[str, str]] | None = None,
    check: Check | Sequence[Check] | None = None,
    verify_integrity: bool = True,
    integrity_pragma: str = "integrity_check",
    publish: bool = True,
    manifest_path: str | os.PathLike[str] | None = None,
    checksum: bool = True,
    work_root: str | os.PathLike[str] | None = None,
    progress_every: int = 16,
    max_busy_retries: int = 200,
    retry_delay_seconds: float = 0.01,
) -> BackupResult:
    """Create a verified, atomically published consistent backup.

    See the module documentation for the full protocol.

    :param source: Source database path or an open :class:`apsw.Connection`.
       A connection is used directly as the backup source; when
       ``pin_snapshot`` is true and it has no open transaction a read
       transaction is started and owned by this call.
    :param destination: Final deliverable path.  It is only replaced
       atomically after the copy is verified.  A previous good file stays
       visible until that moment.
    :param chunk_pages: Maximum pages copied per ``Backup.step`` call.  Small
       values bound lock hold time and pager work per scheduling slice.
    :param yield_seconds: Pause between chunks when more pages remain, so
       concurrent writers get scheduling and lock opportunities.
    :param point_sql: Optional marker query executed inside the pinned source
       snapshot to identify the captured commit point (one scalar column is
       preferred; a row is returned as a list).
    :param pin_snapshot: Hold one read transaction on the source connection
       for the whole copy.  Recommended for WAL sources with concurrent
       writers and long segmented copies.
    :param groups: Optional ``(table, batch_column)`` groups enforced by
       :func:`correlation_check` after the copy.
    :param check: Additional verification callable or sequence of callables
       with signature ``(source_connection, target_connection, point)``.
       Raise :class:`BackupVerificationError` (or any exception) to block
       publication.
    :param publish: When false, stop after the staged copy is verified and
       return its staging path instead of installing it at ``destination``.
    :param manifest_path: Override the sidecar manifest location (default
       ``<destination>.manifest.json``).
    :param checksum: Compute a streaming SHA-256 of the delivered file.
    :param work_root: Override the per-destination work directory.
    :returns: A :class:`BackupResult` with the location, captured point and
       verification metadata.
    :raises BackupVerificationError: when any verification gate fails.
    :raises apsw.Error: for SQLite/APSW failures.
    """

    started_monotonic = time.monotonic()
    destination_path = pathlib.Path(os.fspath(destination)).expanduser()
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_file = (
        pathlib.Path(os.fspath(manifest_path)).expanduser()
        if manifest_path is not None
        else destination_path.with_name(destination_path.name + MANIFEST_SUFFIX)
    )
    root = _work_root_for(destination_path, work_root)
    attempt_id = f"{os.getpid()}-{uuid.uuid4().hex[:12]}"
    attempt_dir = root / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=False)
    staging_db = attempt_dir / STAGING_DB_NAME

    source_name = _connection_source_name(source)
    source_path = pathlib.Path(source_name) if not isinstance(source, apsw.Connection) else None

    state = _AttemptState(
        attempt_dir,
        {
            "format": FORMAT_ID,
            "status": STATE_STARTED,
            "pid": os.getpid(),
            "attempt_id": attempt_id,
            "source": source_name,
            "destination": str(destination_path),
            "manifest": str(manifest_file),
            "created_at": time.time(),
            "progress": {"chunks": 0, "page_count": 0, "remaining": 0},
            "options": {
                "chunk_pages": int(chunk_pages),
                "yield_seconds": float(yield_seconds),
                "pin_snapshot": bool(pin_snapshot),
                "verify_integrity": bool(verify_integrity),
                "groups": [list(group) for group in (groups or [])],
            },
        },
    )

    source_conn: apsw.Connection | None = None
    dest_conn: apsw.Connection | None = None
    verify_conn: apsw.Connection | None = None
    backup: Any = None
    pin_owned = False
    source_owned = not isinstance(source, apsw.Connection)
    point: PointRef | None = None
    page_count = 0
    chunks = 0
    journal_mode: str | None = None
    integrity_rows: list[str] = []
    check_names: list[str] = []
    manifest: dict[str, Any] = {}
    error_text: str | None = None

    try:
        if isinstance(source, apsw.Connection):
            source_conn = source
        else:
            source_conn = apsw.Connection(os.fspath(source_path))
            _tune_connection(source_conn, busy_timeout_ms, cache_pages)

        if pin_snapshot:
            if not source_conn.in_transaction:
                source_conn.execute("BEGIN")
                pin_owned = True
            if point_sql is not None:
                point = _read_point(source_conn, point_sql)
            else:
                # Establish the WAL read mark / snapshot before the first
                # backup step so every segmented page read shares this point.
                source_conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        elif point_sql is not None:
            point = _read_point(source_conn, point_sql)

        state.update(status=STATE_COPYING, point=point.to_json() if point else None)

        dest_conn = apsw.Connection(os.fspath(staging_db))
        _tune_connection(dest_conn, busy_timeout_ms, cache_pages)
        backup = dest_conn.backup("main", source_conn, "main")

        last_state_clock = time.monotonic()
        busy_retries = 0
        while True:
            try:
                done = backup.step(int(chunk_pages))
                busy_retries = 0
            except (apsw.BusyError, apsw.LockedError) as busy_exc:
                busy_retries += 1
                state.update(
                    status=STATE_COPYING,
                    last_busy_error=f"{type(busy_exc).__name__}: {busy_exc}",
                    busy_retries=busy_retries,
                )
                if busy_retries > max_busy_retries:
                    raise
                time.sleep(min(retry_delay_seconds * busy_retries, 1.0))
                continue

            chunks += 1
            page_count = int(backup.page_count or page_count)
            remaining = int(backup.remaining or 0)
            now_clock = time.monotonic()
            if chunks % max(1, progress_every) == 0 or now_clock - last_state_clock >= 0.25 or done:
                state.update(
                    status=STATE_COPYING,
                    progress={
                        "chunks": chunks,
                        "page_count": page_count,
                        "remaining": remaining,
                        "copied_estimate": max(0, page_count - remaining),
                    },
                )
                last_state_clock = now_clock

            if done:
                break
            if yield_seconds > 0:
                time.sleep(float(yield_seconds))

        backup.finish()
        backup = None
        state.update(status=STATE_VERIFYING, progress={"chunks": chunks, "page_count": page_count, "remaining": 0})

        dest_conn.close()
        dest_conn = None

        # Reopen the staged copy independently.  Normalize to rollback
        # journal mode so the delivered artifact is one self-contained file
        # (the copied page-1 header carries the source WAL format flags).
        verify_conn = apsw.Connection(os.fspath(staging_db))
        _tune_connection(verify_conn, busy_timeout_ms, cache_pages)
        journal_mode = str(verify_conn.pragma("journal_mode", "delete"))

        if verify_integrity:
            integrity_rows = _run_integrity(verify_conn, integrity_pragma)
            check_names.append(integrity_pragma)

        checks: list[Check] = []
        if groups:
            checks.append(correlation_check(groups, compare_source=True))
        if check is not None:
            checks.extend(check if isinstance(check, Sequence) and not callable(check) else [check])
        for single_check in checks:
            single_check(source_conn, verify_conn, point)
            check_names.append(getattr(single_check, "__name__", "custom_check"))

        verify_conn.close()
        verify_conn = None

        # Make sure no WAL/SHM sidecars survive the journal-mode conversion.
        for suffix in ("-wal", "-shm"):
            sidecar = attempt_dir / (STAGING_DB_NAME + suffix)
            if sidecar.exists():
                try:
                    sidecar.unlink()
                except OSError:
                    pass

        _fsync_file(staging_db)
        delivered_size = staging_db.stat().st_size
        delivered_sha = _sha256_file(staging_db) if checksum else None

        elapsed = time.monotonic() - started_monotonic
        manifest = {
            "format": FORMAT_ID,
            "status": STATE_COMPLETE,
            "published_at": _utc_now_iso(),
            "attempt_id": attempt_id,
            "source": {
                "path": source_name,
                "resolved": os.path.realpath(source_name) if source_name != ":memory:" else source_name,
                "point": point.to_json() if point else None,
            },
            "destination": {
                "path": str(destination_path),
                "size": delivered_size,
                "sha256": delivered_sha,
            },
            "backup": {
                "chunk_pages": int(chunk_pages),
                "yield_seconds": float(yield_seconds),
                "pin_snapshot": bool(pin_snapshot),
                "page_count": page_count,
                "chunks": chunks,
                "elapsed_seconds": round(elapsed, 6),
            },
            "verification": {
                "journal_mode": journal_mode,
                "integrity": integrity_rows,
                "checks": check_names,
            },
            "runtime": {
                "python": sys.version.split()[0],
                "platform": sys.platform,
                "apsw": apsw.apswversion(),
                "sqlite": apsw.sqlite_lib_version(),
            },
        }

        if publish:
            # Atomic delivery: the final path is only ever replaced with a
            # fully verified staging file from the same filesystem.
            os.replace(staging_db, destination_path)
            _fsync_directory(destination_path.parent)
            manifest["status"] = STATE_PUBLISHED
            manifest["published_at"] = _utc_now_iso()
            _atomic_write_json(manifest_file, manifest)
            _fsync_directory(manifest_file.parent)
            state.update(
                status=STATE_PUBLISHED,
                destination=str(destination_path),
                manifest=str(manifest_file),
                sha256=delivered_sha,
                size=delivered_size,
                elapsed_seconds=round(elapsed, 6),
            )
            shutil.rmtree(attempt_dir, ignore_errors=True)
            _remove_empty_dir(root)
            result_destination = destination_path
            result_staging: pathlib.Path | None = None
            result_manifest = manifest_file
            result_status = STATE_PUBLISHED
        else:
            state.update(
                status=STATE_COMPLETE,
                staging=str(staging_db),
                manifest_preview=manifest,
                sha256=delivered_sha,
                size=delivered_size,
                elapsed_seconds=round(elapsed, 6),
            )
            result_destination = staging_db
            result_staging = staging_db
            result_manifest = None
            result_status = STATE_COMPLETE

        return BackupResult(
            ok=True,
            status=result_status,
            destination=result_destination,
            work_dir=attempt_dir,
            manifest_path=result_manifest,
            staging_path=result_staging,
            point=point,
            page_count=page_count,
            chunks=chunks,
            bytes=delivered_size,
            sha256=delivered_sha,
            elapsed_seconds=elapsed,
            journal_mode=journal_mode,
            checks=check_names,
            manifest=manifest,
        )

    except BaseException as exc:  # noqa: BLE001 - persist every failure state
        error_text = f"{type(exc).__name__}: {exc}"
        try:
            state.update(
                status=STATE_FAILED,
                error=error_text,
                traceback=_format_traceback(exc),
                progress={"chunks": chunks, "page_count": page_count, "remaining": 0},
            )
        except Exception:
            pass
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        raise

    finally:
        if backup is not None:
            try:
                backup.close(force=True)
            except Exception:
                pass
        if verify_conn is not None:
            try:
                verify_conn.close()
            except Exception:
                pass
        if dest_conn is not None:
            try:
                dest_conn.close()
            except Exception:
                pass
        if source_conn is not None:
            if pin_owned:
                try:
                    if source_conn.in_transaction:
                        if error_text is None:
                            source_conn.execute("COMMIT")
                        else:
                            source_conn.execute("ROLLBACK")
                except Exception:
                    pass
            if source_owned:
                try:
                    source_conn.close()
                except Exception:
                    pass


def _fsync_file(path: pathlib.Path) -> None:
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


def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _format_traceback(exc: BaseException) -> str:
    import traceback

    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-4000:]


def _open_readonly(path: pathlib.Path) -> apsw.Connection:
    uri = path.resolve().as_uri() + "?mode=ro"
    try:
        return apsw.Connection(uri, flags=apsw.SQLITE_OPEN_READONLY | apsw.SQLITE_OPEN_URI)
    except apsw.Error:
        return apsw.Connection(os.fspath(path), flags=apsw.SQLITE_OPEN_READONLY)


def inspect_file(
    path: str | os.PathLike[str],
    *,
    groups: Sequence[tuple[str, str]] | None = None,
    source: str | os.PathLike[str] | apsw.Connection | None = None,
    check: Check | Sequence[Check] | None = None,
    verify_integrity: bool = True,
    integrity_pragma: str = "integrity_check",
    verify_checksum: bool = True,
) -> CandidateReport:
    """Validate an arbitrary SQLite file as a potential deliverable.

    Opens the file read-only, runs ``PRAGMA integrity_check``, the supplied
    correlation groups/checks and, when a sidecar manifest is present,
    cross-checks its declared status and SHA-256 against the actual file.
    Returns a :class:`CandidateReport`; this function never raises for a bad
    candidate (except usage errors), the verdict is in the report.
    """

    target_path = pathlib.Path(os.fspath(path))
    report = CandidateReport(path=str(target_path), exists=target_path.exists())
    manifest_file = target_path.with_name(target_path.name + MANIFEST_SUFFIX)
    if manifest_file.is_file():
        try:
            report.manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            report.errors.append(f"unreadable manifest {manifest_file}: {exc}")
            report.manifest_ok = False

    if not target_path.exists():
        report.errors.append("file does not exist")
        return report

    try:
        connection = _open_readonly(target_path)
    except Exception as exc:  # noqa: BLE001
        report.errors.append(f"cannot open database: {type(exc).__name__}: {exc}")
        return report

    try:
        report.openable = True
        if verify_integrity:
            if integrity_pragma not in _INTEGRITY_PRAGMAS:
                raise ConsistentBackupError(f"unsupported integrity pragma: {integrity_pragma!r}")
            rows = [str(row[0]) for row in connection.execute(f"PRAGMA {integrity_pragma}")]
            report.integrity_rows = rows[:50]
            report.integrity_ok = bool(rows) and rows[0] == "ok"
            if not report.integrity_ok:
                report.errors.append(f"{integrity_pragma} reported: {'; '.join(rows[:10])}")

        checks: list[Check] = []
        if groups:
            checks.append(correlation_check(groups, compare_source=False))
        if check is not None:
            checks.extend(check if isinstance(check, Sequence) and not callable(check) else [check])

        source_conn: apsw.Connection | None = None
        owned_source = False
        if source is not None and checks:
            if isinstance(source, apsw.Connection):
                source_conn = source
            else:
                source_conn = apsw.Connection(os.fspath(source))
                owned_source = True
        try:
            correlation_errors: list[str] = []
            for single_check in checks:
                try:
                    single_check(source_conn, connection, None)
                except BackupVerificationError as exc:
                    correlation_errors.append(str(exc))
                except apsw.Error as exc:
                    correlation_errors.append(f"{type(exc).__name__}: {exc}")
            if groups:
                report.correlation_ok = not correlation_errors
                report.correlation_detail = {"errors": correlation_errors}
                if correlation_errors:
                    report.errors.extend(correlation_errors)
            elif correlation_errors:
                report.correlation_ok = False
                report.correlation_detail = {"errors": correlation_errors}
                report.errors.extend(correlation_errors)
            else:
                report.correlation_ok = True
        finally:
            if owned_source and source_conn is not None:
                source_conn.close()
    except Exception as exc:  # noqa: BLE001
        report.errors.append(f"inspection failed: {type(exc).__name__}: {exc}")
    finally:
        connection.close()

    if verify_checksum and report.manifest and report.manifest.get("destination", {}).get("sha256"):
        try:
            report.sha256 = _sha256_file(target_path)
            claimed = report.manifest["destination"]["sha256"]
            checksum_ok = report.sha256 == claimed
            report.manifest_ok = bool(report.manifest.get("status") in (STATE_COMPLETE, STATE_PUBLISHED)) and checksum_ok
            if not checksum_ok:
                report.errors.append("manifest SHA-256 does not match the actual file")
        except OSError as exc:
            report.errors.append(f"cannot hash file: {exc}")
            report.manifest_ok = False
    elif report.manifest is not None:
        report.manifest_ok = report.manifest.get("status") in (STATE_COMPLETE, STATE_PUBLISHED)

    return report


def scan_candidates(
    destination: str | os.PathLike[str],
    *,
    work_root: str | os.PathLike[str] | None = None,
) -> list[CandidateInfo]:
    """Classify every leftover attempt under the destination work directory."""

    destination_path = pathlib.Path(os.fspath(destination))
    root = _work_root_for(destination_path, work_root)
    candidates: list[CandidateInfo] = []
    if not root.is_dir():
        return candidates

    for attempt_dir in sorted(path for path in root.iterdir() if path.is_dir()):
        state_path = attempt_dir / STATE_FILENAME
        data: dict[str, Any] = {}
        error: str | None = None
        if state_path.is_file():
            try:
                data = json.loads(state_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                error = f"unreadable state: {exc}"
        status = data.get("status") if isinstance(data, dict) else None
        pid = data.get("pid") if isinstance(data, dict) else None
        staging = attempt_dir / STAGING_DB_NAME
        staging_text = str(staging) if staging.exists() else None

        if error is not None:
            classification = CANDIDATE_UNKNOWN
        elif status == STATE_PUBLISHED:
            classification = CANDIDATE_PUBLISHED
        elif status == STATE_COMPLETE and staging.exists():
            classification = CANDIDATE_COMPLETE_UNPUBLISHED
        elif status == STATE_FAILED:
            classification = CANDIDATE_FAILED
        elif status in (STATE_STARTED, STATE_COPYING, STATE_VERIFYING):
            classification = CANDIDATE_RUNNING if _pid_alive(pid) else CANDIDATE_INTERRUPTED
        else:
            classification = CANDIDATE_UNKNOWN

        candidates.append(
            CandidateInfo(
                destination=str(destination_path),
                work_root=str(root),
                attempt_dir=str(attempt_dir),
                classification=classification,
                status=status if isinstance(status, str) else None,
                pid=int(pid) if isinstance(pid, int) else (int(pid) if isinstance(pid, str) and pid.isdigit() else None),
                staging_path=staging_text,
                error=error or (data.get("error") if isinstance(data, dict) else None),
            )
        )
    return candidates


def recover_work(
    destination: str | os.PathLike[str],
    *,
    action: str = "report",
    work_root: str | os.PathLike[str] | None = None,
    groups: Sequence[tuple[str, str]] | None = None,
    quarantine_root: str | os.PathLike[str] | None = None,
) -> dict[str, Any]:
    """Inspect and optionally recover leftover backup candidates.

    :param action: ``"report"`` (default) returns the classification without
       changing anything; ``"quarantine"`` moves interrupted/failed/unknown
       attempt directories aside for evidence; ``"publish"`` re-verifies
       complete-but-unpublished staging copies and atomically installs them.
    """

    if action not in ("report", "quarantine", "publish"):
        raise BackupStateError(f"unknown recovery action: {action!r}")
    destination_path = pathlib.Path(os.fspath(destination))
    candidates = scan_candidates(destination_path, work_root=work_root)
    summary: dict[str, Any] = {"action": action, "candidates": [item.to_dict() for item in candidates], "moved": [], "published": []}

    if action == "report":
        return summary

    quarantine_dir = pathlib.Path(os.fspath(quarantine_root)) if quarantine_root else _quarantine_root_for(destination_path)

    for candidate in candidates:
        attempt_dir = pathlib.Path(candidate.attempt_dir)
        if action == "quarantine":
            if candidate.classification not in (CANDIDATE_INTERRUPTED, CANDIDATE_FAILED, CANDIDATE_UNKNOWN):
                continue
            quarantine_dir.mkdir(parents=True, exist_ok=True)
            target = quarantine_dir / f"{attempt_dir.name}-{int(time.time() * 1000)}"
            shutil.move(str(attempt_dir), str(target))
            summary["moved"].append({"from": candidate.attempt_dir, "to": str(target), "classification": candidate.classification})
        elif action == "publish":
            if candidate.classification != CANDIDATE_COMPLETE_UNPUBLISHED or not candidate.staging_path:
                continue
            staging_db = pathlib.Path(candidate.staging_path)
            report = inspect_file(staging_db, groups=groups, verify_checksum=False)
            if not report.deliverable:
                summary["moved"] = summary.get("moved", [])
                summary.setdefault("rejected", []).append(
                    {"attempt_dir": candidate.attempt_dir, "errors": report.errors}
                )
                continue
            manifest_file = destination_path.with_name(destination_path.name + MANIFEST_SUFFIX)
            digest = _sha256_file(staging_db)
            manifest = {
                "format": FORMAT_ID,
                "status": STATE_PUBLISHED,
                "published_at": _utc_now_iso(),
                "recovered_from": candidate.attempt_dir,
                "destination": {"path": str(destination_path), "size": staging_db.stat().st_size, "sha256": digest},
                "verification": {"integrity": report.integrity_rows, "checks": ["integrity_check"] + (["correlation"] if groups else [])},
                "runtime": {"python": sys.version.split()[0], "apsw": apsw.apswversion(), "sqlite": apsw.sqlite_lib_version()},
            }
            os.replace(staging_db, destination_path)
            _fsync_directory(destination_path.parent)
            _atomic_write_json(manifest_file, manifest)
            shutil.rmtree(attempt_dir, ignore_errors=True)
            summary["published"].append({"destination": str(destination_path), "manifest": str(manifest_file), "sha256": digest})

    return summary


def _parse_group(spec: str) -> tuple[str, str]:
    if ":" not in spec:
        raise ConsistentBackupError(f"--group expects TABLE:COLUMN, got {spec!r}")
    table, column = spec.split(":", 1)
    return table.strip(), column.strip()


def _cli_backup(args: argparse.Namespace) -> int:
    groups = [_parse_group(item) for item in args.group] or None
    result = consistent_backup(
        args.source,
        args.destination,
        chunk_pages=args.chunk_pages,
        yield_seconds=args.yield_ms / 1000.0,
        busy_timeout_ms=args.busy_timeout_ms,
        cache_pages=args.cache_pages,
        point_sql=args.point_sql,
        pin_snapshot=not args.no_pin,
        groups=groups,
        verify_integrity=not args.no_integrity,
        publish=not args.no_publish,
        checksum=not args.no_checksum,
    )
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2, default=str))
    return 0


def _cli_inspect(args: argparse.Namespace) -> int:
    groups = [_parse_group(item) for item in args.group] or None
    report = inspect_file(args.path, groups=groups, source=args.source)
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, default=str))
    return 0 if report.deliverable else 3


def _cli_recover(args: argparse.Namespace) -> int:
    groups = [_parse_group(item) for item in args.group] or None
    summary = recover_work(args.destination, action=args.action, groups=groups)
    print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point for ``python -m apsw.consistent_backup``."""

    parser = argparse.ArgumentParser(
        prog="python -m apsw.consistent_backup",
        description="Crash-safe, point-in-time consistent SQLite backup with delivery state.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    backup_parser = subparsers.add_parser("backup", help="create a verified atomic backup")
    backup_parser.add_argument("source", help="source SQLite database path")
    backup_parser.add_argument("destination", help="deliverable destination path")
    backup_parser.add_argument("--point-sql", default=None, help="marker query identifying the commit point")
    backup_parser.add_argument("--group", action="append", default=[], metavar="TABLE:COLUMN", help="correlation group (repeatable)")
    backup_parser.add_argument("--chunk-pages", type=int, default=DEFAULT_CHUNK_PAGES)
    backup_parser.add_argument("--yield-ms", type=float, default=DEFAULT_YIELD_SECONDS * 1000)
    backup_parser.add_argument("--busy-timeout-ms", type=int, default=DEFAULT_BUSY_TIMEOUT_MS)
    backup_parser.add_argument("--cache-pages", type=int, default=DEFAULT_CACHE_PAGES)
    backup_parser.add_argument("--no-pin", action="store_true", help="do not hold a pinned source read transaction")
    backup_parser.add_argument("--no-integrity", action="store_true")
    backup_parser.add_argument("--no-publish", action="store_true", help="verify and stage only")
    backup_parser.add_argument("--no-checksum", action="store_true")
    backup_parser.set_defaults(func=_cli_backup)

    inspect_parser = subparsers.add_parser("inspect", help="validate an existing database file")
    inspect_parser.add_argument("path")
    inspect_parser.add_argument("--group", action="append", default=[], metavar="TABLE:COLUMN")
    inspect_parser.add_argument("--source", default=None, help="optional source for cross-checks (API use)")
    inspect_parser.set_defaults(func=_cli_inspect)

    recover_parser = subparsers.add_parser("recover", help="classify/quarantine/publish leftover attempts")
    recover_parser.add_argument("destination")
    recover_parser.add_argument("--action", choices=("report", "quarantine", "publish"), default="report")
    recover_parser.add_argument("--group", action="append", default=[], metavar="TABLE:COLUMN")
    recover_parser.set_defaults(func=_cli_recover)

    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except BackupVerificationError as exc:
        print(json.dumps({"ok": False, "error": f"BackupVerificationError: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 2
    except ConsistentBackupError as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 1
    except apsw.Error as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
