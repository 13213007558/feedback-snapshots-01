"""Crash-safe SQLite changeset ingestion for the APSW backend.

``syncguard`` receives SQLite changesets produced by a sync peer and applies
them to a local WAL database while concurrent local writers keep committing.
A small minority of rows conflict; every conflict is resolved by a single,
deterministic, documented policy and the outcome is persisted per item with
a unique confirmation number.

The module is built around three invariants that the acceptance scenario
exercises:

1. **One atomic boundary.**  A batch is applied inside an outer
   ``BEGIN IMMEDIATE`` transaction.  APSW's ``Changeset.apply`` only takes a
   nested savepoint, so the row effects, the per-item confirmation ledger and
   the batch record all commit together in the outer ``COMMIT``.  An abnormal
   exit (``os._exit`` / SIGKILL) or an abort before that commit rolls the whole
   batch back: no business row, no confirmation row and no progress marker
   survives.

2. **Deterministic re-adjudication.**  The default
   :class:`VersionWinsPolicy` decides every conflict from the real current
   local row and the changeset before/after images.  Replaying the same
   segment against the same committed database state therefore reproduces the
   first attempt's decisions exactly (including the items that were rejected
   before the crash).

3. **Exactly-once confirmations.**  ``(batch_id, segment sha256)`` is the
   idempotency key.  A committed batch re-delivered returns the original
   :class:`ItemReceipt` records and confirmation numbers and applies nothing;
   a crashed batch never reached the ledger, so its re-send is a fresh apply
   that allocates the same dense confirmation range.

The changeset is walked through APSW's per-change ``filter_change`` callback,
so only compact receipt records are retained: recovering a 1,000-item batch
stays well inside the 12 MiB extra-memory budget.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import sys
import threading
from dataclasses import dataclass, field
from typing import Any, Callable

__all__ = [
    "apsw",
    "SyncGuardError",
    "ApswSessionUnavailable",
    "BatchConflictError",
    "BatchApplyError",
    "Decision",
    "ConflictContext",
    "ConflictPolicy",
    "VersionWinsPolicy",
    "ItemReceipt",
    "BatchOutcome",
    "SyncReceiver",
    "resident_rss_kib",
    "peak_rss_kib",
    "reason_name",
    "DECISION_APPLIED",
    "DECISION_REJECT_LOCAL_NEWER",
    "DECISION_REJECT_TIE",
    "DECISION_REJECT_ROW_MISSING",
    "DECISION_REJECT_CONSTRAINT",
    "DECISION_OVERWRITE_INCOMING_NEWER",
    "DECISION_ALREADY_ABSENT",
]


def _load_apsw() -> Any:
    """Return the real APSW extension even under an editable namespace finder.

    Normal ``python -m`` / pytest runs import ``apsw`` as the compiled
    ``__init__.<tag>.so`` directly.  When a probe script lives outside the
    repository root, some editable-install finders expose ``apsw`` as a
    namespace package whose ``__init__`` extension is never loaded.  In that
    mode we load the compiled extension sitting next to this file and publish
    it as ``sys.modules["apsw"]``.
    """
    existing = sys.modules.get("apsw")
    if existing is not None and hasattr(existing, "Connection") and hasattr(existing, "Changeset"):
        return existing
    here = os.path.dirname(os.path.abspath(__file__))
    for suffix in importlib.machinery.EXTENSION_SUFFIXES:
        extension_path = os.path.join(here, "__init__" + suffix)
        if os.path.isfile(extension_path):
            spec = importlib.util.spec_from_file_location("apsw", extension_path)
            extension_module = importlib.util.module_from_spec(spec)
            extension_module.__path__ = [here]
            sys.modules["apsw"] = extension_module
            assert spec.loader is not None
            spec.loader.exec_module(extension_module)
            return extension_module
    import apsw as fallback  # pragma: no cover - last resort
    return fallback


apsw = _load_apsw()

# Changeset action / conflict constants.  The session extension is compiled
# in via setup.apsw (``enable = session``); the getattr fallbacks keep the
# module importable in a stripped build with a clear error at use time.
CHANGESET_OMIT = getattr(apsw, "SQLITE_CHANGESET_OMIT", 0)
CHANGESET_REPLACE = getattr(apsw, "SQLITE_CHANGESET_REPLACE", 1)
CHANGESET_ABORT = getattr(apsw, "SQLITE_CHANGESET_ABORT", 2)

REASON_DATA = getattr(apsw, "SQLITE_CHANGESET_DATA", 1)
REASON_NOTFOUND = getattr(apsw, "SQLITE_CHANGESET_NOTFOUND", 2)
REASON_CONFLICT = getattr(apsw, "SQLITE_CHANGESET_CONFLICT", 3)
REASON_CONSTRAINT = getattr(apsw, "SQLITE_CHANGESET_CONSTRAINT", 4)
REASON_FOREIGN_KEY = getattr(apsw, "SQLITE_CHANGESET_FOREIGN_KEY", 5)

_REASON_FALLBACK = {
    REASON_DATA: "DATA",
    REASON_NOTFOUND: "NOTFOUND",
    REASON_CONFLICT: "CONFLICT",
    REASON_CONSTRAINT: "CONSTRAINT",
    REASON_FOREIGN_KEY: "FOREIGN_KEY",
}


def reason_name(reason: int) -> str:
    mapping = getattr(apsw, "mapping_session_conflict", None)
    if mapping:
        name = mapping.get(reason)
        if isinstance(name, str):
            return name.replace("SQLITE_CHANGESET_", "")
    return _REASON_FALLBACK.get(reason, f"UNKNOWN({reason})")


# Canonical per-item disposition codes (the "clearly defined rules").
DECISION_APPLIED = "APPLIED"
DECISION_REJECT_LOCAL_NEWER = "REJECTED_LOCAL_NEWER"
DECISION_REJECT_TIE = "REJECTED_TIE_KEEP_LOCAL"
DECISION_REJECT_ROW_MISSING = "REJECTED_ROW_MISSING"
DECISION_REJECT_CONSTRAINT = "REJECTED_CONSTRAINT"
DECISION_OVERWRITE_INCOMING_NEWER = "OVERWRITTEN_INCOMING_NEWER"
DECISION_ALREADY_ABSENT = "ALREADY_ABSENT"


class SyncGuardError(Exception):
    """Base class for syncguard failures."""


class ApswSessionUnavailable(SyncGuardError):
    """The installed APSW was built without the SQLite session extension."""


class BatchConflictError(SyncGuardError):
    """The same batch id was re-delivered with a different segment digest."""


class BatchApplyError(SyncGuardError):
    """A batch application failed; its transaction was rolled back."""


@dataclass(frozen=True)
class Decision:
    """Adjudication result for one changeset item."""

    code: str
    action: int  # one of SQLITE_CHANGESET_OMIT / REPLACE / ABORT
    note: str = ""


@dataclass(frozen=True)
class ConflictContext:
    """Everything the policy needs to rule on a conflicting item."""

    reason: int
    reason_name: str
    table: str
    op: str
    pk_indices: tuple[int, ...]
    columns: list[str]
    pk_names: list[str]
    conflict_row: tuple[Any, ...] | None
    old_row: tuple[Any, ...] | None
    new_row: tuple[Any, ...] | None
    version_column: str | None = "version"


class ConflictPolicy:
    """Pluggable adjudication rule.  Implement :meth:`decide`."""

    def decide(self, ctx: ConflictContext) -> Decision:  # pragma: no cover
        raise NotImplementedError


class VersionWinsPolicy(ConflictPolicy):
    """Deterministic version last-writer-wins rule used by the backend.

    The replicated tables carry a monotonic ``version`` column per row that
    every writer (local threads and the sync peer) bumps.  For a conflicting
    change the policy compares the revision the incoming segment ends at
    (``new.version``; for a DELETE the deleted ``old.version``) with the
    revision currently committed in the local row (``conflict.version``):

    * incoming revision greater  -> ``REPLACE`` (incoming newer overwrites);
    * local revision greater     -> ``OMIT`` (the concurrent local write wins);
    * equal revisions            -> ``OMIT`` with a deterministic keep-local
      tie break (never flips between runs);
    * missing row / constraint   -> ``OMIT`` with an explicit reason.

    Tables without a version column fall back to conservative keep-local for
    data conflicts.  The policy holds no mutable state, so a failed batch can
    never bias a later batch's adjudication.
    """

    def __init__(self, version_column: str | None = "version") -> None:
        self.version_column = version_column

    @staticmethod
    def _version(row: tuple[Any, ...] | None, columns: list[str], version_column: str | None) -> int | None:
        if not version_column or not row:
            return None
        try:
            index = columns.index(version_column)
        except ValueError:
            return None
        if index >= len(row):
            return None
        value = row[index]
        if value is apsw.no_change or isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        return None

    def decide(self, ctx: ConflictContext) -> Decision:
        if ctx.reason in (REASON_CONSTRAINT, REASON_FOREIGN_KEY):
            return Decision(
                DECISION_REJECT_CONSTRAINT,
                CHANGESET_OMIT,
                f"{ctx.reason_name} conflict on {ctx.table}; skipping incoming change",
            )
        if ctx.reason == REASON_NOTFOUND:
            if ctx.op == "DELETE":
                return Decision(
                    DECISION_ALREADY_ABSENT,
                    CHANGESET_OMIT,
                    f"DELETE {ctx.table} key already absent locally; idempotent no-op",
                )
            return Decision(
                DECISION_REJECT_ROW_MISSING,
                CHANGESET_OMIT,
                f"{ctx.op} on {ctx.table} has no matching local row; skipping",
            )

        if ctx.reason == REASON_CONFLICT and ctx.op == "INSERT":
            local_version = self._version(ctx.conflict_row, ctx.columns, self.version_column)
            incoming_version = self._version(ctx.new_row, ctx.columns, self.version_column)
            return self._compare(
                ctx, local_version, incoming_version, kind="INSERT PK conflict"
            )

        if ctx.reason == REASON_DATA:
            local_version = self._version(ctx.conflict_row, ctx.columns, self.version_column)
            if ctx.op == "DELETE":
                incoming_version = self._version(ctx.old_row, ctx.columns, self.version_column)
            else:
                incoming_version = self._version(ctx.new_row, ctx.columns, self.version_column)
            return self._compare(
                ctx, local_version, incoming_version, kind="DATA drift conflict"
            )

        # Unknown conflict reason: conservative abort would roll the batch
        # back; the defined behaviour is to skip the single item and record it.
        return Decision(
            DECISION_REJECT_CONSTRAINT,
            CHANGESET_OMIT,
            f"unhandled conflict reason {ctx.reason_name}; skipping",
        )

    def _compare(
        self,
        ctx: ConflictContext,
        local_version: int | None,
        incoming_version: int | None,
        *,
        kind: str,
    ) -> Decision:
        key = ",".join(str(v) for v in ctx.pk_names)
        if local_version is None or incoming_version is None:
            return Decision(
                DECISION_REJECT_LOCAL_NEWER,
                CHANGESET_OMIT,
                f"{kind} on {ctx.table}({key}) lacks comparable versions "
                f"(local={local_version}, incoming={incoming_version}); keep local",
            )
        if incoming_version > local_version:
            return Decision(
                DECISION_OVERWRITE_INCOMING_NEWER,
                CHANGESET_REPLACE,
                f"{kind} on {ctx.table}({key}): incoming v{incoming_version} > "
                f"local v{local_version}; overwrite local",
            )
        if local_version > incoming_version:
            return Decision(
                DECISION_REJECT_LOCAL_NEWER,
                CHANGESET_OMIT,
                f"{kind} on {ctx.table}({key}): local v{local_version} > "
                f"incoming v{incoming_version}; reject incoming, keep local",
            )
        return Decision(
            DECISION_REJECT_TIE,
            CHANGESET_OMIT,
            f"{kind} on {ctx.table}({key}): equal version v{local_version}; "
            "deterministic tie keeps local",
        )


@dataclass
class ItemReceipt:
    """Durable explanation for one changeset item, keyed by confirmation no."""

    confirmation_no: int
    batch_id: str
    item_seq: int
    table_name: str
    op: str
    row_key: list[list[Any]]
    conflict_reason: int | None
    conflict_name: str | None
    decision: str
    action: int | None
    local_row: list[Any] | None
    incoming_old: list[Any] | None
    incoming_new: list[Any] | None
    db_row_after: list[Any] | None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmation_no": self.confirmation_no,
            "batch_id": self.batch_id,
            "item_seq": self.item_seq,
            "table": self.table_name,
            "op": self.op,
            "row_key": self.row_key,
            "conflict_reason": self.conflict_reason,
            "conflict_name": self.conflict_name,
            "decision": self.decision,
            "action": self.action,
            "local_row": self.local_row,
            "incoming_old": self.incoming_old,
            "incoming_new": self.incoming_new,
            "db_row_after": self.db_row_after,
            "note": self.note,
        }


@dataclass
class BatchOutcome:
    """Result of :meth:`SyncReceiver.submit_batch`."""

    batch_id: str
    segment_sha256: str
    item_count: int
    first_confirmation_no: int
    last_confirmation_no: int
    receipts: list[ItemReceipt]
    replay: bool
    status: str

    @property
    def confirmation_numbers(self) -> list[int]:
        return [receipt.confirmation_no for receipt in self.receipts]

    def decision_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for receipt in self.receipts:
            counts[receipt.decision] = counts.get(receipt.decision, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "segment_sha256": self.segment_sha256,
            "item_count": self.item_count,
            "first_confirmation_no": self.first_confirmation_no,
            "last_confirmation_no": self.last_confirmation_no,
            "replay": self.replay,
            "status": self.status,
            "decision_counts": self.decision_counts(),
            "receipts": [receipt.to_dict() for receipt in self.receipts],
        }


def _utc_now() -> str:
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def json_safe(value: Any) -> Any:
    """Convert SQLite/APSW values (including the no_change sentinel/bytes)."""
    if value is apsw.no_change:
        return {"__syncguard__": "no_change"}
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"__syncguard__": "bytes", "b64": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, (tuple, list)):
        return [json_safe(item) for item in value]
    if isinstance(value, dict):
        return {key: json_safe(item) for key, item in value.items()}
    return value


def dumps_json(value: Any) -> str:
    return json.dumps(json_safe(value), ensure_ascii=False, sort_keys=True)


def resident_rss_kib() -> int:
    """Current resident set size in KiB (macOS mach_task_info / Linux /proc)."""
    if sys.platform == "darwin":
        try:
            import ctypes

            class MachTaskBasicInfo(ctypes.Structure):
                _fields_ = [
                    ("virtual_size", ctypes.c_uint64),
                    ("resident_size", ctypes.c_uint64),
                    ("resident_size_max", ctypes.c_uint64),
                    ("user_time_seconds", ctypes.c_int32),
                    ("user_time_micros", ctypes.c_int32),
                    ("system_time_seconds", ctypes.c_int32),
                    ("system_time_micros", ctypes.c_int32),
                    ("policy", ctypes.c_int32),
                    ("suspend_count", ctypes.c_int32),
                ]

            libc = ctypes.CDLL(None)
            libc.mach_task_self.restype = ctypes.c_uint32
            task = libc.mach_task_self()
            info = MachTaskBasicInfo()
            count = ctypes.c_uint32(ctypes.sizeof(MachTaskBasicInfo) // 4)  # natural_t units
            kern_return = libc.task_info(
                task, 20, ctypes.byref(info), ctypes.byref(count)  # MACH_TASK_BASIC_INFO
            )
            if kern_return == 0:
                return int(info.resident_size // 1024)
        except Exception:
            pass
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def peak_rss_kib() -> int:
    """Peak resident set size of this process in KiB.

    ``ru_maxrss`` is reported in bytes on macOS and in KiB on Linux.
    """
    import resource

    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if sys.platform == "darwin":
        return peak // 1024
    return peak


_LEDGER_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS syncguard_batch (
        batch_id            TEXT PRIMARY KEY,
        segment_sha256      TEXT NOT NULL,
        item_count          INTEGER NOT NULL,
        status              TEXT NOT NULL CHECK (status IN ('committed','confirmed')),
        first_confirmation_no INTEGER NOT NULL,
        last_confirmation_no  INTEGER NOT NULL,
        created_at          TEXT NOT NULL,
        committed_at        TEXT NOT NULL,
        confirmed_at        TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS syncguard_receipt (
        confirmation_no  INTEGER PRIMARY KEY,
        batch_id         TEXT NOT NULL,
        item_seq         INTEGER NOT NULL,
        table_name       TEXT NOT NULL,
        op               TEXT NOT NULL,
        row_key          TEXT NOT NULL,
        conflict_reason  INTEGER,
        conflict_name    TEXT,
        decision         TEXT NOT NULL,
        action           INTEGER,
        local_row        TEXT,
        incoming_old     TEXT,
        incoming_new     TEXT,
        db_row_after     TEXT,
        note             TEXT NOT NULL DEFAULT '',
        UNIQUE (batch_id, item_seq)
    )
    """,
    "CREATE INDEX IF NOT EXISTS syncguard_receipt_batch_seq "
    "ON syncguard_receipt(batch_id, item_seq)",
    "CREATE TABLE IF NOT EXISTS syncguard_seq (name TEXT PRIMARY KEY, next_no INTEGER NOT NULL)",
    "INSERT OR IGNORE INTO syncguard_seq(name, next_no) VALUES ('confirmation', 1)",
)


class SyncReceiver:
    """Applies changeset batches to one APSW/SQLite database with a ledger."""

    def __init__(
        self,
        db_path: str | os.PathLike[str],
        *,
        version_column: str | None = "version",
        policy: ConflictPolicy | None = None,
        busy_timeout_ms: int = 15_000,
        enable_wal: bool = True,
    ) -> None:
        if not hasattr(apsw, "Changeset"):
            raise ApswSessionUnavailable(
                "apsw.Changeset is missing: APSW must be built with the SQLite "
                "session extension (setup.apsw sets enable = session)."
            )
        self.db_path = os.fspath(db_path)
        self._lock = threading.RLock()
        self._table_columns_cache: dict[str, list[str]] = {}
        self.policy: ConflictPolicy = policy or VersionWinsPolicy(version_column)
        self.db = apsw.Connection(self.db_path)
        self.db.pragma("busy_timeout", int(busy_timeout_ms))
        self.db.pragma("synchronous", "NORMAL")
        if enable_wal:
            mode = self.db.pragma("journal_mode", "WAL")
            if mode != "wal":  # pragma: no cover - network/FS quirks
                self.db.pragma("journal_mode", "WAL")
        self._ensure_ledger()

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        try:
            self.db.close()
        except Exception:
            pass

    def __enter__(self) -> "SyncReceiver":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _ensure_ledger(self) -> None:
        for statement in _LEDGER_STATEMENTS:
            self.db.execute(statement)

    # -- introspection helpers --------------------------------------------

    def _table_columns(self, table: str) -> list[str]:
        cached = self._table_columns_cache.get(table)
        if cached is not None:
            return cached
        escaped = table.replace('"', '""')
        rows = self.db.execute(f'PRAGMA table_info("{escaped}")').fetchall()
        columns = [str(row[1]) for row in rows]
        self._table_columns_cache[table] = columns
        return columns

    @staticmethod
    def _quote_ident(name: str) -> str:
        return '"' + name.replace('"', '""') + '"'

    def _pk_names(self, table: str, pk_indices: set[int]) -> list[str]:
        columns = self._table_columns(table)
        return [columns[index] for index in sorted(pk_indices) if index < len(columns)]

    def _fetch_row(self, table: str, key_pairs: list[tuple[str, Any]]) -> list[Any] | None:
        columns = self._table_columns(table)
        if not columns:
            return None
        select = ", ".join(self._quote_ident(column) for column in columns)
        where = " AND ".join(f"{self._quote_ident(name)} = ?" for name, _ in key_pairs)
        sql = f"SELECT {select} FROM {self._quote_ident(table)}"
        if where:
            sql += f" WHERE {where}"
        rows = self.db.execute(sql, [value for _, value in key_pairs]).fetchall()
        return list(rows[0]) if rows else None

    def _fetch_batch_row(self, batch_id: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT batch_id, segment_sha256, item_count, status, "
            "first_confirmation_no, last_confirmation_no, created_at, committed_at, confirmed_at "
            "FROM syncguard_batch WHERE batch_id = ?",
            (batch_id,),
        ).fetchone()
        if row is None:
            return None
        keys = (
            "batch_id", "segment_sha256", "item_count", "status",
            "first_confirmation_no", "last_confirmation_no", "created_at",
            "committed_at", "confirmed_at",
        )
        return dict(zip(keys, row))

    def _load_receipts(self, batch_id: str) -> list[ItemReceipt]:
        rows = self.db.execute(
            "SELECT confirmation_no, batch_id, item_seq, table_name, op, row_key, "
            "conflict_reason, conflict_name, decision, action, local_row, incoming_old, "
            "incoming_new, db_row_after, note FROM syncguard_receipt "
            "WHERE batch_id = ? ORDER BY item_seq",
            (batch_id,),
        ).fetchall()
        receipts: list[ItemReceipt] = []
        for row in rows:
            (
                confirmation_no, bid, item_seq, table_name, op, row_key_json,
                conflict_reason, conflict_name, decision, action, local_row_json,
                old_json, new_json, after_json, note,
            ) = row
            receipts.append(
                ItemReceipt(
                    confirmation_no=confirmation_no,
                    batch_id=bid,
                    item_seq=item_seq,
                    table_name=table_name,
                    op=op,
                    row_key=json.loads(row_key_json),
                    conflict_reason=conflict_reason,
                    conflict_name=conflict_name,
                    decision=decision,
                    action=action,
                    local_row=json.loads(local_row_json) if local_row_json else None,
                    incoming_old=json.loads(old_json) if old_json else None,
                    incoming_new=json.loads(new_json) if new_json else None,
                    db_row_after=json.loads(after_json) if after_json else None,
                    note=note or "",
                )
            )
        return receipts

    # -- the main ingestion path -------------------------------------------

    def submit_batch(
        self,
        batch_id: str,
        changeset: bytes | bytearray | memoryview,
        *,
        segment_sha256: str | None = None,
        crash_hook: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> BatchOutcome:
        """Apply one segment atomically and return per-item confirmations.

        ``crash_hook(event, context)`` is invoked from inside the APSW
        callbacks with ``event`` equal to ``"observed"`` (every item) or
        ``"decision"`` (each conflict adjudication).  The hook may call
        ``os._exit`` to simulate an abnormal process exit; no cleanup runs.
        """
        if not hasattr(apsw, "Changeset"):
            raise ApswSessionUnavailable("apsw.Changeset is unavailable in this APSW build.")
        if not isinstance(changeset, (bytes, bytearray, memoryview)):
            changeset = bytes(changeset)
        changeset_bytes = bytes(changeset)
        digest = segment_sha256 or hashlib.sha256(changeset_bytes).hexdigest()

        with self._lock:
            existing = self._fetch_batch_row(batch_id)
            if existing is not None:
                if existing["segment_sha256"] != digest:
                    raise BatchConflictError(
                        f"batch {batch_id} already committed with a different segment "
                        f"(stored {existing['segment_sha256'][:12]}, got {digest[:12]})"
                    )
                return BatchOutcome(
                    batch_id=batch_id,
                    segment_sha256=digest,
                    item_count=int(existing["item_count"]),
                    first_confirmation_no=int(existing["first_confirmation_no"]),
                    last_confirmation_no=int(existing["last_confirmation_no"]),
                    receipts=self._load_receipts(batch_id),
                    replay=True,
                    status=str(existing["status"]),
                )

            pending: list[dict[str, Any]] = []
            observed_count = 0
            decision_count = 0

            def observe_change(table_change: Any) -> bool:
                nonlocal observed_count
                record = self._make_pending_record(table_change, len(pending))
                pending.append(record)
                observed_count += 1
                if crash_hook is not None:
                    crash_hook(
                        "observed",
                        {
                            "batch_id": batch_id,
                            "seq": record["seq"],
                            "table": record["table"],
                            "op": record["op"],
                            "observed": observed_count,
                            "decisions": decision_count,
                            "key": record["key_pairs"],
                        },
                    )
                return True

            def handle_conflict(reason: int, table_change: Any) -> int:
                nonlocal decision_count
                record = pending[-1]
                context = self._build_context(reason, table_change, record)
                decision = self.policy.decide(context)
                record.update(
                    {
                        "reason": reason,
                        "reason_name": context.reason_name,
                        "decision": decision.code,
                        "action": decision.action,
                        "note": decision.note,
                        "conflict_row": (
                            list(table_change.conflict) if table_change.conflict is not None else None
                        ),
                    }
                )
                decision_count += 1
                if crash_hook is not None:
                    crash_hook(
                        "decision",
                        {
                            "batch_id": batch_id,
                            "seq": record["seq"],
                            "table": record["table"],
                            "op": record["op"],
                            "reason": reason,
                            "reason_name": context.reason_name,
                            "decision": decision.code,
                            "action": decision.action,
                            "decisions": decision_count,
                            "observed": observed_count,
                            "key": record["key_pairs"],
                        },
                    )
                return decision.action

            # The outer transaction is the single commit boundary for data
            # and progress.  Changeset.apply uses a nested savepoint only.
            self.db.execute("BEGIN IMMEDIATE")
            receipt_rows: list[tuple[Any, ...]] = []
            try:
                apsw.Changeset.apply(
                    changeset_bytes,
                    self.db,
                    filter_change=observe_change,
                    conflict=handle_conflict,
                )

                sequence_row = self.db.execute(
                    "SELECT next_no FROM syncguard_seq WHERE name = 'confirmation'"
                ).fetchone()
                first_no = int(sequence_row[0]) if sequence_row else 1
                item_count = len(pending)
                last_no = first_no + item_count - 1
                self.db.execute(
                    "UPDATE syncguard_seq SET next_no = ? WHERE name = 'confirmation'",
                    (first_no + item_count,),
                )
                now = _utc_now()

                for offset, record in enumerate(pending):
                    confirmation_no = first_no + offset
                    key_pairs = record["key_pairs"]
                    db_row_after = self._fetch_row(record["table"], key_pairs)
                    receipt_rows.append(
                        (
                            confirmation_no,
                            batch_id,
                            record["seq"],
                            record["table"],
                            record["op"],
                            dumps_json([[name, json_safe(value)] for name, value in key_pairs]),
                            record["reason"],
                            record["reason_name"],
                            record["decision"],
                            record["action"],
                            dumps_json(record.get("conflict_row")),
                            dumps_json(record.get("old")),
                            dumps_json(record.get("new")),
                            dumps_json(db_row_after),
                            record.get("note", ""),
                        )
                    )

                self.db.executemany(
                    "INSERT INTO syncguard_receipt ("
                    "confirmation_no, batch_id, item_seq, table_name, op, row_key, "
                    "conflict_reason, conflict_name, decision, action, local_row, "
                    "incoming_old, incoming_new, db_row_after, note"
                    ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    receipt_rows,
                )
                self.db.execute(
                    "INSERT INTO syncguard_batch ("
                    "batch_id, segment_sha256, item_count, status, "
                    "first_confirmation_no, last_confirmation_no, created_at, committed_at"
                    ") VALUES (?,?,?, 'committed', ?, ?, ?, ?)",
                    (batch_id, digest, item_count, first_no, last_no, now, now),
                )
                self.db.execute("COMMIT")
            except BaseException as exc:
                try:
                    self.db.execute("ROLLBACK")
                except Exception:
                    pass
                if isinstance(exc, apsw.Error):
                    raise BatchApplyError(
                        f"batch {batch_id} failed and was fully rolled back: {exc}"
                    ) from exc
                raise

        receipts = self._load_receipts(batch_id)
        return BatchOutcome(
            batch_id=batch_id,
            segment_sha256=digest,
            item_count=len(receipts),
            first_confirmation_no=receipts[0].confirmation_no if receipts else 0,
            last_confirmation_no=receipts[-1].confirmation_no if receipts else 0,
            receipts=receipts,
            replay=False,
            status="committed",
        )

    def _make_pending_record(self, table_change: Any, seq: int) -> dict[str, Any]:
        pk_indices = set(table_change.pk_columns or ())
        columns = self._table_columns(table_change.name)
        pk_names = [columns[index] for index in sorted(pk_indices) if index < len(columns)]
        key_values: list[Any] = []
        for index in sorted(pk_indices):
            value: Any = None
            for row in (table_change.new, table_change.old, table_change.conflict):
                if row is not None and index < len(row) and row[index] is not apsw.no_change:
                    value = row[index]
                    break
            key_values.append(value)
        return {
            "seq": seq,
            "table": table_change.name,
            "op": table_change.op or "",
            "columns": columns,
            "pk_names": pk_names,
            "key_pairs": list(zip(pk_names, key_values)),
            "old": list(table_change.old) if table_change.old is not None else None,
            "new": list(table_change.new) if table_change.new is not None else None,
            "reason": None,
            "reason_name": None,
            "decision": DECISION_APPLIED,
            "action": None,
            "conflict_row": None,
            "note": "",
        }

    def _build_context(
        self, reason: int, table_change: Any, record: dict[str, Any]
    ) -> ConflictContext:
        return ConflictContext(
            reason=reason,
            reason_name=reason_name(reason),
            table=table_change.name,
            op=table_change.op or "",
            pk_indices=tuple(sorted(set(table_change.pk_columns or ()))),
            columns=record["columns"],
            pk_names=record["pk_names"],
            conflict_row=table_change.conflict,
            old_row=table_change.old,
            new_row=table_change.new,
            version_column=getattr(self.policy, "version_column", "version"),
        )

    # -- confirmation / explanation / query ---------------------------------

    def confirm_batch(self, batch_id: str) -> BatchOutcome | None:
        """Explicitly mark a committed batch as confirmed/acked.

        Returns ``None`` when the batch has no durable record (for example the
        process died before the commit boundary), which is the signal the
        re-send path needs.
        """
        with self._lock:
            batch = self._fetch_batch_row(batch_id)
            if batch is None:
                return None
            if batch["status"] == "committed":
                self.db.execute(
                    "UPDATE syncguard_batch SET status = 'confirmed', confirmed_at = ? "
                    "WHERE batch_id = ?",
                    (_utc_now(), batch_id),
                )
                batch = self._fetch_batch_row(batch_id)
            receipts = self._load_receipts(batch_id)
            return BatchOutcome(
                batch_id=batch_id,
                segment_sha256=str(batch["segment_sha256"]),
                item_count=int(batch["item_count"]),
                first_confirmation_no=int(batch["first_confirmation_no"]),
                last_confirmation_no=int(batch["last_confirmation_no"]),
                receipts=receipts,
                replay=True,
                status=str(batch["status"]),
            )

    def batch_status(self, batch_id: str) -> dict[str, Any] | None:
        with self._lock:
            batch = self._fetch_batch_row(batch_id)
            if batch is None:
                return None
            batch["receipt_count"] = self.db.execute(
                "SELECT COUNT(*) FROM syncguard_receipt WHERE batch_id = ?",
                (batch_id,),
            ).fetchone()[0]
            return batch

    def explain_batch(self, batch_id: str) -> dict[str, Any] | None:
        """Return every receipt joined to the current real database row."""
        with self._lock:
            batch = self._fetch_batch_row(batch_id)
            if batch is None:
                return None
            receipts = self._load_receipts(batch_id)
            items: list[dict[str, Any]] = []
            all_match = True
            for receipt in receipts:
                key_pairs = [(name, value) for name, value in receipt.row_key]
                live_row = self._fetch_row(receipt.table_name, key_pairs)
                committed_after = receipt.db_row_after
                matches = _normalized_rows_equal(live_row, committed_after)
                all_match = all_match and matches
                item = receipt.to_dict()
                item["live_row"] = json_safe(live_row)
                item["live_matches_committed"] = matches
                items.append(item)
            return {
                "batch": batch,
                "all_live_rows_match_committed": all_match,
                "receipt_count": len(items),
                "items": items,
            }

    def list_batches(self) -> list[dict[str, Any]]:
        rows = self.db.execute(
            "SELECT batch_id, segment_sha256, item_count, status, "
            "first_confirmation_no, last_confirmation_no, committed_at "
            "FROM syncguard_batch ORDER BY rowid"
        ).fetchall()
        keys = (
            "batch_id", "segment_sha256", "item_count", "status",
            "first_confirmation_no", "last_confirmation_no", "committed_at",
        )
        return [dict(zip(keys, row)) for row in rows]


def _normalized_rows_equal(live_row: list[Any] | None, committed: list[Any] | None) -> bool:
    if committed is None:
        return live_row is None
    if live_row is None:
        return False
    return json.dumps(json_safe(live_row), sort_keys=True) == json.dumps(
        json_safe(committed), sort_keys=True
    )
