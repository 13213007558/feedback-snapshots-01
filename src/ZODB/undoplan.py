"""Portable, approvable undo plans for local ZODB FileStorage.

This module implements the approved-undo-plan workflow used by a
maintenance operator:

1. The operator reads the FileStorage transaction history
   (``storage.undoInfo`` and ``storage.iterator``) and selects the
   transactions whose effects have to be reversed.
2. The selection is frozen into an :class:`UndoPlan`, a JSON document
   that records the opaque undo ids returned by ``undoInfo``, the real
   source transaction ids, every affected object version (oid, version
   tid and content fingerprint) and the baseline head version of every
   related object.  The document is independent of any connection or
   process, so it can be handed to a background worker.
3. The executor opens a fresh ``FileStorage``/``DB`` (a new connection,
   possibly in another process), re-verifies every step against the
   live history and checks the baseline bindings.  If any related
   object received a newer commit after the plan was made, the whole
   plan is rejected before anything is written.  Commits on unrelated
   objects are recorded in the preflight evidence but do not invalidate
   the plan.
4. When the preflight passes, all selected transactions are undone with
   one ``DB.undoMultiple`` call, i.e. a single TPC transaction that
   produces one undo transaction.  A failure of any step therefore
   rolls the whole batch back: the first half can never be persisted
   without the second half.

FileStorage is append-only: the original transactions and all prior
object versions remain on disk and are referenced by the undo records.
This module never rewrites or deletes history.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime
from datetime import timezone
from pathlib import Path
from typing import Any

import transaction

from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.POSException import POSKeyError

PLAN_SCHEMA = "zodb-undo-plan/1"

DEFAULT_EXECUTOR_USER = "undo-plan-executor"

EXIT_OK = 0
EXIT_REJECTED = 2
EXIT_ERROR = 1

REASON_RELATED_ADVANCED = "related-object-new-commit"
REASON_TARGET_MISSING = "target-transaction-missing"
REASON_TARGET_DRIFT = "target-transaction-drift"
REASON_STEP_INVALID = "plan-step-invalid"
REASON_FINGERPRINT = "version-fingerprint-mismatch"
REASON_OBJECT_MISSING = "related-object-missing"

HISTORY_SCAN_LIMIT = 1_000_000


class UndoPlanError(Exception):
    """Base class for undo-plan errors."""


class PlanFormatError(UndoPlanError):
    """The plan document or a selector is malformed."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data or b"").hexdigest()


def encode_undo_id(tid: bytes) -> str:
    """Encode an 8-byte transaction id as the opaque undoInfo id."""
    return base64.encodebytes(tid).rstrip().decode("ascii")


def decode_undo_id(undo_id: str | bytes) -> bytes:
    """Decode an opaque undoInfo id back to its 8-byte transaction id."""
    if isinstance(undo_id, bytes):
        undo_id = undo_id.decode("ascii")
    return base64.decodebytes(undo_id.encode("ascii") + b"\n")


def text_value(value: Any) -> str:
    """Decode a FileStorage text field (bytes on disk) to str."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if value is None:
        return ""
    return str(value)


def undo_info_entries(storage: FileStorage) -> list[dict[str, Any]]:
    """Return undoInfo history as JSON-safe, newest-first dictionaries."""
    entries = storage.undoInfo(first=0, last=-HISTORY_SCAN_LIMIT)
    result: list[dict[str, Any]] = []
    for entry in entries:
        raw_id = entry["id"]
        undo_id = (
            raw_id.decode("ascii") if isinstance(raw_id, bytes) else str(raw_id)
        )
        tid = decode_undo_id(undo_id)
        result.append(
            {
                "undo_id": undo_id,
                "tid": tid.hex(),
                "time": float(entry.get("time", 0.0) or 0.0),
                "user_name": text_value(entry.get("user_name", "")),
                "description": text_value(entry.get("description", "")),
                "size": entry.get("size"),
            }
        )
    return result


def transaction_index(storage: FileStorage) -> list[dict[str, Any]]:
    """Collect every transaction and its object records eagerly.

    FileStorage iterators own a private file handle and their record
    objects are only readable while the transaction loop is running, so
    all record data is copied into plain dictionaries here.
    """
    transactions: list[dict[str, Any]] = []
    for txn in storage.iterator():
        records: list[dict[str, Any]] = []
        for record in txn:
            data = record.data
            previous = getattr(record, "data_txn", None)
            if previous is None:
                previous = getattr(record, "pre", None)
            if previous is None:
                previous = getattr(record, "prev", None)
            records.append(
                {
                    "oid": record.oid.hex(),
                    "tid": record.tid.hex() if record.tid else None,
                    "previous_tid": (
                        previous.hex()
                        if isinstance(previous, bytes)
                        else (str(previous) if previous else None)
                    ),
                    "version_sha256": sha256_hex(
                        data if data is not None else b""
                    ),
                    "data_present": data is not None,
                }
            )
        transactions.append(
            {
                "tid": txn.tid.hex(),
                "status": text_value(getattr(txn, "status", " ")) or " ",
                "user_name": text_value(getattr(txn, "user", b"")),
                "description": text_value(getattr(txn, "description", b"")),
                "records": records,
            }
        )
    transactions.sort(key=lambda item: item["tid"])
    return transactions


def oid_history_chain(storage: FileStorage, oid_hex: str) -> list[dict[str, str]]:
    """Return the version chain of one oid, newest first."""
    oid = bytes.fromhex(oid_hex)
    chain: list[dict[str, str]] = []
    for entry in storage.history(oid, size=HISTORY_SCAN_LIMIT):
        tid = entry.get("tid")
        chain.append(
            {
                "tid": tid.hex() if isinstance(tid, bytes) else str(tid),
                "time": str(entry.get("time", "")),
                "user_name": text_value(entry.get("user_name", "")),
                "description": text_value(entry.get("description", "")),
            }
        )
    return chain


def inspect_storage(storage: FileStorage) -> dict[str, Any]:
    """Collect the full observable state used by verification reports."""
    transactions = transaction_index(storage)
    oids = {
        record["oid"]
        for txn in transactions
        for record in txn["records"]
    }
    heads: dict[str, Any] = {}
    for oid_hex in sorted(oids):
        oid = bytes.fromhex(oid_hex)
        try:
            head_tid = storage.getTid(oid)
            data, _serial = storage.load(oid, "")
        except POSKeyError:
            heads[oid_hex] = None
            continue
        heads[oid_hex] = {
            "tid": head_tid.hex(),
            "sha256": sha256_hex(data),
            "size": len(data or b""),
        }
    file_name = getattr(storage, "_file_name", None) or storage.getName()
    return {
        "storage_path": os.path.abspath(str(file_name)),
        "last_tid": storage.lastTransaction().hex(),
        "undo_info": undo_info_entries(storage),
        "transactions": transactions,
        "heads": heads,
    }


@dataclass(frozen=True)
class ObjectBinding:
    """Baseline head version of one related object at plan time."""

    oid: str
    tid: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "oid": self.oid,
            "tid": self.tid,
            "sha256": self.sha256,
            "size_bytes": self.size,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ObjectBinding:
        return cls(
            oid=data["oid"],
            tid=data["tid"],
            sha256=data["sha256"],
            size=int(data.get("size_bytes", data.get("size", 0))),
        )


@dataclass(frozen=True)
class StepObject:
    """One object record touched by a selected transaction."""

    oid: str
    record_tid: str
    previous_tid: str | None
    version_sha256: str
    op: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "oid": self.oid,
            "record_tid": self.record_tid,
            "previous_tid": self.previous_tid,
            "version_sha256": self.version_sha256,
            "op": self.op,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> StepObject:
        return cls(
            oid=data["oid"],
            record_tid=data["record_tid"],
            previous_tid=data.get("previous_tid"),
            version_sha256=data["version_sha256"],
            op=data.get("op", "modify"),
        )


@dataclass(frozen=True)
class PlanStep:
    """One transaction selected for undo, in batch order."""

    index: int
    undo_id: str
    source_tid: str
    time: float
    user_name: str
    description: str
    objects: list[StepObject] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "undo_id": self.undo_id,
            "source_tid": self.source_tid,
            "time": self.time,
            "user_name": self.user_name,
            "description": self.description,
            "objects": [obj.to_dict() for obj in self.objects],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PlanStep:
        return cls(
            index=int(data["index"]),
            undo_id=data["undo_id"],
            source_tid=data["source_tid"],
            time=float(data.get("time", 0.0)),
            user_name=data.get("user_name", ""),
            description=data.get("description", ""),
            objects=[StepObject.from_dict(item) for item in data.get("objects", [])],
        )


@dataclass(frozen=True)
class UndoPlan:
    """A portable, verifiable batch undo plan."""

    schema: str
    plan_id: str
    created_at: str
    created_by: str
    storage_path: str
    storage_last_tid: str
    storage_size: int
    steps: list[PlanStep]
    baseline_heads: dict[str, ObjectBinding]
    note: str = ""

    @property
    def related_oids(self) -> list[str]:
        return sorted(self.baseline_heads)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "plan_id": self.plan_id,
            "created_at": self.created_at,
            "created_by": self.created_by,
            "note": self.note,
            "storage": {
                "path": self.storage_path,
                "last_tid": self.storage_last_tid,
                "size_bytes": self.storage_size,
            },
            "steps": [step.to_dict() for step in self.steps],
            "baseline_heads": {
                oid: binding.to_dict()
                for oid, binding in sorted(self.baseline_heads.items())
            },
            "related_oids": self.related_oids,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UndoPlan:
        schema = data.get("schema")
        if schema != PLAN_SCHEMA:
            raise PlanFormatError(
                f"unsupported plan schema {schema!r}; expected {PLAN_SCHEMA!r}"
            )
        storage = data.get("storage", {})
        baseline_heads = {
            oid: ObjectBinding.from_dict(binding)
            for oid, binding in data.get("baseline_heads", {}).items()
        }
        return cls(
            schema=schema,
            plan_id=data["plan_id"],
            created_at=data.get("created_at", ""),
            created_by=data.get("created_by", ""),
            storage_path=storage["path"],
            storage_last_tid=storage["last_tid"],
            storage_size=int(storage.get("size_bytes", 0)),
            steps=[PlanStep.from_dict(item) for item in data.get("steps", [])],
            baseline_heads=baseline_heads,
            note=data.get("note", ""),
        )

    @classmethod
    def from_json(cls, text: str) -> UndoPlan:
        return cls.from_dict(json.loads(text))

    def write(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(self.to_json(), encoding="utf-8")
        os.replace(temporary, target)
        return target

    @classmethod
    def read(cls, path: str | Path) -> UndoPlan:
        return cls.from_json(Path(path).read_text(encoding="utf-8"))


@dataclass
class Rejection:
    """A single preflight reason that blocks the whole plan."""

    code: str
    message: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "details": self.details}


@dataclass
class ExecutionResult:
    """Outcome of executing an :class:`UndoPlan`."""

    plan_id: str
    status: str
    started_at: str
    finished_at: str
    pid: int
    storage_path: str
    preflight: dict[str, Any]
    rejections: list[dict[str, Any]]
    undo_tid: str | None
    applied: list[dict[str, Any]]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "pid": self.pid,
            "storage_path": self.storage_path,
            "preflight": self.preflight,
            "rejections": self.rejections,
            "undo_tid": self.undo_tid,
            "applied": self.applied,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutionResult:
        return cls(**{key: data[key] for key in cls.__dataclass_fields__})

    def write(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".tmp")
        temporary.write_text(
            json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, target)
        return target


def _resolve_selector(
    selector: str,
    by_undo_id: dict[str, dict[str, Any]],
    by_tid: dict[str, dict[str, Any]],
    by_description: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    text = str(selector).strip()
    if text in by_undo_id:
        return by_undo_id[text]
    if len(text) == 16:
        try:
            bytes.fromhex(text)
        except ValueError:
            pass
        else:
            if text in by_tid:
                return by_tid[text]
    try:
        decoded_tid = decode_undo_id(text).hex()
        if len(decoded_tid) == 16 and decoded_tid in by_tid:
            return by_tid[decoded_tid]
    except Exception:
        pass
    matches = by_description.get(text, [])
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise PlanFormatError(
            f"no undoable transaction matches selector {selector!r}"
        )
    raise PlanFormatError(
        f"selector {selector!r} matches {len(matches)} transactions; "
        "use the undo id or source TID to disambiguate"
    )


def build_plan(
    storage: FileStorage,
    selectors: list[str],
    *,
    created_by: str = "maintainer",
    note: str = "",
    plan_id: str | None = None,
) -> UndoPlan:
    """Build an :class:`UndoPlan` from a live FileStorage history.

    ``selectors`` preserves batch order.  Each selector is an opaque
    undo id, a 16-character source TID hex string, or an exact
    transaction description.
    """
    if not selectors:
        raise PlanFormatError("at least one transaction selector is required")

    info = undo_info_entries(storage)
    by_undo_id = {entry["undo_id"]: entry for entry in info}
    by_tid = {entry["tid"]: entry for entry in info}
    by_description: dict[str, list[dict[str, Any]]] = {}
    for entry in info:
        by_description.setdefault(entry["description"], []).append(entry)

    transactions = transaction_index(storage)
    txn_by_tid = {txn["tid"]: txn for txn in transactions}

    resolved: list[tuple[dict[str, Any], dict[str, Any]]] = []
    affected_oids: set[str] = set()
    for selector in selectors:
        entry = _resolve_selector(
            selector, by_undo_id, by_tid, by_description
        )
        txn = txn_by_tid.get(entry["tid"])
        if txn is None:
            raise PlanFormatError(
                f"selected transaction {entry['tid']} is not readable "
                "through the storage iterator"
            )
        resolved.append((entry, txn))
        affected_oids.update(record["oid"] for record in txn["records"])

    chains = {
        oid_hex: oid_history_chain(storage, oid_hex)
        for oid_hex in sorted(affected_oids)
    }

    steps: list[PlanStep] = []
    for index, (entry, txn) in enumerate(resolved):
        objects: list[StepObject] = []
        for record in txn["records"]:
            oid_hex = record["oid"]
            chain = chains.get(oid_hex, [])
            previous_tid: str | None = None
            for chain_index, chain_entry in enumerate(chain):
                if chain_entry["tid"] == entry["tid"]:
                    if chain_index + 1 < len(chain):
                        previous_tid = chain[chain_index + 1]["tid"]
                    break
            objects.append(
                StepObject(
                    oid=oid_hex,
                    record_tid=record["tid"] or entry["tid"],
                    previous_tid=previous_tid,
                    version_sha256=record["version_sha256"],
                    op="create" if previous_tid is None else "modify",
                )
            )
        steps.append(
            PlanStep(
                index=index,
                undo_id=entry["undo_id"],
                source_tid=entry["tid"],
                time=entry["time"],
                user_name=entry["user_name"],
                description=entry["description"],
                objects=objects,
            )
        )

    baseline_heads: dict[str, ObjectBinding] = {}
    for oid_hex in sorted(affected_oids):
        oid = bytes.fromhex(oid_hex)
        head_tid = storage.getTid(oid)
        data, _serial = storage.load(oid, "")
        baseline_heads[oid_hex] = ObjectBinding(
            oid=oid_hex,
            tid=head_tid.hex(),
            sha256=sha256_hex(data),
            size=len(data or b""),
        )

    file_name = getattr(storage, "_file_name", None) or storage.getName()
    storage_path = os.path.abspath(str(file_name))
    storage_size = 0
    if os.path.exists(storage_path):
        storage_size = os.path.getsize(storage_path)

    return UndoPlan(
        schema=PLAN_SCHEMA,
        plan_id=plan_id or f"up-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}",
        created_at=utc_now_iso(),
        created_by=created_by,
        storage_path=storage_path,
        storage_last_tid=storage.lastTransaction().hex(),
        storage_size=storage_size,
        steps=steps,
        baseline_heads=baseline_heads,
        note=note,
    )


def _preflight(
    plan: UndoPlan, storage: FileStorage
) -> tuple[dict[str, Any], list[Rejection]]:
    rejections: list[Rejection] = []

    info = undo_info_entries(storage)
    by_undo_id = {entry["undo_id"]: entry for entry in info}
    transactions = transaction_index(storage)
    txn_by_tid = {txn["tid"]: txn for txn in transactions}

    plan_last = bytes.fromhex(plan.storage_last_tid)
    new_transactions = [
        {
            "tid": txn["tid"],
            "description": txn["description"],
            "user_name": txn["user_name"],
        }
        for txn in transactions
        if bytes.fromhex(txn["tid"]) > plan_last
    ]
    new_transactions.sort(key=lambda item: item["tid"])

    for step in plan.steps:
        try:
            decoded_tid = decode_undo_id(step.undo_id).hex()
        except Exception:
            rejections.append(
                Rejection(
                    REASON_STEP_INVALID,
                    f"step {step.index} has an undecodable undo id",
                    {"step_index": step.index, "undo_id": step.undo_id},
                )
            )
            continue
        if decoded_tid != step.source_tid:
            rejections.append(
                Rejection(
                    REASON_STEP_INVALID,
                    "step undo id does not encode its recorded source TID",
                    {
                        "step_index": step.index,
                        "expected_tid": step.source_tid,
                        "decoded_tid": decoded_tid,
                    },
                )
            )

        live_entry = by_undo_id.get(step.undo_id)
        if live_entry is None:
            rejections.append(
                Rejection(
                    REASON_TARGET_MISSING,
                    f"target transaction {step.source_tid} is no longer "
                    "in the undo history",
                    {
                        "step_index": step.index,
                        "undo_id": step.undo_id,
                        "source_tid": step.source_tid,
                        "description": step.description,
                    },
                )
            )
            continue
        if live_entry["tid"] != step.source_tid:
            rejections.append(
                Rejection(
                    REASON_TARGET_DRIFT,
                    "undo id now resolves to a different transaction",
                    {
                        "step_index": step.index,
                        "expected_tid": step.source_tid,
                        "actual_tid": live_entry["tid"],
                    },
                )
            )

        live_txn = txn_by_tid.get(step.source_tid)
        if live_txn is None:
            rejections.append(
                Rejection(
                    REASON_TARGET_MISSING,
                    f"target transaction {step.source_tid} is not readable",
                    {"step_index": step.index, "source_tid": step.source_tid},
                )
            )
            continue

        plan_oids = sorted(obj.oid for obj in step.objects)
        live_oids = sorted(record["oid"] for record in live_txn["records"])
        if plan_oids != live_oids:
            rejections.append(
                Rejection(
                    REASON_TARGET_DRIFT,
                    "object set of the selected transaction changed",
                    {
                        "step_index": step.index,
                        "source_tid": step.source_tid,
                        "plan_oids": plan_oids,
                        "live_oids": live_oids,
                    },
                )
            )
        plan_record_tids = {
            obj.oid: obj.record_tid for obj in step.objects
        }
        for record in live_txn["records"]:
            expected_record_tid = plan_record_tids.get(record["oid"])
            if expected_record_tid and record["tid"] not in (
                expected_record_tid,
                step.source_tid,
            ):
                rejections.append(
                    Rejection(
                        REASON_TARGET_DRIFT,
                        "record version of a selected object changed",
                        {
                            "step_index": step.index,
                            "oid": record["oid"],
                            "expected_record_tid": expected_record_tid,
                            "actual_record_tid": record["tid"],
                        },
                    )
                )

    current_heads: dict[str, Any] = {}
    for oid_hex, binding in sorted(plan.baseline_heads.items()):
        oid = bytes.fromhex(oid_hex)
        try:
            head_tid = storage.getTid(oid)
            data, _serial = storage.load(oid, "")
        except POSKeyError:
            current_heads[oid_hex] = None
            rejections.append(
                Rejection(
                    REASON_OBJECT_MISSING,
                    f"related object {oid_hex} no longer has a current version",
                    {"oid": oid_hex, "expected_tid": binding.tid},
                )
            )
            continue

        head_hex = head_tid.hex()
        digest = sha256_hex(data)
        current_heads[oid_hex] = {
            "tid": head_hex,
            "sha256": digest,
            "size": len(data or b""),
        }
        if head_hex != binding.tid:
            newer_versions: list[dict[str, Any]] = []
            baseline_tid = bytes.fromhex(binding.tid)
            for chain_entry in oid_history_chain(storage, oid_hex):
                if bytes.fromhex(chain_entry["tid"]) <= baseline_tid:
                    break
                newer_versions.append(chain_entry)
            rejections.append(
                Rejection(
                    REASON_RELATED_ADVANCED,
                    f"related object {oid_hex} received a new commit after "
                    f"plan {plan.plan_id}: {binding.tid} -> {head_hex}; "
                    "the whole plan is rejected",
                    {
                        "oid": oid_hex,
                        "expected_tid": binding.tid,
                        "actual_tid": head_hex,
                        "new_versions": newer_versions,
                    },
                )
            )
        elif digest != binding.sha256:
            rejections.append(
                Rejection(
                    REASON_FINGERPRINT,
                    f"content fingerprint of related object {oid_hex} differs "
                    "despite matching version TID",
                    {
                        "oid": oid_hex,
                        "expected_sha256": binding.sha256,
                        "actual_sha256": digest,
                    },
                )
            )

    preflight = {
        "checked_related_oids": plan.related_oids,
        "steps_checked": len(plan.steps),
        "current_heads": current_heads,
        "new_transactions_since_plan": new_transactions,
        "plan_storage_last_tid": plan.storage_last_tid,
    }
    return preflight, rejections


def _commit_undo_batch(
    db: DB,
    storage: FileStorage,
    plan: UndoPlan,
    executor_user: str,
) -> str:
    """Undo every plan step in one TPC transaction; return undo TID."""
    txn = transaction.get()
    txn.setUser(executor_user, "/undo-plan")
    txn.note(
        "undo-plan %s steps=%d source-tids=%s"
        % (
            plan.plan_id,
            len(plan.steps),
            ",".join(step.source_tid for step in plan.steps),
        )
    )
    # FileStorage.undo expects the raw opaque id bytes returned by
    # storage.undoInfo(); the plan document carries the ASCII form so it
    # survives JSON and cross-process handoff.
    undo_ids = [step.undo_id.encode("ascii") for step in plan.steps]
    db.undoMultiple(undo_ids, txn)
    try:
        transaction.commit()
    except BaseException:
        transaction.abort()
        raise
    return storage.lastTransaction().hex()


def execute_plan(
    plan: UndoPlan, *, executor_user: str = DEFAULT_EXECUTOR_USER
) -> ExecutionResult:
    """Execute a plan using a fresh storage/DB connection.

    The caller must not hold another writable FileStorage handle on the
    same file: the FileStorage lock is released when the previous owner
    closes its storage (or exits its process), which is exactly the
    cross-connection/cross-process handoff the plan document provides.
    """
    started_at = utc_now_iso()
    storage = FileStorage(plan.storage_path)
    db = DB(storage)
    try:
        preflight, rejections = _preflight(plan, storage)
        applied = [
            {
                "index": step.index,
                "undo_id": step.undo_id,
                "source_tid": step.source_tid,
                "description": step.description,
            }
            for step in plan.steps
        ]
        if rejections:
            return ExecutionResult(
                plan_id=plan.plan_id,
                status="rejected",
                started_at=started_at,
                finished_at=utc_now_iso(),
                pid=os.getpid(),
                storage_path=plan.storage_path,
                preflight=preflight,
                rejections=[rejection.to_dict() for rejection in rejections],
                undo_tid=None,
                applied=[],
            )

        undo_tid = _commit_undo_batch(db, storage, plan, executor_user)
        return ExecutionResult(
            plan_id=plan.plan_id,
            status="committed",
            started_at=started_at,
            finished_at=utc_now_iso(),
            pid=os.getpid(),
            storage_path=plan.storage_path,
            preflight=preflight,
            rejections=[],
            undo_tid=undo_tid,
            applied=applied,
        )
    finally:
        db.close()


def execute_plan_file(
    plan_path: str | Path,
    result_path: str | Path | None = None,
    *,
    executor_user: str = DEFAULT_EXECUTOR_USER,
) -> ExecutionResult:
    plan = UndoPlan.read(plan_path)
    result = execute_plan(plan, executor_user=executor_user)
    if result_path is not None:
        result.write(result_path)
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m ZODB.undoplan",
        description="Build and execute verifiable, portable ZODB undo plans.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan_parser = subparsers.add_parser(
        "plan", help="Build an undo plan JSON document from a FileStorage."
    )
    plan_parser.add_argument("storage_path", help="Path to the Data.fs file.")
    plan_parser.add_argument(
        "--select",
        action="append",
        default=[],
        metavar="SELECTOR",
        help=(
            "Transaction description, source TID hex or opaque undo id. "
            "Repeat for a batch; order is the batch undo order."
        ),
    )
    plan_parser.add_argument("--output", required=True, help="Plan JSON path.")
    plan_parser.add_argument("--created-by", default="maintainer")
    plan_parser.add_argument("--note", default="")

    history_parser = subparsers.add_parser(
        "history", help="Print undo history and object version heads as JSON."
    )
    history_parser.add_argument("storage_path")

    execute_parser = subparsers.add_parser(
        "execute", help="Execute a plan JSON with a fresh storage connection."
    )
    execute_parser.add_argument("plan_path", help="Plan JSON document.")
    execute_parser.add_argument("--result", help="Write result JSON here.")
    execute_parser.add_argument(
        "--executor-user", default=DEFAULT_EXECUTOR_USER
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "plan":
        if not args.select:
            print("error: at least one --select is required", file=sys.stderr)
            return EXIT_ERROR
        storage = FileStorage(args.storage_path, read_only=True)
        try:
            plan = build_plan(
                storage,
                args.select,
                created_by=args.created_by,
                note=args.note,
            )
        finally:
            storage.close()
        plan.write(args.output)
        print(
            json.dumps(
                {
                    "plan_id": plan.plan_id,
                    "output": str(Path(args.output).resolve()),
                    "steps": [step.description for step in plan.steps],
                    "source_tids": [step.source_tid for step in plan.steps],
                    "related_oids": plan.related_oids,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return EXIT_OK

    if args.command == "history":
        storage = FileStorage(args.storage_path, read_only=True)
        try:
            report = inspect_storage(storage)
        finally:
            storage.close()
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return EXIT_OK

    if args.command == "execute":
        try:
            result = execute_plan_file(
                args.plan_path,
                args.result,
                executor_user=args.executor_user,
            )
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            error_payload = {
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
                "plan_path": args.plan_path,
                "pid": os.getpid(),
            }
            if args.result:
                Path(args.result).write_text(
                    json.dumps(error_payload, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            print(json.dumps(error_payload, ensure_ascii=False, indent=2))
            return EXIT_ERROR
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
        return EXIT_OK if result.status == "committed" else EXIT_REJECTED

    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
