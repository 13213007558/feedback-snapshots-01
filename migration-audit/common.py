"""Shared helpers for the read-only ZODB migration audit drill.

Everything here is deliberately read-only with respect to the source
archive; only paths under migration-audit/stores and evidence are written
by the drill scripts.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from datetime import datetime, timezone

from ZODB.FileStorage import FileStorage
from ZODB.utils import u64

HERE = os.path.dirname(os.path.abspath(__file__))
STORES = os.path.join(HERE, "stores")
EVIDENCE = os.path.join(HERE, "evidence")

SOURCE_FS = os.path.join(STORES, "source.fs")
TARGET_FS = os.path.join(STORES, "target.fs")
CONTROL_FS = os.path.join(STORES, "control-current-only.fs")
WORKING_FS = os.path.join(STORES, "working-copy.fs")


def ensure_dirs() -> None:
    os.makedirs(STORES, exist_ok=True)
    os.makedirs(EVIDENCE, exist_ok=True)


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_meta(path: str) -> dict:
    stat = os.stat(path)
    return {
        "path": os.path.relpath(path, HERE),
        "size_bytes": stat.st_size,
        "sha256": sha256_file(path),
        "mtime_utc": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
    }


def tid_hex(tid: bytes) -> str:
    return tid.hex()


def oid_hex(oid: bytes) -> str:
    return f"{u64(oid):016x}"


def open_ro(path: str) -> FileStorage:
    """Open a FileStorage strictly read-only (file handle is 'rb')."""
    return FileStorage(path, read_only=True)


def list_tids(storage: FileStorage) -> list[bytes]:
    return [record.tid for record in storage.iterator()]


def canonical_record_digest(storage: FileStorage) -> dict:
    """Hash every transaction and every data record in storage order.

    This is a storage-level fingerprint independent of on-disk layout, so
    two storages carrying the same transaction history produce identical
    digests even when their byte-level file images differ. Each
    transaction hash folds in the hashes of all of its data records (or
    backpointer markers), so a missing/reordered revision breaks the
    chain immediately.
    """
    txn_hashes = []
    record_hashes = []
    transactions = []
    txn_count = 0
    record_count = 0
    for txn in storage.iterator():
        txn_count += 1
        per_txn_records = []
        for record in txn:
            record_count += 1
            data = record.data
            if data is None:
                payload = b"<backpointer>:" + (record.data_txn or b"")
            else:
                payload = data
            record_hash = hashlib.sha256(
                b"|".join(
                    [
                        b"oid",
                        record.oid,
                        b"tid",
                        record.tid,
                        b"data",
                        hashlib.sha256(payload).digest(),
                    ]
                )
            ).hexdigest()
            record_hashes.append(record_hash)
            per_txn_records.append(
                {"oid": oid_hex(record.oid), "record_sha256": record_hash}
            )
        txn_hash = hashlib.sha256(
            b"|".join(
                [
                    b"tid",
                    txn.tid,
                    b"status",
                    txn.status.encode("latin-1"),
                    b"user",
                    txn.user or b"",
                    b"desc",
                    txn.description or b"",
                    b"records",
                    "\n".join(item["record_sha256"] for item in per_txn_records)
                    .encode("ascii"),
                ]
            )
        ).hexdigest()
        txn_hashes.append(txn_hash)
        transactions.append(
            {
                "tid": tid_hex(txn.tid),
                "status": txn.status,
                "description": (txn.description or b"").decode("utf-8", "replace"),
                "txn_sha256": txn_hash,
                "records": per_txn_records,
            }
        )
    return {
        "transaction_count": txn_count,
        "data_record_count": record_count,
        "transaction_chain_sha256": hashlib.sha256(
            "\n".join(txn_hashes).encode("ascii")
        ).hexdigest(),
        "data_record_chain_sha256": hashlib.sha256(
            "\n".join(record_hashes).encode("ascii")
        ).hexdigest(),
        "transactions": transactions,
    }


def snapshot_state(storage: FileStorage, before_tid: bytes) -> dict:
    """Map every oid visible immediately before a tid to (serial, data hash).

    Mirrors the semantics of DB.open(at=...): the visible revision of an
    object is the newest record whose tid is strictly smaller than
    before_tid, which is exactly what storage.loadBefore returns.
    """
    visible: dict[str, tuple[bytes, str]] = {}
    for txn in storage.iterator():
        if txn.tid >= before_tid:
            break
        for record in txn:
            data = record.data
            if data is None:
                continue
            visible[oid_hex(record.oid)] = (
                record.tid,
                hashlib.sha256(data).hexdigest(),
            )
    return {
        oid: {"serial": tid_hex(serial), "pickle_sha256": data_hash}
        for oid, (serial, data_hash) in sorted(visible.items())
    }


def write_evidence(name: str, payload: dict) -> str:
    ensure_dirs()
    path = os.path.join(EVIDENCE, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    return path


def sleep_boundary() -> None:
    """Sleep long enough that FileStorage tids differ by a full second."""
    time.sleep(1.05)
