"""Create the migrated full-history copy and the current-only control copy.

target.fs
    Logical migration via copyTransactionsFrom(): every transaction
    boundary and every object revision is replayed, so the history is
    preserved 1:1 even though the on-disk byte image may differ.
control-current-only.fs
    Starts as an exact byte copy of target.fs (identical current state),
    then is packed to drop every historical revision. It can only answer
    "what is the latest value" and serves as the negative control for
    historical-read checks.

The source archive is opened read-only; only target/control files are
written by this script.
"""
from __future__ import annotations

import os
import sys
import time

from ZODB.FileStorage import FileStorage
from ZODB.serialize import referencesf

from common import (
    CONTROL_FS,
    SOURCE_FS,
    TARGET_FS,
    canonical_record_digest,
    ensure_dirs,
    file_meta,
    open_ro,
    write_evidence,
)

SUFFIXES = ("", ".index", ".tmp", ".lock", ".old", ".pack")


def _reset(path: str) -> None:
    for suffix in SUFFIXES:
        candidate = path + suffix
        if os.path.exists(candidate):
            os.remove(candidate)


def _fingerprint(path: str) -> dict:
    store = open_ro(path)
    try:
        return {
            "file": file_meta(path),
            "canonical_digest": canonical_record_digest(store),
            "object_count": len(store),
            "last_tid": store.lastTransaction().hex(),
        }
    finally:
        store.close()


def main() -> int:
    ensure_dirs()
    _reset(TARGET_FS)
    _reset(CONTROL_FS)

    # Full-history migration: replay transaction by transaction.
    source = open_ro(SOURCE_FS)
    target = FileStorage(TARGET_FS, create=True)
    try:
        target.copyTransactionsFrom(source)
    finally:
        target.close()
        source.close()

    # Control copy: exact current-state bytes, then pack to current-only.
    with open(TARGET_FS, "rb") as src_handle, open(CONTROL_FS, "wb") as dst:
        for chunk in iter(lambda: src_handle.read(1 << 20), b""):
            dst.write(chunk)

    control = FileStorage(CONTROL_FS, create=False)
    try:
        # Pack up to "now": all transaction history before now is removed
        # while the latest revision of every reachable object is retained.
        control.pack(time.time(), referencesf)
    finally:
        control.close()
    for suffix in (".old", ".pack", ".tmp"):
        leftover = CONTROL_FS + suffix
        if os.path.exists(leftover):
            os.remove(leftover)

    evidence = {
        "source": file_meta(SOURCE_FS),
        "target": _fingerprint(TARGET_FS),
        "control_before_pack_note": "control was a byte copy of target, "
        "then packed with stop=now, gc default",
        "control": _fingerprint(CONTROL_FS),
    }
    evidence["target_byte_identical_to_source"] = (
        evidence["target"]["file"]["sha256"]
        == evidence["source"]["sha256"]
    )
    evidence["target_record_digest_matches_source_note"] = (
        "compared in 04_verify.py against 02-source-baseline.json"
    )
    path = write_evidence("03-migration.json", evidence)
    print("migration + current-only control built")
    print(f"evidence: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
