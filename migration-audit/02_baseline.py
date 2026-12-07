"""Freeze the pre-migration baseline of the source archive (read-only).

Captures file hashes/metadata, storage-level transaction fingerprints and
the list of transaction ids. Re-running this file must never mutate the
source.
"""
from __future__ import annotations

import os
import sys

from common import (
    SOURCE_FS,
    canonical_record_digest,
    file_meta,
    list_tids,
    open_ro,
    tid_hex,
    write_evidence,
)


def main() -> int:
    sidecars = []
    for suffix in (".index", ".old", ".tmp", ".lock"):
        path = SOURCE_FS + suffix
        if os.path.exists(path):
            sidecars.append(file_meta(path))

    storage = open_ro(SOURCE_FS)
    try:
        digest = canonical_record_digest(storage)
        tids = [tid_hex(tid) for tid in list_tids(storage)]
        last_tid = tid_hex(storage.lastTransaction())
        length = len(storage)
    finally:
        storage.close()

    payload = {
        "store": "source.fs",
        "opened_read_only": True,
        "object_count": length,
        "last_tid": last_tid,
        "tids_in_order": tids,
        "file": file_meta(SOURCE_FS),
        "sidecars": sidecars,
        "canonical_digest": digest,
    }
    path = write_evidence("02-source-baseline.json", payload)
    print(f"baseline frozen: {digest['transaction_count']} transactions, "
          f"{digest['data_record_count']} data records")
    print(f"evidence: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
