"""Build the source archive: a short local FileStorage with >= 2 plain commits.

Run once. Re-running recreates the archive from scratch. The source file is
only ever opened read-only by every later script in the drill.
"""
from __future__ import annotations

import os
import sys

import transaction
from ZODB import DB
from ZODB.FileStorage import FileStorage

from common import SOURCE_FS, STORES, ensure_dirs, file_meta, sleep_boundary, write_evidence


def main() -> int:
    ensure_dirs()
    if os.path.exists(SOURCE_FS):
        os.remove(SOURCE_FS)
    for suffix in (".index", ".tmp", ".lock", ".old"):
        leftover = SOURCE_FS + suffix
        if os.path.exists(leftover):
            os.remove(leftover)

    storage = FileStorage(SOURCE_FS, create=True)
    db = DB(storage)
    commits = []
    try:
        # Commit 1: create the ledger and its first entry.
        conn = db.open()
        root = conn.root()
        from model import Ledger

        root["ledger"] = Ledger()
        root["ledger"].add("initial-balance", 100)
        transaction.get().note("commit-1 ledger created")
        transaction.commit()
        commits.append(("commit-1", storage.lastTransaction(), 1))
        sleep_boundary()

        # Commit 2: ordinary business update.
        conn = db.open()
        conn.root()["ledger"].add("deposit", 25)
        transaction.get().note("commit-2 deposit")
        transaction.commit()
        commits.append(("commit-2", storage.lastTransaction(), 2))
        sleep_boundary()

        # Commit 3: ordinary business update + a label change.
        conn = db.open()
        ledger = conn.root()["ledger"]
        ledger.add("adjustment", -7)
        ledger.title = "archive-ledger-v2"
        transaction.get().note("commit-3 adjustment and rename")
        transaction.commit()
        commits.append(("commit-3", storage.lastTransaction(), 3))
    finally:
        db.close()
        storage.close()

    payload = {
        "store": "source.fs",
        "file": file_meta(SOURCE_FS),
        "commits": [
            {"label": label, "tid": tid.hex(), "expected_counter": counter}
            for label, tid, counter in commits
        ],
        "plain_commit_count": len(commits),
    }
    path = write_evidence("01-source-build.json", payload)
    print(f"source built with {len(commits)} plain commits -> {SOURCE_FS}")
    print(f"evidence: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
