"""
Subprocess worker exercised by test_online_migration.py.

Each command runs in its own process so that kills (os._exit) simulate a
crashed migration and verification is independent of the migrating process:

    python -m tests.om_worker build DB ROWS PAYLOAD_LEN
    python -m tests.om_worker migrate DB ROWS KILL_AT WRITES_FILE
    python -m tests.om_worker recover DB
    python -m tests.om_worker verify DB ROWS PAYLOAD_LEN WRITES_FILE

KILL_AT is one of: "none", "batch:N" (exit after the Nth committed copy
batch), "before_swap" (exit inside the swap transaction, before commit).
"""

import hashlib
import json
import os
import sys
import time
from pathlib import Path

from sqlite_utils import Database
from sqlite_utils.online_migration import OnlineMigration

MIGRATION_KWARGS = dict(
    types={"price": float},
    add_indexes=[["price"]],
    drop_indexes=["idx_items_name"],
    batch_size=500,
)


def payload(i, length):
    return (hashlib.sha256(str(i).encode()).hexdigest() * (length // 64 + 1))[:length]


def row_for(i, payload_len):
    return {
        "id": i,
        "name": f"name-{i}",
        "price": f"{i}.5",
        "payload": payload(i, payload_len),
    }


def actual_hash(conn):
    digest = hashlib.sha256()
    for row in conn.execute(
        "SELECT id, name, price, payload FROM items ORDER BY id"
    ):
        digest.update(repr(tuple(row)).encode())
        digest.update(b"\n")
    return digest.hexdigest()


def cmd_build(db_path, rows, payload_len):
    db = Database(db_path)
    db.enable_wal()
    batch = []
    for i in range(1, rows + 1):
        batch.append(row_for(i, payload_len))
        if len(batch) == 1000:
            db["items"].insert_all(batch, pk="id")
            batch = []
    if batch:
        db["items"].insert_all(batch, pk="id")
    db["items"].create_index(["name"])
    db.conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.conn.close()
    print("BUILT")


def cmd_migrate(db_path, rows, kill_at, writes_file):
    db = Database(db_path)
    state = {"batches": 0, "wrote": False}

    def do_concurrent_writes():
        writer = Database(db_path)
        writer.conn.execute("PRAGMA busy_timeout = 30000")
        writer["items"].insert(row_for(rows + 1, 100))
        writer["items"].insert(row_for(rows + 2, 100))
        writer["items"].update(1, {"name": "updated-1"})
        writer["items"].delete(2)
        writer.conn.close()
        Path(writes_file).write_text(
            json.dumps(
                {
                    "inserted": [rows + 1, rows + 2],
                    "updated": {"1": "updated-1"},
                    "deleted": [2],
                }
            )
        )

    def on_batch(migration):
        state["batches"] += 1
        if not state["wrote"]:
            do_concurrent_writes()
            state["wrote"] = True
        if kill_at == "batch:{}".format(state["batches"]):
            print("KILLED at batch", state["batches"], flush=True)
            os._exit(42)

    def before_swap(migration):
        if kill_at == "before_swap":
            print("KILLED before swap", flush=True)
            os._exit(42)

    migration = OnlineMigration(
        db, "items", on_batch=on_batch, before_swap=before_swap, **MIGRATION_KWARGS
    )
    migration.run()
    print("MIGRATION DONE")


def cmd_recover(db_path):
    db = Database(db_path)
    start = time.perf_counter()
    OnlineMigration(db, "items", **MIGRATION_KWARGS).run()
    elapsed = time.perf_counter() - start
    print(f"RECOVERED {elapsed:.3f}")


def cmd_verify(db_path, rows, payload_len, writes_file):
    db = Database(db_path)
    conn = db.conn
    conn.execute("PRAGMA busy_timeout = 30000")

    columns = {row[1]: row for row in conn.execute("PRAGMA table_info(items)")}
    assert columns["price"][2].upper() == "REAL", f"price type: {columns['price'][2]}"
    assert columns["id"][5] == 1, "id should be the primary key"

    indexes = {
        row[1]
        for row in conn.execute("PRAGMA index_list(items)")
        if not row[1].startswith("sqlite_autoindex_")
    }
    assert indexes == {"idx_items_price"}, f"indexes: {indexes}"
    index_columns = [
        row[2] for row in conn.execute("PRAGMA index_info(idx_items_price)")
    ]
    assert index_columns == ["price"], f"index columns: {index_columns}"

    integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
    assert integrity == "ok", f"integrity_check: {integrity}"
    fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    assert not fk_violations, f"foreign_key_check: {fk_violations}"

    leftovers = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE name LIKE '__om_%' "
            "OR name LIKE '%_new_m%' OR type = 'trigger'"
        )
    ]
    assert not leftovers, f"leftover migration objects: {leftovers}"
    pending = OnlineMigration.pending(db)
    assert not pending, f"pending migrations: {pending}"

    writes = {}
    if writes_file and Path(writes_file).exists():
        writes = json.loads(Path(writes_file).read_text())
    expected = {}
    for i in range(1, rows + 1):
        expected[i] = (i, f"name-{i}", float(f"{i}.5"), payload(i, payload_len))
    for deleted in writes.get("deleted", []):
        expected.pop(deleted)
    for key, value in writes.get("updated", {}).items():
        row = expected[int(key)]
        expected[int(key)] = (row[0], value, row[2], row[3])
    for inserted in writes.get("inserted", []):
        expected[inserted] = (
            inserted,
            f"name-{inserted}",
            float(f"{inserted}.5"),
            payload(inserted, 100),
        )
    digest = hashlib.sha256()
    for i in sorted(expected):
        digest.update(repr(expected[i]).encode())
        digest.update(b"\n")
    expected_digest = digest.hexdigest()
    actual_digest = actual_hash(conn)
    assert actual_digest == expected_digest, "data hash mismatch"
    db.conn.close()
    print("VERIFY OK")


def main(argv):
    command = argv[0]
    if command == "build":
        cmd_build(argv[1], int(argv[2]), int(argv[3]))
    elif command == "migrate":
        cmd_migrate(argv[1], int(argv[2]), argv[3], argv[4])
    elif command == "recover":
        cmd_recover(argv[1])
    elif command == "verify":
        cmd_verify(argv[1], int(argv[2]), int(argv[3]), argv[4])
    else:
        raise SystemExit(f"unknown command: {command}")


if __name__ == "__main__":
    main(sys.argv[1:])
