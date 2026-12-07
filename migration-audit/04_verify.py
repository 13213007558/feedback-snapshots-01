"""Read-only migration verification: prove the three audit propositions.

P1  every store opens (file openable, references intact, writes rejected)
P2  source and target expose identical CURRENT values
P3  every historical reader sees the SAME revision at every transaction
    boundary on source and target; the packed control copy is proven
    unable to do so (negative control)

The script never opens the source archive in a writable mode.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone

from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.POSException import POSKeyError
from ZODB.utils import z64

from common import (
    CONTROL_FS,
    EVIDENCE,
    HERE,
    SOURCE_FS,
    TARGET_FS,
    canonical_record_digest,
    file_meta,
    list_tids,
    oid_hex,
    open_ro,
    snapshot_state,
    tid_hex,
    write_evidence,
)

FSREFS = os.path.join(os.path.dirname(HERE), ".venv", "bin", "fsrefs")


class Results:
    def __init__(self):
        self.checks = []

    def record(self, check_id, title, passed, evidence, detail=None):
        self.checks.append(
            {
                "id": check_id,
                "title": title,
                "status": "PASS" if passed else "FAIL",
                "evidence_file": evidence,
                "detail": detail or {},
            }
        )
        marker = "PASS" if passed else "FAIL"
        print(f"[{marker}] {check_id} {title}")

    @property
    def all_passed(self):
        return all(item["status"] == "PASS" for item in self.checks)


def _all_oids(storage):
    oids = set()
    for txn in storage.iterator():
        for record in txn:
            oids.add(record.oid)
    return sorted(oids)


def _current_rows(storage):
    rows = {}
    for oid in _all_oids(storage):
        try:
            data, serial = storage.load(oid, b"")
        except POSKeyError:
            rows[oid_hex(oid)] = {"deleted": True}
            continue
        rows[oid_hex(oid)] = {
            "serial": tid_hex(serial),
            "pickle_sha256": hashlib.sha256(data).hexdigest(),
        }
    return rows


def _fsrefs(path):
    proc = subprocess.run(
        [FSREFS, path], capture_output=True, text=True, check=False
    )
    return {
        "command": f"fsrefs {os.path.relpath(path, HERE)}",
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
        "references_intact": proc.returncode == 0,
    }


def check_openability(results, paths, evidence_name):
    block = {}
    for label, path in paths.items():
        storage = open_ro(path)
        try:
            tids = list_tids(storage)
            digest = canonical_record_digest(storage)
            entry = {
                "opened_read_only": True,
                "transaction_count": len(tids),
                "object_count": len(storage),
                "last_tid": tid_hex(storage.lastTransaction()),
                "fsrefs": _fsrefs(path),
                "canonical_digest": digest,
                "file": file_meta(path),
            }
        finally:
            storage.close()
        block[label] = entry
    write_evidence(evidence_name, block)
    ok = all(
        item["fsrefs"]["references_intact"] and item["transaction_count"] > 0
        for item in block.values()
    )
    results.record(
        "P1-open",
        "all three stores open read-only with intact references",
        ok,
        evidence_name,
        {label: item["fsrefs"]["command"] for label, item in block.items()},
    )
    return block


def check_read_only_enforced(results, paths, evidence_name):
    block = {}
    for label, path in paths.items():
        storage = open_ro(path)
        try:
            storage_error = None
            try:
                storage.store(b"\x00" * 8, z64, b"x", "", storage)
            except Exception as exc:  # noqa: BLE001 - audit records type/message
                storage_error = {"type": type(exc).__name__, "message": str(exc)}
            db = DB(storage)
            db_error = None
            try:
                conn = db.open()
                conn.root()["probe"] = 1
                import transaction

                transaction.commit()
            except Exception as exc:  # noqa: BLE001
                db_error = {"type": type(exc).__name__, "message": str(exc)}
            finally:
                db.close()
            block[label] = {
                "storage_store_attempt": storage_error,
                "db_commit_attempt": db_error,
                "writes_rejected": storage_error is not None and db_error is not None,
                "expected_error_types": ["ReadOnlyError"],
            }
        finally:
            storage.close()
    write_evidence(evidence_name, block)
    ok = all(item["writes_rejected"] for item in block.values())
    results.record(
        "P1-readonly",
        "writes are rejected on every read-only store",
        ok,
        evidence_name,
        {label: item["storage_store_attempt"]["type"] for label, item in block.items()},
    )


def check_current_values(results, evidence_name):
    source = open_ro(SOURCE_FS)
    target = open_ro(TARGET_FS)
    control = open_ro(CONTROL_FS)
    try:
        source_rows = _current_rows(source)
        target_rows = _current_rows(target)
        control_rows = _current_rows(control)
        block = {
            "source": source_rows,
            "target": target_rows,
            "control": control_rows,
            "source_oid_count": len(source_rows),
            "target_oid_count": len(target_rows),
            "control_oid_count": len(control_rows),
            "source_equals_target": source_rows == target_rows,
            "source_equals_control": source_rows == control_rows,
        }
        # DB-level semantic spot check through the application object graph.
        semantic = {}
        for label, path in (("source", SOURCE_FS), ("target", TARGET_FS),
                            ("control", CONTROL_FS)):
            store = open_ro(path)
            db = DB(store)
            try:
                conn = db.open()
                ledger = conn.root()["ledger"]
                semantic[label] = {
                    "title": ledger.title,
                    "counter": ledger.counter,
                    "entries": [
                        entry.as_dict() for entry in ledger.entries.values()
                    ],
                }
            finally:
                db.close()
                store.close()
        block["semantic_root_ledger"] = semantic
        block["semantic_all_equal"] = (
            semantic["source"] == semantic["target"] == semantic["control"]
        )
    finally:
        source.close()
        target.close()
        control.close()
    write_evidence(evidence_name, block)
    ok = (
        block["source_equals_target"]
        and block["source_equals_control"]
        and block["semantic_all_equal"]
    )
    results.record(
        "P2-current",
        "current object values and serials match across source/target/control",
        ok,
        evidence_name,
        {
            "oid_counts": [
                block["source_oid_count"],
                block["target_oid_count"],
                block["control_oid_count"],
            ]
        },
    )


def check_history_readers(results, openability_block, evidence_name):
    source = open_ro(SOURCE_FS)
    target = open_ro(TARGET_FS)
    control = open_ro(CONTROL_FS)
    try:
        source_tids = list_tids(source)
        target_tids = list_tids(target)
        boundary_block = {
            "source_tids": [tid_hex(tid) for tid in source_tids],
            "target_tids": [tid_hex(tid) for tid in target_tids],
            "tid_sequences_identical": source_tids == target_tids,
            "per_boundary": [],
        }
        all_match = boundary_block["tid_sequences_identical"]
        for tid in source_tids:
            src_snap = snapshot_state(source, tid)
            tgt_snap = snapshot_state(target, tid)
            match = src_snap == tgt_snap
            all_match = all_match and match
            boundary_block["per_boundary"].append(
                {
                    "before_tid": tid_hex(tid),
                    "visible_oid_count": len(src_snap),
                    "source_target_snapshot_identical": match,
                    "source_snapshot": src_snap,
                    "target_snapshot": tgt_snap,
                }
            )

        # DB.open(at=...) historical-connection check at each boundary midpoint.
        historical = {"per_connection": [], "all_equal": True}
        for index, tid in enumerate(source_tids[1:], start=1):
            row = {"at_tid": tid_hex(tid)}
            for label, path in (("source", SOURCE_FS), ("target", TARGET_FS)):
                store = open_ro(path)
                db = DB(store)
                try:
                    conn = db.open(at=tid)
                    ledger = conn.root()["ledger"]
                    row[label] = {
                        "title": ledger.title,
                        "counter": ledger.counter,
                        "entry_seqs": list(ledger.entries.keys()),
                        "connection_read_only": conn.isReadOnly(),
                    }
                finally:
                    db.close()
                    store.close()
            row["equal"] = row["source"] == row["target"]
            historical["all_equal"] = historical["all_equal"] and row["equal"]
            historical["per_connection"].append(row)

        # Negative control: a packed FileStorage keeps transaction anchors
        # but revisions older than the pack time are garbage collected.
        # For an object revised after the retained baseline, loadBefore at
        # an old boundary returns None where the source still has a real
        # revision, and DB.open(at=...) fails with POSKeyError. That loss
        # is exactly why a current-only copy cannot support boundary audit.
        negative = {"attempts": [], "history_removed_as_documented": True}
        revised_oid = b"\x00" * 7 + b"\x01"  # ledger oid, revised in every commit
        old_tid = source_tids[2]
        source_before = source.loadBefore(revised_oid, old_tid)
        control_before = control.loadBefore(revised_oid, old_tid)
        assert source_before is not None, "ledger revision must exist before commit-2"
        negative["attempts"].append(
            {
                "method": "storage.loadBefore",
                "oid": oid_hex(revised_oid),
                "before_tid": tid_hex(old_tid),
                "source_returns_serial": tid_hex(source_before[1]),
                "control_returns": (
                    "None (historical revision garbage collected)"
                    if control_before is None
                    else tid_hex(control_before[1])
                ),
                "source_historical_revision_lost_in_control":
                    control_before is None,
            }
        )
        if control_before is not None:
            negative["history_removed_as_documented"] = False

        # Storage-level snapshot proof: the control cannot reconstruct the
        # source's historical snapshot at an old boundary (records missing).
        old_snapshot_source = snapshot_state(source, old_tid)
        old_snapshot_control = snapshot_state(control, old_tid)
        negative["old_boundary_oid_counts"] = {
            "source_visible_oids": len(old_snapshot_source),
            "control_visible_oids": len(old_snapshot_control),
            "snapshots_equal": old_snapshot_source == old_snapshot_control,
        }
        if old_snapshot_source == old_snapshot_control:
            negative["history_removed_as_documented"] = False

        # DB-level demonstration: an historical reader works on source but
        # cannot materialize the same object on the packed control.
        db_row = {}
        for label, store_ref in (("source", source), ("control", control)):
            db = DB(store_ref)
            try:
                conn = db.open(at=old_tid)
                try:
                    ledger = conn.root()["ledger"]
                    db_row[label] = {
                        "at_tid": tid_hex(old_tid),
                        "outcome": "ok",
                        "title": getattr(ledger, "title", None),
                        "counter": ledger.counter,
                    }
                except Exception as exc:  # noqa: BLE001
                    db_row[label] = {
                        "at_tid": tid_hex(old_tid),
                        "outcome": "object-unavailable",
                        "error_type": type(exc).__name__,
                        "message": str(exc),
                    }
            finally:
                db.close()
        negative["historical_connection_values"] = db_row
        negative["source_reader_works_control_reader_fails"] = (
            db_row["source"]["outcome"] == "ok"
            and db_row["control"]["outcome"] == "object-unavailable"
        )
        if not negative["source_reader_works_control_reader_fails"]:
            negative["history_removed_as_documented"] = False
        negative["control_transaction_count"] = len(list_tids(control))
        negative["source_transaction_count"] = len(source_tids)

        block = {
            "boundary_snapshots": boundary_block,
            "historical_connections": historical,
            "negative_control": negative,
        }
    finally:
        source.close()
        target.close()
        control.close()
    write_evidence(evidence_name, block)
    ok = (
        all_match
        and historical["all_equal"]
        and negative["history_removed_as_documented"]
    )
    results.record(
        "P3-history",
        "every transaction boundary returns identical revisions; control cannot",
        ok,
        evidence_name,
        {
            "boundaries_checked": len(boundary_block["per_boundary"]),
            "historical_connections_checked": len(historical["per_connection"]),
        },
    )


def main() -> int:
    results = Results()
    paths = {"source": SOURCE_FS, "target": TARGET_FS, "control": CONTROL_FS}
    openability = check_openability(results, paths, "04a-openability.json")
    check_read_only_enforced(results, paths, "04b-read-only-enforced.json")
    check_current_values(results, "04c-current-values.json")
    check_history_readers(results, openability, "04d-history-readers.json")

    with open(os.path.join(EVIDENCE, "02-source-baseline.json"), encoding="utf-8") as fh:
        baseline = json.load(fh)
    digest_match = (
        openability["target"]["canonical_digest"]["transaction_chain_sha256"]
        == baseline["canonical_digest"]["transaction_chain_sha256"]
        and openability["target"]["canonical_digest"]["data_record_chain_sha256"]
        == baseline["canonical_digest"]["data_record_chain_sha256"]
    )
    results.record(
        "P2-digest",
        "target canonical transaction/record digest equals frozen source baseline",
        digest_match,
        "04a-openability.json",
        {"baseline": "02-source-baseline.json"},
    )

    summary = {
        "generated_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "overall": "PASS" if results.all_passed else "FAIL",
        "checks": results.checks,
    }
    write_evidence("04-summary.json", summary)
    print(f"\noverall: {summary['overall']} ({len(results.checks)} checks)")
    return 0 if results.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
