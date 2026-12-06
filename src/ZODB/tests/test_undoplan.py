"""Tests for ZODB.undoplan: portable, preflight-checked batch undo plans.

These tests cover the contract exercised by the end-to-end matrix in
``undo_plan_lab``:

* plan documents serialize/round-trip and carry transaction + version
  bindings;
* independent commits on unrelated objects do not invalidate a plan;
* new commits on related objects reject the whole plan with no write;
* a clean batch is undone in one undo transaction;
* a mid-batch storage failure rolls the first undo back;
* the CLI works in-process and in a separate subprocess.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import transaction
from persistent import Persistent
from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.POSException import MultipleUndoErrors

from ZODB import undoplan


class SampleObject(Persistent):
    """Minimal history-bearing persistent object."""

    def __init__(self, value):
        self.value = value


def commit_note(description, user="tester"):
    txn = transaction.get()
    txn.setUser(user, "/undoplan-tests")
    txn.note(description)
    transaction.commit()


def seed_world(base):
    """Create a database with alpha/beta each carrying several versions."""
    path = Path(base) / "Data.fs"
    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    root = conn.root()
    root.alpha = SampleObject("A-v0")
    root.beta = SampleObject("B-v0")
    commit_note("init")
    root.alpha.value = "A-v1"
    commit_note("alpha-v1")
    root.beta.value = "B-v1"
    commit_note("beta-v1")
    root.alpha.value = "A-BAD"
    commit_note("alpha-bad")
    root.beta.value = "B-BAD"
    commit_note("beta-bad")
    meta = {
        "path": str(path),
        "alpha_oid": root.alpha._p_oid.hex(),
        "beta_oid": root.beta._p_oid.hex(),
    }
    conn.close()
    db.close()
    return meta


def inject(base, attr, value, description):
    path = Path(base) / "Data.fs"
    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    obj = getattr(conn.root(), attr)
    obj.value = value
    commit_note(description, user="connection-2")
    tid = storage.lastTransaction().hex()
    oid = obj._p_oid.hex()
    conn.close()
    db.close()
    return {"tid": tid, "oid": oid}


def reopen_values(base):
    path = Path(base) / "Data.fs"
    storage = FileStorage(str(path))
    db = DB(storage)
    conn = db.open()
    try:
        return {
            "alpha": conn.root().alpha.value,
            "beta": conn.root().beta.value,
        }
    finally:
        conn.close()
        db.close()


def history_of(base):
    storage = FileStorage(str(Path(base) / "Data.fs"))
    try:
        return undoplan.inspect_storage(storage)
    finally:
        storage.close()


class UndoPlanContractTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="zodb-undoplan-test-")
        self.base = Path(self._tmp.name)
        self.meta = seed_world(self.base)

    def tearDown(self):
        self._tmp.cleanup()

    def build(self, selectors, **kwargs):
        storage = FileStorage(self.meta["path"])
        try:
            return undoplan.build_plan(storage, selectors, **kwargs)
        finally:
            storage.close()

    def execute(self, plan):
        return undoplan.execute_plan(plan)

    def test_plan_captures_transactions_and_version_bindings(self):
        plan = self.build(["alpha-bad", "beta-bad"], created_by="tester")
        self.assertEqual(plan.schema, undoplan.PLAN_SCHEMA)
        self.assertEqual(
            [step.description for step in plan.steps],
            ["alpha-bad", "beta-bad"],
        )
        self.assertEqual(
            [step.source_tid for step in plan.steps],
            [
                self._tid_of("alpha-bad"),
                self._tid_of("beta-bad"),
            ],
        )
        for step in plan.steps:
            self.assertEqual(
                undoplan.decode_undo_id(step.undo_id).hex(), step.source_tid
            )
        self.assertEqual(
            plan.related_oids,
            sorted([self.meta["alpha_oid"], self.meta["beta_oid"]]),
        )
        alpha_binding = plan.baseline_heads[self.meta["alpha_oid"]]
        self.assertEqual(alpha_binding.tid, self._tid_of("alpha-bad"))
        storage = FileStorage(self.meta["path"])
        try:
            data, tid = storage.load(bytes.fromhex(self.meta["alpha_oid"]), "")
        finally:
            storage.close()
        self.assertEqual(tid.hex(), alpha_binding.tid)
        self.assertEqual(hashlib.sha256(data).hexdigest(), alpha_binding.sha256)
        alpha_step = plan.steps[0]
        alpha_record = alpha_step.objects[0]
        self.assertEqual(alpha_record.oid, self.meta["alpha_oid"])
        self.assertEqual(alpha_record.previous_tid, self._tid_of("alpha-v1"))
        self.assertEqual(alpha_record.op, "modify")

    def test_plan_json_round_trips_across_connections(self):
        plan = self.build(["alpha-bad"])
        plan_path = self.base / "plan.json"
        plan.write(plan_path)
        loaded = undoplan.UndoPlan.read(plan_path)
        self.assertEqual(loaded.to_dict(), plan.to_dict())
        on_disk = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["schema"], "zodb-undo-plan/1")
        self.assertIn("baseline_heads", on_disk)

    def test_empty_and_unknown_selectors_are_rejected(self):
        with self.assertRaises(undoplan.PlanFormatError):
            self.build([])
        with self.assertRaises(undoplan.PlanFormatError):
            self.build(["does-not-exist"])

    def test_unrelated_commit_does_not_invalidate_plan(self):
        plan = self.build(["alpha-bad"])
        injection = inject(self.base, "beta", "B-UNRELATED", "beta-other-commit")

        result = self.execute(plan)
        self.assertEqual(result.status, "committed", result.error)
        self.assertIsNotNone(result.undo_tid)
        self.assertEqual(
            [t["description"] for t in result.preflight["new_transactions_since_plan"]],
            ["beta-other-commit"],
        )
        self.assertEqual(reopen_values(self.base), {"alpha": "A-v1", "beta": "B-UNRELATED"})

        history = history_of(self.base)
        undo_txns = [
            t for t in history["transactions"]
            if t["description"].startswith("undo-plan ")
        ]
        self.assertEqual(len(undo_txns), 1)
        self.assertEqual(
            sorted(r["oid"] for r in undo_txns[0]["records"]),
            [self.meta["alpha_oid"]],
        )
        self.assertEqual(history["undo_info"][0]["tid"], result.undo_tid)
        # The original selected transaction is still present.
        descriptions = {t["description"] for t in history["transactions"]}
        self.assertIn("alpha-bad", descriptions)
        self.assertIn("beta-other-commit", descriptions)

    def test_related_conflict_rejects_entire_plan_without_write(self):
        plan = self.build(["alpha-bad"])
        injection = inject(self.base, "alpha", "A-RIVAL", "alpha-conflict")

        result = self.execute(plan)
        self.assertEqual(result.status, "rejected")
        self.assertEqual(result.undo_tid, None)
        codes = [item["code"] for item in result.rejections]
        self.assertIn(undoplan.REASON_RELATED_ADVANCED, codes)
        rejection = next(
            item for item in result.rejections
            if item["code"] == undoplan.REASON_RELATED_ADVANCED
        )
        self.assertEqual(rejection["details"]["oid"], self.meta["alpha_oid"])
        self.assertEqual(rejection["details"]["expected_tid"], self._tid_of("alpha-bad"))
        self.assertEqual(rejection["details"]["actual_tid"], injection["tid"])

        history = history_of(self.base)
        self.assertEqual(
            [t for t in history["transactions"]
             if t["description"].startswith("undo-plan ")],
            [],
        )
        self.assertEqual(history["last_tid"], injection["tid"])
        self.assertEqual(
            reopen_values(self.base), {"alpha": "A-RIVAL", "beta": "B-BAD"}
        )

    def test_batch_success_is_one_atomic_undo_transaction(self):
        plan = self.build(["alpha-bad", "beta-bad"])
        result = self.execute(plan)
        self.assertEqual(result.status, "committed", result.error)
        self.assertEqual(len(result.applied), 2)

        history = history_of(self.base)
        undo_txns = [
            t for t in history["transactions"]
            if t["description"].startswith("undo-plan ")
        ]
        self.assertEqual(len(undo_txns), 1)
        self.assertEqual(
            sorted(r["oid"] for r in undo_txns[0]["records"]),
            sorted([self.meta["alpha_oid"], self.meta["beta_oid"]]),
        )
        prev_by_oid = {
            r["oid"]: r["previous_tid"] for r in undo_txns[0]["records"]
        }
        self.assertEqual(prev_by_oid[self.meta["alpha_oid"]], self._tid_of("alpha-v1"))
        self.assertEqual(prev_by_oid[self.meta["beta_oid"]], self._tid_of("beta-v1"))
        self.assertEqual(
            reopen_values(self.base), {"alpha": "A-v1", "beta": "B-v1"}
        )

    def test_batch_second_half_conflict_rejects_before_any_write(self):
        plan = self.build(["alpha-bad", "beta-bad"])
        injection = inject(self.base, "beta", "B-CONFLICT", "beta-batch-conflict")

        result = self.execute(plan)
        self.assertEqual(result.status, "rejected")
        rejection = next(
            item for item in result.rejections
            if item["code"] == undoplan.REASON_RELATED_ADVANCED
        )
        self.assertEqual(rejection["details"]["oid"], self.meta["beta_oid"])
        self.assertEqual(rejection["details"]["actual_tid"], injection["tid"])

        history = history_of(self.base)
        self.assertEqual(
            [t for t in history["transactions"]
             if t["description"].startswith("undo-plan ")],
            [],
        )
        self.assertEqual(history["last_tid"], injection["tid"])
        # First half's undo must not have landed.
        self.assertEqual(
            reopen_values(self.base),
            {"alpha": "A-BAD", "beta": "B-CONFLICT"},
        )

    def test_storage_level_midbatch_failure_rolls_back_first_undo(self):
        injection = inject(self.base, "beta", "B-STORAGE-CONFLICT", "beta-conflict")
        storage = FileStorage(self.meta["path"])
        db = DB(storage)
        try:
            entries = undoplan.undo_info_entries(storage)
            undo_id = {e["description"]: e["undo_id"] for e in entries}
            txn = transaction.get()
            txn.setUser("undo-worker", "/test")
            txn.note("raw-batch-attempt")
            with self.assertRaises(MultipleUndoErrors):
                db.undoMultiple(
                    [
                        undo_id["alpha-bad"].encode("ascii"),
                        undo_id["beta-bad"].encode("ascii"),
                    ],
                    txn,
                )
                transaction.commit()
            transaction.abort()
        finally:
            db.close()

        history = history_of(self.base)
        self.assertEqual(history["last_tid"], injection["tid"])
        self.assertEqual(
            [t for t in history["transactions"]
             if t["description"] == "raw-batch-attempt"],
            [],
        )
        self.assertEqual(
            reopen_values(self.base),
            {"alpha": "A-BAD", "beta": "B-STORAGE-CONFLICT"},
        )

    def test_cli_plan_and_execute_in_process(self):
        plan_path = self.base / "cli-plan.json"
        rc = undoplan.main(
            [
                "plan",
                self.meta["path"],
                "--select",
                "alpha-bad",
                "--output",
                str(plan_path),
            ]
        )
        self.assertEqual(rc, undoplan.EXIT_OK)
        self.assertTrue(plan_path.exists())

        result_path = self.base / "cli-result.json"
        rc = undoplan.main(
            ["execute", str(plan_path), "--result", str(result_path)]
        )
        self.assertEqual(rc, undoplan.EXIT_OK)
        result = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "committed")
        self.assertEqual(
            reopen_values(self.base), {"alpha": "A-v1", "beta": "B-BAD"}
        )

    def test_cli_execute_rejected_exit_code(self):
        plan = self.build(["alpha-bad"])
        plan_path = self.base / "conflict-plan.json"
        plan.write(plan_path)
        inject(self.base, "alpha", "A-RIVAL", "alpha-conflict")
        result_path = self.base / "conflict-result.json"
        rc = undoplan.main(
            ["execute", str(plan_path), "--result", str(result_path)]
        )
        self.assertEqual(rc, undoplan.EXIT_REJECTED)
        result = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "rejected")

    def test_cli_subprocess_executes_plan_with_fresh_connection(self):
        plan = self.build(["alpha-bad", "beta-bad"])
        plan_path = self.base / "subprocess-plan.json"
        result_path = self.base / "subprocess-result.json"
        plan.write(plan_path)
        src_root = Path(undoplan.__file__).resolve().parents[1]
        env = dict(os.environ)
        env["PYTHONPATH"] = str(src_root) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "ZODB.undoplan",
                "execute",
                str(plan_path),
                "--result",
                str(result_path),
            ],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(result["status"], "committed")
        self.assertNotEqual(result["pid"], os.getpid())
        self.assertEqual(
            reopen_values(self.base), {"alpha": "A-v1", "beta": "B-v1"}
        )

    def _tid_of(self, description):
        history = history_of(self.base)
        match = [t["tid"] for t in history["transactions"] if t["description"] == description]
        self.assertEqual(len(match), 1, description)
        return match[0]


if __name__ == "__main__":
    unittest.main()
