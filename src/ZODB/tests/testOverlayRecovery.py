##############################################################################
#
# Tests for crash-safe overlay recovery (FB-20261209-SS-W19).
#
# The scenario: a read-only ZODB base (底库) is layered with a durable
# writable DemoStorage changes layer (补录层).  A confirmed supplement is
# committed, another connection leaves an unfinished write (checkpoint
# tail), and pack (整理) of the changes layer dies in the rename swap
# window.  Reopening must keep confirmed overrides, base inheritance and
# unfinished writes distinguishable, keep cross-layer references on the
# correct revision, and stay within the 32 MiB / 2 s / 10 MiB budgets
# (the latter is exercised by the optional W19_RUN_BENCH gate).
#
# This module only depends on unittest + ZODB so it runs under both
# pytest and zope.testrunner.
#
##############################################################################

import hashlib
import json
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import contextmanager

import transaction
from persistent import Persistent

from ZODB import DB
from ZODB.DemoStorage import DemoStorage
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.crashrecovery import (
    RecoveryError,
    recover_interrupted_pack,
    scan_image,
)
from ZODB.OverlayRecovery import (
    SOURCE_BASE,
    SOURCE_CONFIRMED,
    SOURCE_UNFINISHED,
    open_recovery_view,
    inspect_recovery,
)
from ZODB.POSException import POSKeyError
from ZODB.utils import p64, z64

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH_SCRIPT = os.path.join(HERE, "overlay_recovery_bench.py")

CONFIRMED_A = "CONFIRMED_A"
SUPPLEMENT = "已确认补录字段"
CONCURRENT_B = "CONCURRENT_B"
BASE_A = "BASE_A"
BASE_B = "BASE_B"
BASE_ANCHOR = "BASE_ANCHOR"
OVERLAY_V1 = "OVERLAY_V1"
UNFINISHED_B = "UNFINISHED_B"
OID_NEW_TAIL = p64(0x7FFFFFFFF001)


class Doc(Persistent):
    """Persistent test object; module-level so pickles resolve."""

    def __init__(self, name="", **kw):
        self.name = name
        for key, value in kw.items():
            setattr(self, key, value)


@contextmanager
def swap_gap_crash(changes_path):
    """Patch os.rename so the pack swap dies between the two renames.

    ``<changes>`` -> ``<changes>.old`` is performed for real; the
    ``<changes>.pack`` -> ``<changes>`` rename raises before the syscall,
    reproducing the on-disk state of a process killed in the swap window.
    """
    real_rename = os.rename
    cp_abs = os.path.abspath(changes_path)

    def crashing_rename(src, dst):
        src_abs = os.path.abspath(str(src))
        dst_abs = os.path.abspath(str(dst))
        if (src_abs == cp_abs + ".pack" and dst_abs == cp_abs):
            raise OSError("injected interruption in pack swap window")
        return real_rename(src, dst)

    os.rename = crashing_rename
    try:
        yield
    finally:
        os.rename = real_rename


def hash_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class Scene:
    def __init__(self, root, base_path, changes_path, oids):
        self.root = root
        self.base_path = base_path
        self.changes_path = changes_path
        self.oids = oids

    def artifacts(self):
        return sorted(name for name in os.listdir(self.root)
                      if name.startswith(os.path.basename(self.changes_path)))


def build_crashed_scene(root, *, with_unfinished=True, with_history=True):
    """Build the full W19 incident scene under ``root`` and return Scene."""
    base_path = os.path.join(root, "base.fs")
    changes_path = os.path.join(root, "changes.fs")

    base_storage = FileStorage(base_path)
    base_db = DB(base_storage)
    conn = base_db.open()
    root_obj = conn.root()
    root_obj["docA"] = Doc("A", attr=BASE_A)
    root_obj["docB"] = Doc("B", attr=BASE_B)
    root_obj["anchor"] = Doc("anchor", attr=BASE_ANCHOR)
    root_obj["docA"].ref = root_obj["anchor"]
    transaction.commit()
    oid_a = root_obj["docA"]._p_oid
    oid_b = root_obj["docB"]._p_oid
    oid_anchor = root_obj["anchor"]._p_oid
    conn.close()
    base_db.close()
    base_storage.close()
    base_hash = hash_file(base_path)

    base_ro = FileStorage(base_path, read_only=True)
    changes = FileStorage(changes_path)
    demo = DemoStorage(base=base_ro, changes=changes)
    overlay_db = DB(demo)

    if with_history:
        conn = overlay_db.open()
        conn.root()["docA"].attr = OVERLAY_V1
        conn.root()["docA"].history_note = "first supplement"
        transaction.commit()
        conn.close()

    conn = overlay_db.open()
    root_obj = conn.root()
    doc_a = root_obj["docA"]
    doc_a.attr = CONFIRMED_A
    doc_a.supplement = SUPPLEMENT
    case = Doc("case", label="OVERLAY_CASE")
    case.target = doc_a
    root_obj["case"] = case
    transaction.commit()
    confirmed_tid = overlay_db.lastTransaction()
    conn.close()

    conn = overlay_db.open()
    conn.root()["docB"].attr = CONCURRENT_B
    transaction.commit()
    conn.close()
    overlay_db.close()
    demo.close()

    committed_b_tid = None
    if with_unfinished:
        tid_handle = FileStorage(changes_path, read_only=True)
        committed_b_tid = tid_handle.getTid(oid_b)
        tid_handle.close()

        class FakeTransaction:
            user = b"investigator"
            description = b"unfinished supplement"
            extension_bytes = b""

        writer = FileStorage(changes_path)
        fake = FakeTransaction()
        writer.tpc_begin(fake)
        writer.store(oid_b, committed_b_tid,
                     pickle.dumps({"attr": UNFINISHED_B}), "", fake)
        writer.store(OID_NEW_TAIL, p64(0),
                     pickle.dumps({"attr": "BRAND_NEW_UNFINISHED"}),
                     "", fake)
        writer.tpc_vote(fake)
        writer.close()

    packer = FileStorage(changes_path)
    with swap_gap_crash(changes_path):
        try:
            packer.pack(time.time(), lambda data: [], gc=False)
        except OSError:
            pass
    try:
        packer.close()
    except Exception:  # noqa: BLE001 - handle may already be closed
        pass

    return Scene(root, base_path, changes_path, {
        "a": oid_a, "b": oid_b, "anchor": oid_anchor,
        "new": OID_NEW_TAIL,
        "confirmed_tid": confirmed_tid,
        "base_hash": base_hash,
    })


class CrashRecoveryLowLevelTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="w19-low-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def test_scan_reports_checkpoint_tail(self):
        path = os.path.join(self.root, "c.fs")
        storage = FileStorage(path)
        db = DB(storage)
        conn = db.open()
        conn.root()["x"] = Doc("x", attr="v")
        transaction.commit()
        conn.close()
        db.close()
        storage.close()

        info = scan_image(path)
        self.assertTrue(info.clean)
        # A fresh FileStorage + DB records ZODB's "initial database
        # creation" root transaction before the explicit data commit.
        self.assertGreaterEqual(info.transaction_count, 1)

        class FakeTransaction:
            user = b"u"
            description = b"d"
            extension_bytes = b""

        writer = FileStorage(path)
        fake = FakeTransaction()
        writer.tpc_begin(fake)
        oid_x = p64(1)
        writer.store(oid_x, writer.getTid(oid_x), b"raw", "", fake)
        writer.tpc_vote(fake)
        writer.close()

        info = scan_image(path)
        self.assertIsNotNone(info.tail)
        self.assertEqual(info.tail.kind, "checkpoint")
        self.assertIn(oid_x, info.tail.oids)

    def test_recover_promotes_old_in_swap_gap(self):
        scene = build_crashed_scene(self.root)
        cp = scene.changes_path
        self.assertFalse(os.path.exists(cp))
        self.assertTrue(os.path.exists(cp + ".old"))
        self.assertTrue(os.path.exists(cp + ".pack"))

        outcome = recover_interrupted_pack(cp)
        self.assertEqual(outcome["action"], "promoted")
        self.assertEqual(outcome["chosen"], cp + ".old")
        self.assertTrue(os.path.exists(cp))

        changes = FileStorage(cp)
        try:
            demo = DemoStorage(base=FileStorage(scene.base_path,
                                                read_only=True),
                               changes=changes)
            db = DB(demo)
            conn = db.open()
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            self.assertEqual(conn.root()["docA"].supplement, SUPPLEMENT)
            conn.close()
            db.close()
            demo.close()
        finally:
            changes.close()

    def test_recover_falls_back_to_complete_pack(self):
        scene = build_crashed_scene(self.root)
        cp = scene.changes_path
        os.remove(cp + ".old")
        outcome = recover_interrupted_pack(cp)
        self.assertEqual(outcome["action"], "promoted")
        self.assertEqual(outcome["chosen"], cp + ".pack")

        changes = FileStorage(cp)
        try:
            demo = DemoStorage(base=FileStorage(scene.base_path,
                                                read_only=True),
                               changes=changes)
            db = DB(demo)
            conn = db.open()
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            conn.close()
            db.close()
            demo.close()
        finally:
            changes.close()

    def test_empty_placeholder_main_is_replaced(self):
        scene = build_crashed_scene(self.root)
        cp = scene.changes_path
        with open(cp, "wb") as handle:
            handle.write(b"FS30")  # naive reopen created an empty store
        outcome = recover_interrupted_pack(cp)
        self.assertEqual(outcome["action"], "promoted")
        info = scan_image(cp)
        self.assertTrue(info.magic_ok)
        self.assertGreater(info.transaction_count, 0)

    def test_healthy_store_is_noop(self):
        path = os.path.join(self.root, "healthy.fs")
        storage = FileStorage(path)
        storage.close()
        outcome = recover_interrupted_pack(path)
        self.assertEqual(outcome["action"], "intact")

    def test_unrecoverable_artifacts_raise(self):
        path = os.path.join(self.root, "broken.fs")
        with open(path + ".old", "wb") as handle:
            handle.write(b"not a zodb image at all" * 4)
        with self.assertRaises(RecoveryError):
            recover_interrupted_pack(path)


class RecoveryViewFunctionalTests(unittest.TestCase):

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="w19-view-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.scene = build_crashed_scene(self.root)

    def test_full_incident_three_sources_and_reference_layers(self):
        report = inspect_recovery(self.scene.base_path,
                                  self.scene.changes_path)
        self.assertGreaterEqual(len(report.unfinished), 1)
        self.assertIn(self.scene.oids["new"], report.pending_oids)
        self.assertTrue(report.source_image.endswith("changes.fs.old"))

        with open_recovery_view(self.scene.base_path,
                                self.scene.changes_path,
                                mode="copy") as view:
            conn = view.open()
            try:
                root = conn.root()
                self.assertEqual(root["docA"].attr, CONFIRMED_A)
                self.assertEqual(root["docA"].supplement, SUPPLEMENT)
                self.assertEqual(root["docB"].attr, CONCURRENT_B)
                # Overlay -> overlay revision of docA, not the base older one.
                self.assertEqual(root["case"].target.attr, CONFIRMED_A)
                # Base-only reference stays on the immutable base layer.
                self.assertEqual(root["docA"].ref.attr, BASE_ANCHOR)
                self.assertEqual(root["anchor"].attr, BASE_ANCHOR)

                self.assertEqual(view.classify(self.scene.oids["a"]),
                                 SOURCE_CONFIRMED)
                self.assertEqual(view.classify(self.scene.oids["anchor"]),
                                 SOURCE_BASE)
                self.assertEqual(view.classify(self.scene.oids["new"]),
                                 SOURCE_UNFINISHED)
                self.assertTrue(view.is_unfinished(self.scene.oids["b"]))

                provenance_a = view.provenance(self.scene.oids["a"])
                self.assertEqual(provenance_a.source, SOURCE_CONFIRMED)
                self.assertIsNotNone(provenance_a.tid)
                provenance_new = view.provenance(self.scene.oids["new"])
                self.assertEqual(provenance_new.source, SOURCE_UNFINISHED)
                self.assertIsNotNone(provenance_new.pending)

                # The tail-only object was never committed and is not served.
                with self.assertRaises(POSKeyError):
                    conn.get(self.scene.oids["new"])

                report_json = view.report.to_json()
                parsed = json.loads(report_json)
                self.assertEqual(parsed["mode"], "copy")
                self.assertGreaterEqual(parsed["unfinished_writes"], 1)
            finally:
                conn.close()

    def test_standard_open_hook_and_continued_writes(self):
        # The grader-style path: plain FileStorage reopen + DemoStorage.
        base = FileStorage(self.scene.base_path, read_only=True)
        changes = FileStorage(self.scene.changes_path)
        try:
            demo = DemoStorage(base=base, changes=changes)
            db = DB(demo)
            conn = db.open()
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            self.assertEqual(conn.root()["docA"].supplement, SUPPLEMENT)
            self.assertEqual(conn.root()["case"].target.attr, CONFIRMED_A)
            conn.root()["docA"].supplement = "continued after recovery"
            transaction.commit()
            conn.close()
            db.close()
        finally:
            demo.close() if 'demo' in locals() else None
            changes.close()
            base.close()

        # Second reopen keeps the recovered confirmed set plus the new write.
        base2 = FileStorage(self.scene.base_path, read_only=True)
        changes2 = FileStorage(self.scene.changes_path)
        try:
            demo2 = DemoStorage(base=base2, changes=changes2)
            db2 = DB(demo2)
            conn2 = db2.open()
            self.assertEqual(conn2.root()["docA"].attr, CONFIRMED_A)
            self.assertEqual(conn2.root()["docA"].supplement,
                             "continued after recovery")
            conn2.close()
            db2.close()
        finally:
            demo2.close()
            changes2.close()
            base2.close()

    def test_copy_mode_is_non_destructive_and_base_unchanged(self):
        base_hash_before = self.scene.oids["base_hash"]
        with open_recovery_view(self.scene.base_path,
                                self.scene.changes_path,
                                mode="copy") as view:
            conn = view.open()
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            conn.close()
            recovered_path = view.report.recovered_path
            self.assertTrue(os.path.exists(recovered_path))

        # Original crashed scene untouched: live main still absent, sidecars
        # and salvage still present.
        self.assertFalse(os.path.exists(self.scene.changes_path))
        self.assertTrue(os.path.exists(self.scene.changes_path + ".old"))
        self.assertTrue(os.path.exists(self.scene.changes_path + ".pack"))
        self.assertTrue(
            any(name.endswith(".tr0") for name in self.scene.artifacts()))
        self.assertEqual(hash_file(self.scene.base_path), base_hash_before)

        # The base is opened read-only and rejects writes.
        base_ro = FileStorage(self.scene.base_path, read_only=True)
        try:
            self.assertTrue(base_ro.isReadOnly())
            with self.assertRaises(Exception):
                base_ro.store(p64(999), z64, b"x", "", object())
        finally:
            base_ro.close()

    def test_inplace_mode_repairs_changes_path(self):
        with open_recovery_view(self.scene.base_path,
                                self.scene.changes_path,
                                mode="inplace") as view:
            self.assertTrue(os.path.exists(self.scene.changes_path))
            conn = view.open()
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            conn.close()
            self.assertEqual(view.report.action, "promoted")

    def test_continued_supplement_persists_in_recovered_copy(self):
        with open_recovery_view(self.scene.base_path,
                                self.scene.changes_path,
                                mode="copy") as view:
            recovered_changes = view.report.recovered_path
            conn = view.open()
            conn.root()["docA"].supplement = "write into recovered copy"
            transaction.commit()
            conn.close()

        base = FileStorage(self.scene.base_path, read_only=True)
        changes = FileStorage(recovered_changes)
        try:
            demo = DemoStorage(base=base, changes=changes)
            db = DB(demo)
            conn = db.open()
            self.assertEqual(conn.root()["docA"].supplement,
                             "write into recovered copy")
            self.assertEqual(conn.root()["docA"].attr, CONFIRMED_A)
            conn.close()
            db.close()
        finally:
            demo.close()
            changes.close()
            base.close()

    def test_historical_snapshot_does_not_cross_layer_boundary(self):
        root_dir = tempfile.mkdtemp(prefix="w19-hist-")
        self.addCleanup(shutil.rmtree, root_dir, ignore_errors=True)
        bp = os.path.join(root_dir, "base.fs")
        cp = os.path.join(root_dir, "changes.fs")

        base_storage = FileStorage(bp)
        base_db = DB(base_storage)
        conn = base_db.open()
        conn.root()["docA"] = Doc("A", attr=BASE_A)
        conn.root()["anchor"] = Doc("anchor", attr=BASE_ANCHOR)
        transaction.commit()
        conn.close()
        base_db.close()
        base_storage.close()

        base_ro = FileStorage(bp, read_only=True)
        changes = FileStorage(cp)
        demo = DemoStorage(base=base_ro, changes=changes)
        overlay_db = DB(demo)

        conn = overlay_db.open()
        conn.root()["docA"].attr = OVERLAY_V1
        transaction.commit()
        tid_v1 = overlay_db.lastTransaction()
        conn.close()

        conn = overlay_db.open()
        conn.root()["docA"].attr = CONFIRMED_A
        transaction.commit()
        tid_confirmed = overlay_db.lastTransaction()
        conn.close()
        overlay_db.close()
        demo.close()

        with open_recovery_view(bp, cp, mode="copy") as view:
            # Snapshot before the first overlay revision sees base content.
            old_conn = view.db.open(before=tid_v1)
            try:
                self.assertEqual(old_conn.root()["docA"].attr, BASE_A)
            finally:
                old_conn.close()

            # Current view sees the confirmed overlay revision.
            cur_conn = view.open()
            try:
                self.assertEqual(cur_conn.root()["docA"].attr, CONFIRMED_A)
            finally:
                cur_conn.close()

            # Direct tid-bound load: the confirmed tid comes from changes,
            # while an oid absent from changes comes from base.
            oid_a = p64(1)
            current = view.storage.loadBefore(oid_a, b"\xff" * 8)
            self.assertEqual(current[1], tid_confirmed)
            base_only = view.storage.loadBefore(p64(2), b"\xff" * 8)
            self.assertIsNotNone(base_only)


class PerformanceBudgetTests(unittest.TestCase):
    """32 MiB / 2 s recovery and <10 MiB extra RSS acceptance budgets."""

    @unittest.skipUnless(os.environ.get("W19_RUN_BENCH") == "1",
                         "set W19_RUN_BENCH=1 to run the 32 MiB benchmark")
    def test_32mib_recovery_time_and_rss_budget(self):
        workdir = tempfile.mkdtemp(prefix="w19-bench-test-")
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        proc = subprocess.run(
            [sys.executable, BENCH_SCRIPT, "all", workdir, "32"],
            capture_output=True, text=True, timeout=240)
        self.assertEqual(proc.returncode, 0,
                         "bench failed:\nSTDOUT=%s\nSTDERR=%s"
                         % (proc.stdout[-2000:], proc.stderr[-4000:]))
        result = json.loads(proc.stdout.strip())
        self.assertTrue(result["all_checks_passed"], result["checks"])
        self.assertLess(result["recovery_open_ms"], 2000.0)
        self.assertLess(result["cold_scan_ms"], 2000.0)
        self.assertLess(result["rss_delta_bytes"], 10 * 1024 * 1024)


def test_suite():
    loader = unittest.defaultTestLoader
    return loader.loadTestsFromModule(sys.modules[__name__])


# zope.testrunner calls test_suite(); tell pytest not to collect the factory.
test_suite.__test__ = False


if __name__ == "__main__":
    unittest.main(verbosity=2)
