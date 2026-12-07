import os
import shutil
import stat
import tempfile
import unittest

import transaction
from ZODB.blob import Blob
from ZODB.blob_security import BlobPermissionError
from ZODB.blob_security import DEFAULT_DIR_MODE
from ZODB.blob_security import DEFAULT_FILE_MODE
from ZODB.blob_security import SecureBlobStorage
from ZODB.blob_security import check_layout
from ZODB.blob_security import evaluate_path
from ZODB.blob_security import remediate_blob_layout
from ZODB.DB import DB
from ZODB.FileStorage import FileStorage


def make_storage(blob_dir, data_dir, layout="automatic", **options):
    file_storage = FileStorage(os.path.join(data_dir, "data.fs"))
    try:
        return SecureBlobStorage(
            blob_dir, file_storage, layout=layout, **options)
    except Exception:
        file_storage.close()
        raise


def commit_blob(db, key, payload):
    connection = db.open()
    try:
        root = connection.root()
        blob = Blob()
        with blob.open("w") as handle:
            handle.write(payload)
        root[key] = blob
        transaction.commit()
    except Exception:
        transaction.abort()
        raise
    finally:
        connection.close()


def read_blob(db, key):
    connection = db.open()
    try:
        blob = connection.root()[key]
        with blob.open("r") as handle:
            return handle.read()
    finally:
        connection.close()


class BlobSecurityTestBase(unittest.TestCase):

    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix="zodb-sec-")
        self.blob_dir = os.path.join(self.tempdir, "blobs")
        self.data_dir = os.path.join(self.tempdir, "data")
        self._open_dbs = []
        os.makedirs(self.data_dir)

    def tearDown(self):
        transaction.abort()
        for db in list(self._open_dbs):
            self._close_db(db)
        shutil.rmtree(self.tempdir, ignore_errors=True)

    def open_db(self, layout="automatic", **options):
        storage = make_storage(
            self.blob_dir, self.data_dir, layout=layout, **options)
        db = DB(storage)
        self._open_dbs.append(db)
        return db

    def _close_db(self, db):
        if hasattr(db, "_mvcc_storage"):
            db.close()
        if db in self._open_dbs:
            self._open_dbs.remove(db)


class NewLayoutTests(BlobSecurityTestBase):

    def test_init_creates_compliant_layout(self):
        db = self.open_db()
        storage = db.storage
        checked = check_layout(storage.fshelper)
        self.assertGreaterEqual(checked, 3)
        for path in (storage.fshelper.base_dir.rstrip(os.path.sep),
                     storage.fshelper.temp_dir):
            self.assertEqual(
                stat.S_IMODE(os.stat(path).st_mode), DEFAULT_DIR_MODE)

    def test_non_compliant_existing_dir_is_refused_at_init(self):
        os.makedirs(self.blob_dir)
        os.chmod(self.blob_dir, 0o755)
        with self.assertRaises(BlobPermissionError):
            make_storage(self.blob_dir, self.data_dir, enforce=False)

    def test_first_write_hardens_oid_directory(self):
        db = self.open_db()
        commit_blob(db, "a", b"first")
        storage = db.storage
        oid = db.open().root()["a"]._p_oid
        oid_path = storage.fshelper.getPathForOID(oid)
        self.assertEqual(
            stat.S_IMODE(os.stat(oid_path).st_mode), DEFAULT_DIR_MODE)

    def test_runtime_permission_change_rejects_write_and_preserves_reads(self):
        db = self.open_db()
        commit_blob(db, "old", b"archive payload")
        storage = db.storage

        os.chmod(storage.fshelper.temp_dir, 0o755)

        with self.assertRaises(BlobPermissionError):
            commit_blob(db, "new", b"must not land")

        # No staging file is left behind and no blob revision was committed.
        self.assertEqual(os.listdir(storage.fshelper.temp_dir), [])
        self.assertNotIn("new", db.open().root().keys())
        # The compliant read entry point still serves the old archive.
        self.assertEqual(read_blob(db, "old"), b"archive payload")

    def test_recommit_after_remediation_does_not_leak_aborted_data(self):
        db = self.open_db()
        commit_blob(db, "old", b"archive payload")
        storage = db.storage

        os.chmod(storage.fshelper.temp_dir, 0o755)
        with self.assertRaises(BlobPermissionError):
            commit_blob(db, "new", b"lost write")
        self.assertEqual(os.listdir(storage.fshelper.temp_dir), [])

        os.chmod(storage.fshelper.temp_dir, DEFAULT_DIR_MODE)
        commit_blob(db, "new", b"clean write")

        self.assertEqual(read_blob(db, "old"), b"archive payload")
        self.assertEqual(read_blob(db, "new"), b"clean write")
        self.assertEqual(os.listdir(storage.fshelper.temp_dir), [])

    def test_final_directory_guard_blocks_write_to_weakened_oid_dir(self):
        db = self.open_db()
        commit_blob(db, "old", b"archive payload")
        storage = db.storage
        connection = db.open()
        oid = connection.root()["old"]._p_oid
        connection.close()
        oid_path = storage.fshelper.getPathForOID(oid)

        os.chmod(oid_path, 0o755)
        try:
            # An existing OID directory is checked, never silently hardened,
            # so the run-time permission change is recognized.
            with self.assertRaises(BlobPermissionError):
                storage.check_write_paths(oid)
            self.assertEqual(
                stat.S_IMODE(os.stat(oid_path).st_mode), 0o755)

            entries = os.listdir(oid_path)
            self.assertEqual(len(entries), 1)
            self.assertTrue(entries[0].endswith(".blob"))
            # Reads of the previously committed archive still work.
            self.assertEqual(read_blob(db, "old"), b"archive payload")
        finally:
            os.chmod(oid_path, DEFAULT_DIR_MODE)

    def test_new_oid_directory_is_hardened_then_guarded(self):
        db = self.open_db()
        storage = db.storage
        fresh_oid = b"\x00" * 7 + b"\x09"
        oid_path = storage.check_write_paths(fresh_oid)
        self.assertEqual(
            stat.S_IMODE(os.stat(oid_path).st_mode), DEFAULT_DIR_MODE)

        os.chmod(oid_path, 0o755)
        try:
            with self.assertRaises(BlobPermissionError):
                storage.check_write_paths(fresh_oid)
        finally:
            os.chmod(oid_path, DEFAULT_DIR_MODE)

    def test_marker_file_baseline(self):
        self.open_db()
        marker = os.path.join(self.blob_dir, ".layout")
        self.assertEqual(
            stat.S_IMODE(os.stat(marker).st_mode), DEFAULT_FILE_MODE)
        self.assertEqual(evaluate_path(marker), [])


class LawnTakeoverTests(BlobSecurityTestBase):

    def _build_legacy_archive(self):
        db = self.open_db(layout="lawn")
        commit_blob(db, "legacy", b"lawn data")
        db.close()
        transaction.abort()

    def test_takeover_detects_lawn_layout_marker(self):
        self._build_legacy_archive()
        with open(os.path.join(self.blob_dir, ".layout")) as handle:
            self.assertEqual(handle.read().strip(), "lawn")

    def test_takeover_refuses_world_accessible_archive(self):
        self._build_legacy_archive()
        for root, dirs, files in os.walk(self.blob_dir):
            for name in dirs:
                os.chmod(os.path.join(root, name), 0o755)
        with self.assertRaises(BlobPermissionError):
            self.open_db(layout="lawn", enforce=False)

    def test_remediation_then_takeover_serves_legacy_reads(self):
        self._build_legacy_archive()
        for root, dirs, _files in os.walk(self.blob_dir):
            for name in dirs:
                os.chmod(os.path.join(root, name), 0o755)

        adjusted = remediate_blob_layout(self.blob_dir, layout="lawn")
        self.assertGreater(adjusted, 0)

        db = self.open_db(layout="lawn", enforce=False)
        self.assertEqual(read_blob(db, "legacy"), b"lawn data")

        # A new write hardens its fresh OID directory to the baseline.
        commit_blob(db, "added", b"new data")
        self.assertEqual(read_blob(db, "added"), b"new data")
        storage = db.storage
        oid = db.open().root()["added"]._p_oid
        oid_path = storage.fshelper.getPathForOID(oid)
        self.assertEqual(
            stat.S_IMODE(os.stat(oid_path).st_mode), DEFAULT_DIR_MODE)


if __name__ == "__main__":
    unittest.main()
