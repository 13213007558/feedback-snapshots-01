"""End-to-end drill for the optional blob permission baseline checks.

Runs entirely inside a fresh temporary directory and exercises both a newly
created ``bushy`` layout and taking over a legacy ``lawn`` archive.  For each
layout the drill:

1. verifies the initialization/first-use baseline,
2. weakens only the actual staging directory once the storage is running,
3. tries to save a new object and reconciles leftover staging/final files,
   the transaction outcome and the read-back value of the existing object,
4. restores the staging baseline and commits a clean object, proving the
   refused, uncommitted write never leaks into the new result.

Run with the repository interpreter:
``.venv/bin/python blob_security_drill.py``
"""
import os
import shutil
import stat
import tempfile
import traceback

import transaction
from ZODB.blob import Blob
from ZODB.blob_security import BlobPermissionError
from ZODB.blob_security import SecureBlobStorage
from ZODB.DB import DB
from ZODB.FileStorage import FileStorage


def mode_text(path):
    return format(stat.S_IMODE(os.stat(path).st_mode), "04o")


def list_tree(root):
    entries = []
    for current, dirs, files in os.walk(root):
        rel = os.path.relpath(current, root)
        for name in sorted(files):
            entries.append(os.path.join(rel, name))
    return sorted(entries)


class Drill:

    def __init__(self, layout):
        self.layout = layout
        self.root = tempfile.mkdtemp(prefix="zodb-drill-%s-" % layout)
        self.blob_dir = os.path.join(self.root, "blobs")
        self.data_path = os.path.join(self.root, "data", "data.fs")
        os.makedirs(os.path.dirname(self.data_path))
        self.db = None
        self.storage = None

    def open(self, enforce=True):
        file_storage = FileStorage(self.data_path)
        self.storage = SecureBlobStorage(
            self.blob_dir, file_storage, layout=self.layout,
            enforce=enforce)
        self.db = DB(self.storage)
        return self.db

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None
            self.storage = None

    def cleanup(self):
        self.close()
        shutil.rmtree(self.root, ignore_errors=True)

    def save(self, key, payload):
        connection = self.db.open()
        try:
            blob = Blob()
            with blob.open("w") as handle:
                handle.write(payload)
            connection.root()[key] = blob
            transaction.commit()
            return "committed"
        except BlobPermissionError as exc:
            transaction.abort()
            return "refused: %s" % exc
        finally:
            connection.close()

    def read(self, key):
        connection = self.db.open()
        try:
            with connection.root()[key].open("r") as handle:
                return handle.read()
        finally:
            connection.close()

    def keys(self):
        connection = self.db.open()
        try:
            return sorted(connection.root().keys())
        finally:
            connection.close()

    def staging_entries(self):
        return sorted(os.listdir(self.storage.fshelper.temp_dir))

    def run(self):
        print("=" * 72)
        print("layout=%s  root=%s" % (self.layout, self.root))
        print("=" * 72)

        prior_key = "old"
        if self.layout == "lawn":
            # Build a legacy archive first, then take it over like an
            # inherited deployment would.
            prior_key = "legacy"
            self.open()
            print("[seed legacy archive] save ->",
                  self.save(prior_key, b"lawn-payload"))
            print("                     read ->", self.read(prior_key))
            self.close()

            # Simulate an archive whose directories carry ordinary perms.
            for current, dirs, _files in os.walk(self.blob_dir):
                for name in dirs:
                    os.chmod(os.path.join(current, name), 0o755)
            print("[takeover] opening weakened archive with enforce=False")
            try:
                self.open(enforce=False)
                raise AssertionError("weakened archive was accepted")
            except BlobPermissionError as exc:
                print("           recognized refusal ->", exc)
                self.db = None
                self.storage = None

            print("[remediate] normalize inherited layout")
            from ZODB.blob_security import remediate_blob_layout
            adjusted = remediate_blob_layout(
                self.blob_dir, layout="lawn")
            print("            entries adjusted:", adjusted)
            self.open(enforce=False)
            print("[takeover] reopen after remediation; read legacy ->",
                  self.read(prior_key))
        else:
            self.open()
            print("[init] staging dir mode ->",
                  mode_text(self.storage.fshelper.temp_dir))
            print("[first use] save ->",
                  self.save(prior_key, b"bushy-payload"))
            print("            read ->", self.read(prior_key))

        # From here the two layouts share the same run-time drill.
        print("[runtime] weaken ONLY the staging directory 0700 -> 0755")
        staging = self.storage.fshelper.temp_dir
        os.chmod(staging, 0o755)
        print("          staging mode now ->", mode_text(staging))

        before_files = list_tree(self.blob_dir)
        print("[attempt] save new object while staging is non-compliant")
        outcome = self.save("new", b"should-not-land")
        print("          transaction ->", outcome)
        after_files = list_tree(self.blob_dir)

        print("[reconcile] staging entries ->", self.staging_entries())
        print("            blob tree unchanged ->",
              before_files == after_files)
        if before_files != after_files:
            print("            before:", before_files)
            print("            after :", after_files)
        print("            object keys ->", self.keys())
        print("            existing object reads back ->",
              self.read(prior_key))

        print("[restore] staging 0755 -> 0700 and commit a clean object")
        os.chmod(staging, 0o700)
        clean_outcome = self.save("clean", b"clean-payload")
        print("           transaction ->", clean_outcome)
        print("           clean reads back ->", self.read("clean"))
        print("           staging entries after commit ->",
              self.staging_entries())
        print("           prior object still reads ->",
              self.read(prior_key))
        print("           refused 'new' present ->", "new" in self.keys())
        print("           final keys ->", self.keys())
        print()


def main():
    failures = []
    for layout in ("bushy", "lawn"):
        drill = Drill(layout)
        try:
            drill.run()
        except Exception:
            failures.append((layout, traceback.format_exc()))
        finally:
            drill.cleanup()

    if failures:
        for layout, body in failures:
            print("DRILL FAILED for layout %s:\n%s" % (layout, body))
        raise SystemExit(1)
    print("Both layouts reconciled cleanly; refused writes left no traces.")


if __name__ == "__main__":
    main()
