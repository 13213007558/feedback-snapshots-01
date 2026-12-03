##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
import os
import time
import unittest

import transaction

import ZODB.blob
from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.preview import PackPreviewMismatch
from ZODB.FileStorage.preview import PreviewClosedError
from ZODB.serialize import referencesf
from ZODB.tests import util


class PackPreviewTests(util.TestCase):
    """Preview of pack candidates and drift at real pack time."""

    def setUp(self):
        super().setUp()
        self.storage = FileStorage('Data.fs', create=True,
                                   pack_keep_old=False)
        self.db = DB(self.storage)
        self.conn = self.db.open()
        self.root = self.conn.root()

    def tearDown(self):
        self.conn.close()
        self.db.close()
        super().tearDown()

    def _pack_time(self):
        # Ensure the pack time is after every committed transaction.
        return time.time() + 1

    def _commit_value(self, value, note=None):
        transaction.begin()
        # Store data for a fixed oid directly so the test can name the
        # object id it inspects later.
        self.conn.root()['value'] = value
        if note:
            transaction.get().note(note)
        transaction.commit()

    def test_preview_lists_versions_and_removals(self):
        self._commit_value(1)
        first_tid = self.storage.getTid(self.root._p_oid)
        self._commit_value(2)

        preview = self.storage.preview_pack(self._pack_time(), referencesf)

        root_versions = [item for item in preview.versions
                         if item.oid == self.root._p_oid]
        self.assertEqual(len(root_versions), 1)
        self.assertEqual(root_versions[0].tid,
                         self.storage.getTid(self.root._p_oid))
        self.assertEqual(len(preview.removed_versions), 2)
        self.assertFalse(preview.redundant)
        self.assertIsNone(preview.drifted())
        self.assertIn((self.root._p_oid, first_tid),
                      preview.removed_versions_ids)

    def test_preview_drift_after_late_commit(self):
        self._commit_value(1)
        self._commit_value(2)

        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        previewed = preview.versions_ids

        # A commit that lands after approval adds a new current
        # version.  The preview must notice it.
        self._commit_value(3)
        self.assertEqual(preview.drifted(), 'head-changed')

        late = preview.rescan()
        new_tid = self.storage.getTid(self.root._p_oid)
        self.assertIn((self.root._p_oid, new_tid), late.versions_ids)
        self.assertNotEqual(late.versions_ids, previewed)

    def test_apply_reports_candidates_changed(self):
        self._commit_value(1)
        self._commit_value(2)

        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self._commit_value(3)

        self.conn.close()
        result = preview.apply()

        self.assertTrue(result.applied)
        self.assertTrue(result.drifted)
        self.assertIn('head-changed', result.changed)
        self.assertIn('candidates-added', result.changed)
        self.assertIn('removal-changed', result.changed)
        # The just-committed value remains loadable ...
        newest = (self.root._p_oid, self.storage.getTid(self.root._p_oid))
        self.assertIn(newest, {(v.oid, v.tid) for v in result.kept_versions})
        # ... and the old versions can no longer be opened.
        for item in result.removed_versions:
            with self.assertRaises(KeyError):
                preview.history_for(item.oid, item.tid)

        conn = self.db.open()
        self.assertEqual(conn.root()['value'], 3)
        conn.close()

    def test_apply_without_drift_reports_removals(self):
        self._commit_value(1)
        self._commit_value(2)

        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.conn.close()
        result = preview.apply()

        self.assertFalse(result.drifted)
        self.assertTrue(result.applied)
        self.assertEqual(len(result.removed_versions), 2)
        self.assertEqual(len(result.kept_versions), 1)

    def test_blob_candidates_are_external_files(self):
        storage = FileStorage('Blob.fs', create=True, pack_keep_old=False,
                              blob_dir='blobs')
        db = DB(storage)
        conn = db.open()
        root = conn.root()
        blob = ZODB.blob.Blob()
        with blob.open('w') as f:
            f.write(b'first')
        root['blob'] = blob
        transaction.commit()
        with root['blob'].open('w') as f:
            f.write(b'second')
        transaction.commit()

        preview = storage.preview_pack(self._pack_time(), referencesf)
        self.assertTrue(preview.blobs)
        self.assertTrue(preview.removed_blobs)
        old = preview.removed_blobs[0]
        self.assertTrue(old.exists)
        self.assertEqual(preview.blob_path_for(old.oid, old.tid), old.path)
        self.assertTrue(os.path.exists(old.path))
        # The retained blob can still be opened through the preview.
        with preview.open_blob_for(preview.blobs[0].oid,
                                   preview.blobs[0].tid) as f:
            self.assertEqual(f.read(), b'second')

        conn.close()
        result = preview.apply()
        self.assertFalse(result.drifted)
        self.assertTrue(all(not os.path.exists(item.path)
                            for item in result.removed_blobs))
        self.assertTrue(all(os.path.exists(item.path)
                            for item in result.kept_blobs))
        db.close()

    def test_commit_during_pack_is_reported(self):
        self._commit_value(1)
        preview = self.storage.preview_pack(self._pack_time(), referencesf)

        # Wrap the pack call so that a second connection commits a new
        # value after the preview's plan was built but before the packer
        # runs.  That commit must show up in the actual result.
        real = preview._perform_pack

        def perform(current):
            conn = self.db.open()
            conn.root()['value'] = 2
            transaction.commit()
            conn.close()
            return real(current)

        preview._perform_pack = perform
        self.conn.close()
        result = preview.apply()

        self.assertIn('candidates-added', result.changed)
        self.assertEqual(len(result.kept_versions), 1)
        # The newest value survives and reads back with a fresh connection.
        conn = self.db.open()
        self.assertEqual(conn.root()['value'], 2)
        conn.close()

    def test_apply_when_already_packed(self):
        self._commit_value(1)
        self.conn.close()
        self.storage.pack(self._pack_time(), referencesf)
        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.assertTrue(preview.redundant)
        self.conn.close()
        result = preview.apply()
        self.assertFalse(result.applied)
        self.assertEqual(result.changed, ('redundant-pack',))
        self.assertEqual(result.removed_versions, ())

    def test_apply_twice_is_rejected(self):
        self._commit_value(1)
        self._commit_value(2)
        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.conn.close()
        preview.apply()
        with self.assertRaises(PackPreviewMismatch):
            preview.apply()

    def test_apply_after_close_is_rejected(self):
        self._commit_value(1)
        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.conn.close()
        self.db.close()
        with self.assertRaises(PreviewClosedError):
            preview.apply()

    def test_empty_storage(self):
        storage = FileStorage('Empty.fs', create=True, pack_keep_old=False)
        preview = storage.preview_pack(self._pack_time(), referencesf)
        self.assertEqual(preview.versions, ())
        self.assertEqual(preview.removed_versions, ())
        result = preview.apply()
        self.assertFalse(result.applied)
        self.assertIn('redundant-pack', result.changed)
        storage.close()

    def test_preview_does_not_pack(self):
        self._commit_value(1)
        self._commit_value(2)
        size = self.storage.getSize()
        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.assertEqual(self.storage.getSize(), size)
        self.assertFalse(os.path.exists('Data.fs.pack'))
        self.assertTrue(os.path.exists('Data.fs'))
        self.assertTrue(preview.removed_versions)

    def test_two_versions_extra_commit_and_history(self):
        # The acceptance scenario: two ordinary versions, approve a
        # preview, commit one more value, then inspect what pack really
        # left behind.
        self._commit_value(10)
        first_tid = self.storage.getTid(self.root._p_oid)
        self._commit_value(20)

        preview = self.storage.preview_pack(self._pack_time(), referencesf)
        self.assertEqual(len(preview.removed_versions), 2)
        self.assertEqual(len(preview.versions), 1)
        # Both removed candidates are openable before the pack.
        for item in preview.removed_versions:
            self.assertTrue(preview.history_for(item.oid, item.tid))

        self._commit_value(30)
        extra_tid = self.storage.getTid(self.root._p_oid)
        self.conn.close()
        result = preview.apply()

        self.assertIn('head-changed', result.changed)
        self.assertIn('candidates-added', result.changed)
        # The version committed after approval is in the actual window.
        self.assertIn((self.root._p_oid, extra_tid),
                      {(v.oid, v.tid) for v in result.added_versions})
        self.assertIn((self.root._p_oid, extra_tid),
                      {(v.oid, v.tid) for v in result.kept_versions})
        # History: the retained version is loadable, every packed-away
        # version is gone.
        for item in result.removed_versions:
            with self.assertRaises(KeyError):
                self.storage.loadSerial(item.oid, item.tid)
        self.assertTrue(self.storage.loadSerial(self.root._p_oid, extra_tid))
        self.assertNotEqual(first_tid, extra_tid)

        # Business value after reconnecting.
        conn = self.db.open()
        self.assertEqual(conn.root()['value'], 30)
        conn.close()


def test_suite():
    return unittest.TestSuite((
        unittest.defaultTestLoader.loadTestsFromTestCase(PackPreviewTests),
    ))
