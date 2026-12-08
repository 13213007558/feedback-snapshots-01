"""Direct unit tests for the FileStorage interrupted-pack recovery."""

import os
import tempfile
import unittest

from ZODB.FileStorage.FileStorage import recover_interrupted_pack


class RecoverInterruptedPackTest(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.data = os.path.join(self.tmpdir, 'data.fs')
        self.pack = self.data + '.pack'
        self.old = self.data + '.old'
        self.index = self.data + '.index'

    def write(self, path, content):
        with open(path, 'wb') as fh:
            fh.write(content)

    def test_no_pack_file_is_a_noop(self):
        self.write(self.data, b'hello')
        recover_interrupted_pack(self.data)
        self.assertTrue(os.path.exists(self.data))
        self.assertFalse(os.path.exists(self.pack))

    def test_crash_before_first_rename_discards_staged_pack(self):
        self.write(self.data, b'live-data')
        self.write(self.pack, b'staged-pack')
        recover_interrupted_pack(self.data)
        self.assertTrue(os.path.exists(self.data))
        self.assertFalse(os.path.exists(self.pack))
        with open(self.data, 'rb') as fh:
            self.assertEqual(fh.read(), b'live-data')

    def test_crash_between_renames_rolls_forward_valid_pack(self):
        # data.fs missing, both .old and a valid-looking .pack present.
        self.write(self.old, b'old-data')
        self._write_valid_pack_file()
        recover_interrupted_pack(self.data)
        self.assertTrue(os.path.exists(self.data))
        self.assertFalse(os.path.exists(self.pack))
        self.assertFalse(os.path.exists(self.old))

    def test_crash_between_renames_rolls_back_when_pack_invalid(self):
        self.write(self.old, b'old-data')
        self.write(self.pack, b'junk')  # fails magic/header validation
        recover_interrupted_pack(self.data)
        self.assertTrue(os.path.exists(self.data))
        self.assertFalse(os.path.exists(self.pack))
        with open(self.data, 'rb') as fh:
            self.assertEqual(fh.read(), b'old-data')

    def test_stale_index_removed_on_roll_forward(self):
        self.write(self.old, b'old-data')
        self.write(self.index, b'stale-index')
        self._write_valid_pack_file()
        recover_interrupted_pack(self.data)
        self.assertFalse(os.path.exists(self.index))

    def _write_valid_pack_file(self):
        # Build a real (tiny) FileStorage so its layout validates, then
        # stage it as the .pack file.
        import transaction
        from ZODB import DB
        from ZODB.FileStorage import FileStorage
        from persistent.mapping import PersistentMapping

        builder = os.path.join(self.tmpdir, 'builder.fs')
        db = DB(FileStorage(builder))
        conn = db.open()
        conn.root()['marker'] = PersistentMapping(k=1)
        transaction.commit()
        db.close()
        with open(builder, 'rb') as src, open(self.pack, 'wb') as dst:
            dst.write(src.read())
        os.remove(builder)
        for suffix in ('.index', '.lock', '.tmp', '.index.index_tmp'):
            p = builder + suffix
            if os.path.exists(p):
                os.remove(p)


if __name__ == '__main__':
    unittest.main()
