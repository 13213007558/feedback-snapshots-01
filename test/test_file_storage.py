import pytest
from durus.error import ReadConflictError
from durus.connection import Connection
from durus.file import File
from durus.file_storage import TempFileStorage, FileStorage
from durus.logger import direct_output
from durus.persistent import Persistent
from durus.serialize import pack_record
from durus.utils import int8_to_str, ShortRead, write_int4_str, as_bytes
from os import unlink
from os.path import exists
from tempfile import mktemp
import os
import sys


class TestFileStorage:
    def setup_method(self, method):
        direct_output(sys.stdout)

    def test_file_storage(self):
        name = mktemp()
        b = FileStorage(name)
        assert b.new_oid() == int8_to_str(0)
        assert b.new_oid() == int8_to_str(1)
        assert b.new_oid() == int8_to_str(2)
        with pytest.raises(KeyError):
            b.load(int8_to_str(0))
        record = pack_record(int8_to_str(0), as_bytes('ok'), as_bytes(''))
        b.begin()
        b.store(int8_to_str(0), record)
        b.end()
        b.sync()
        b.begin()
        b.store(
            int8_to_str(1),
            pack_record(int8_to_str(1), as_bytes('no'), as_bytes('')),
        )
        b.end()
        assert len(list(b.gen_oid_record(start_oid=int8_to_str(0)))) == 1
        assert len(list(b.gen_oid_record())) == 2
        b.pack()
        b.close()
        unlink(name + '.prepack')
        with pytest.raises(ValueError):
            b.pack()  # storage closed
        unlink(name + '.pack')
        with pytest.raises(ValueError):
            b.load(int8_to_str(0))  # storage closed
        unlink(name)

    def test_reopen(self):
        f = TempFileStorage()
        filename = f.get_filename()
        if os.name == 'nt':
            f.close()  # don't try to re-open an open file on windows
            return
        g = FileStorage(filename, readonly=True)
        with pytest.raises(IOError):
            FileStorage(filename)
        f.close()
        g.close()

    def test_open_empty(self):
        name = mktemp()
        f = open(name, 'w')
        f.close()
        s = FileStorage(name)
        s.close()
        unlink(name)

    def test_short_magic(self):
        name = mktemp()
        f = open(name, 'w')
        f.write('b')
        f.close()
        with pytest.raises(AssertionError):
            FileStorage(name)
        unlink(name)

    def test_wrong_magic(self):
        name = mktemp()
        f = open(name, 'w')
        f.write('bogusbogus')
        f.close()
        with pytest.raises(AssertionError):
            FileStorage(name)
        unlink(name)

    def test_bad_record_size(self):
        name = mktemp()
        f = open(name, 'wb')
        g = FileStorage(name)
        f.seek(0, 2)
        write_int4_str(f, 'ok')
        g.close()
        f.close()
        with pytest.raises(ShortRead):
            FileStorage(name)
        unlink(name)

    def test_repair(self):
        name = mktemp()
        g = FileStorage(name)
        g.close()
        f = open(name, 'r+b')
        f.seek(0, 2)
        p = f.tell()
        f.write(as_bytes('b'))
        f.flush()
        with pytest.raises(ShortRead):
            FileStorage(name, readonly=True)
        h = FileStorage(name, repair=True)
        f.seek(0, 2)
        assert p == f.tell()
        f.close()
        h.close()
        unlink(name)


class TestShelfStorage:
    def test_a(self):
        f = File(prefix='shelftest')
        name = f.get_name()
        f.close()
        s = FileStorage(name)
        c = Connection(s)
        r = c.get_root()
        for x in range(10):
            r['a%s' % x] = Persistent()
            c.commit()
        deleted_oids = [
            r['a0']._p_oid,
            r['a2']._p_oid,
            r['a7']._p_oid,
            r['a8']._p_oid,
        ]
        del r['a0']
        del r['a2']
        del r['a7']
        del r['a8']
        c.commit()
        c.pack()
        c.abort()
        assert c.get(deleted_oids[0])._p_is_ghost()
        assert c.get(deleted_oids[1])._p_is_ghost()
        with pytest.raises(ReadConflictError):
            getattr(c.get(deleted_oids[0]), 'a')
        assert len([repr(oid) for oid, record in s.gen_oid_record()]) == 7
        c.commit()
        c.pack()
        new_oid = s.new_oid()
        assert new_oid == deleted_oids[-1], (new_oid, deleted_oids)
        new_oid = s.new_oid()
        assert new_oid == deleted_oids[-2], (new_oid, deleted_oids)
        new_oid = s.new_oid()
        assert new_oid == deleted_oids[-3], (new_oid, deleted_oids)
        new_oid = s.new_oid()
        assert new_oid == deleted_oids[-4], (new_oid, deleted_oids)
        new_oid = s.new_oid()
        assert new_oid == int8_to_str(11), repr(new_oid)
        new_oid = s.new_oid()
        assert new_oid == int8_to_str(12), repr(new_oid)

    def test_b(self):
        f = File(prefix='shelftest')
        name = f.get_name()
        f.close()
        s = FileStorage(name)
        c = Connection(s)
        r = c.get_root()
        for x in range(10):
            r['a%s' % x] = Persistent()
            c.commit()
        deleted_oid = r['a9']._p_oid
        del r['a9']
        c.commit()
        c.pack()
        c.abort()
        assert len([repr(oid) for oid, record in s.gen_oid_record()]) == 10
        new_oid = s.new_oid()
        assert new_oid == deleted_oid
        new_oid = s.new_oid()
        assert new_oid == int8_to_str(11)

    def test_c(self):
        f = File(prefix='shelftest')
        name = f.get_name()
        f.close()
        s = FileStorage(name)
        c = Connection(s)
        r = c.get_root()
        for x in range(10):
            r['a%s' % x] = Persistent()
            c.commit()
        deleted_oid = r['a9']._p_oid
        del r['a9']
        c.commit()
        c.pack()
        c.abort()
        r.clear()
        c.commit()
        c.pack()
        c.abort()
        new_oid = s.new_oid()
        assert new_oid == int8_to_str(1), repr(new_oid)
        new_oid = s.new_oid()
        assert new_oid == int8_to_str(2), repr(new_oid)


class TestPackDurability:
    """Packing must never leave a reachable record unreadable."""

    def _build(self, name):
        from durus.persistent_dict import PersistentDict
        storage = FileStorage(name)
        conn1 = Connection(storage)
        root1 = conn1.get_root()
        old = PersistentDict()
        for i in range(4):
            obj = Persistent()
            obj.tag = ('old', i)
            old[str(i)] = obj
        root1['old'] = old
        root1['holder'] = PersistentDict()
        conn1.commit()
        conn2 = Connection(storage)
        conn2.abort()
        return storage, conn1, conn2

    def _walk(self, storage):
        from durus.serialize import unpack_record, split_oids
        seen = set()
        todo = [int8_to_str(0)]
        while todo:
            oid = todo.pop()
            if oid in seen:
                continue
            seen.add(oid)
            record = storage.load(oid)
            for ref in split_oids(unpack_record(record)[2]):
                if ref not in seen:
                    todo.append(ref)
        return seen

    def _check_closed(self, name):
        storage = FileStorage(name)
        seen = self._walk(storage)
        records = dict(storage.gen_oid_record())
        assert set(seen) <= set(records)
        storage.close()
        return seen

    def test_restore_reference_during_pack(self):
        from durus.persistent_dict import PersistentDict
        name = mktemp()
        storage, conn1, conn2 = self._build(name)
        root1 = conn1.get_root()
        root2 = conn2.get_root()
        old2 = root2['old']
        holder2 = root2['holder']
        old_oid = old2._p_oid
        # Client 1 replaces the root's old branch; client 2 keeps a ghost.
        root1['old'] = Persistent()
        conn1.commit()
        conn2.abort()
        packer = storage.get_packer()
        steps = 0
        while True:
            try:
                next(packer)
            except StopIteration:
                break
            steps += 1
            if steps == 5:
                holder2['old'] = old2
                conn2.commit()
                conn1.abort()
                break
        for _ in packer:
            pass
        assert old_oid in storage.shelf
        seen = self._walk(storage)
        assert old_oid in seen
        storage.close()
        assert old_oid in self._check_closed(name)

    def test_stale_reference_after_pack_is_refused(self):
        from durus.error import WriteConflictError
        name = mktemp()
        storage, conn1, conn2 = self._build(name)
        root2 = conn2.get_root()
        old2 = root2['old']
        holder2 = root2['holder']
        root1 = conn1.get_root()
        root1['old'] = Persistent()
        conn1.commit()
        conn2.abort()
        conn1.pack()
        old_oid = old2._p_oid
        assert old_oid not in storage.shelf
        with pytest.raises(WriteConflictError):
            holder2['old'] = old2
            conn2.commit()
        conn2.abort()
        seen = self._walk(storage)
        assert old_oid not in seen
        storage.close()
        self._check_closed(name)

    def test_stale_reference_is_refused_before_writing(self):
        from durus.error import WriteConflictError
        name = mktemp()
        storage, conn1, conn2 = self._build(name)
        root2 = conn2.get_root()
        old2 = root2['old']
        holder2 = root2['holder']
        root1 = conn1.get_root()
        root1['old'] = Persistent()
        conn1.commit()
        conn2.abort()
        conn1.pack()
        size = os.stat(name).st_size
        with pytest.raises(WriteConflictError):
            holder2['old'] = old2
            conn2.commit()
        # Nothing from the rejected transaction reached the file.
        assert os.stat(name).st_size == size
        conn2.abort()
        storage.close()
        self._check_closed(name)

    def test_crash_between_renames_recovered(self):
        name = mktemp()
        storage, conn1, conn2 = self._build(name)
        storage.pack()
        # Simulate the process dying: release its file handles so nothing
        # holds the old lock.  A crash between the two renames leaves the
        # intact old file under .prepack, a complete replacement under
        # .pack, and no main file.
        storage.shelf.get_file().close()
        import shutil
        shutil.copyfile(name, name + '.pack')
        shutil.copyfile(name, name + '.prepack')
        os.unlink(name)
        assert not exists(name)
        recovered = FileStorage(name)
        seen = self._walk(recovered)
        assert int8_to_str(0) in seen
        assert exists(name)
        assert not exists(name + '.pack')
        assert not exists(name + '.prepack')
        recovered.close()
        self._check_closed(name)

    def test_crash_after_prepack_rename_recovered(self):
        name = mktemp()
        storage, conn1, conn2 = self._build(name)
        storage.pack()
        # Simulate a crash after the old file was moved to .prepack but
        # before the replacement got its final name. A zero-length or
        # partial .pack must be ignored in favour of the intact prepack.
        storage.shelf.get_file().close()
        os.rename(name, name + '.prepack')
        open(name + '.pack', 'wb').close()
        recovered = FileStorage(name)
        seen = self._walk(recovered)
        assert int8_to_str(0) in seen
        recovered.close()
        assert not exists(name + '.pack')
        self._check_closed(name)
