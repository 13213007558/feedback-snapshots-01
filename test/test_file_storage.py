import pytest
from durus.error import ReadConflictError
from durus.connection import Connection
from durus.file import File
from durus.file_storage import TempFileStorage, FileStorage
from durus.file_storage2 import FileStorage2, GENERATION_MAGIC
from durus.logger import direct_output
from durus.persistent import Persistent
from durus.persistent_dict import PersistentDict
from durus.serialize import pack_record
from durus.utils import int8_to_str, ShortRead, write_int4_str, as_bytes
from durus.utils import read_int8
from os import unlink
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


class TestFileStorage2Recovery:
    def setup_method(self, method):
        direct_output(sys.stdout)

    def _open_bytes(self, name):
        fp = open(name, 'rb')
        fp.seek(len(FileStorage2.MAGIC))
        index_offset = read_int8(fp)
        fp.close()
        return index_offset

    def _build(self, name, count=4):
        s = FileStorage2(name)
        c = Connection(s)
        r = c.get_root()
        for i in range(count):
            r['k%d' % i] = PersistentDict()
            r['k%d' % i]['v'] = 'v%d' % i
        c.commit()
        return s, c, r

    def _keys(self, name, readonly=True):
        s = FileStorage2(name, readonly=readonly)
        c = Connection(s)
        keys = sorted(str(k) for k in c.get_root().keys())
        s.close()
        return keys

    def test_torn_tail_hides_only_incomplete_transaction(self):
        name = mktemp()
        s, c, r = self._build(name)
        good_size = os.path.getsize(name)
        r['k9'] = PersistentDict()
        r['k9']['v'] = 'v9'
        c.commit()
        full = open(name, 'rb').read()
        s.close()
        with open(name, 'wb') as fp:
            fp.write(full[:good_size + 1])
        assert self._keys(name) == ['k0', 'k1', 'k2', 'k3']
        assert self._keys(name, readonly=False) == ['k0', 'k1', 'k2', 'k3']
        os.unlink(name)

    def test_new_commit_after_torn_tail_is_visible(self):
        name = mktemp()
        s, c, r = self._build(name)
        size = os.path.getsize(name)
        r['k9'] = PersistentDict()
        r['k9']['v'] = 'v9'
        c.commit()
        full = open(name, 'rb').read()
        s.close()
        with open(name, 'wb') as fp:
            fp.write(full[:len(full) - 7])
        s = FileStorage2(name)
        c = Connection(s)
        assert sorted(str(k) for k in c.get_root().keys()) == [
            'k0', 'k1', 'k2', 'k3']
        c.get_root()['late'] = PersistentDict()
        c.get_root()['late']['v'] = 'late'
        c.commit()
        assert os.path.getsize(name) == s._good_end
        s.close()
        assert self._keys(name) == ['k0', 'k1', 'k2', 'k3', 'late']
        os.unlink(name)

    def test_pack_generation_survives_reopen(self):
        name = mktemp()
        s, c, r = self._build(name)
        s.pack()
        assert s.generation == 1
        s.close()
        s = FileStorage2(name)
        assert s.generation == 1
        assert self._keys(name) == ['k0', 'k1', 'k2', 'k3']
        s.close()
        os.unlink(name)
        os.unlink(name + '.prepack')

    def test_mixed_index_and_objects_is_not_trusted(self):
        name = mktemp()
        s, c, r = self._build(name)
        s.pack()
        s.close()
        data = open(name, 'rb').read()
        index_offset = self._open_bytes(name)
        other = mktemp()
        s2 = FileStorage2(other)
        c2 = Connection(s2)
        r2 = c2.get_root()
        r2['x0'] = PersistentDict()
        r2['x0']['v'] = 'x0'
        r2['x1'] = PersistentDict()
        r2['x1']['v'] = 'x1'
        c2.commit()
        s2.pack()
        s2.close()
        other_data = open(other, 'rb').read()
        other_index_offset = self._open_bytes(other)
        marker = data.index(GENERATION_MAGIC)
        other_marker = other_data.index(GENERATION_MAGIC)
        grafted = (data[:index_offset] +
                   other_data[other_index_offset:other_marker] +
                   data[marker:])
        with open(name, 'wb') as fp:
            fp.write(grafted)
        s = FileStorage2(name, readonly=True)
        assert s.generation == 0
        s.close()
        os.unlink(name)
        os.unlink(name + '.prepack')
        os.unlink(other)
        os.unlink(other + '.prepack')

    def test_handoff_after_archive_rename_keeps_newest_generation(self):
        name = mktemp()
        s, c, r = self._build(name)
        assert s.pending_records == {}
        import durus.file_storage2 as module
        original = module.os.replace
        calls = [0]

        def replace(source, destination):
            calls[0] += 1
            if calls[0] == 2:
                raise RuntimeError('controlled crash')
            return original(source, destination)

        module.os.replace = replace
        try:
            with pytest.raises(RuntimeError):
                s.pack()
        finally:
            module.os.replace = original
        s.close()
        assert not os.path.exists(name)
        assert os.path.exists(name + '.pack')
        assert os.path.exists(name + '.prepack')
        assert self._keys(name + '.pack') == ['k0', 'k1', 'k2', 'k3']
        s = FileStorage2(name)
        assert s.generation == 1
        assert s.fp.get_name() == name
        s.close()
        if os.path.exists(name):
            unlink(name)
        if os.path.exists(name + '.prepack'):
            unlink(name + '.prepack')
