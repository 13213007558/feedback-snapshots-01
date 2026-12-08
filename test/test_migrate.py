"""
Tests for durus.migrate: FileStorage2 -> FileStorage migration with
checkpointed recovery and item-by-item reconciliation.
"""
import gc
import json
import os
import resource
import subprocess
import sys

import pytest

from durus.connection import Connection
from durus.file_storage import FileStorage
from durus.file_storage2 import FileStorage2
from durus.migrate import (Migrator, verify_migration, MigrationError,
                           VerificationError, HEADER_SIZE)
from durus.persistent import Persistent
from durus.persistent_list import PersistentList
from durus.serialize import pack_record
from durus.utils import int8_to_str, as_bytes


class Thing (Persistent):
    pass


class Abort (Exception):
    """Raised by test hooks to simulate an interrupted migration."""


def peak_rss_bytes():
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    # ru_maxrss is bytes on macOS and kilobytes on Linux.
    return rss if sys.platform == 'darwin' else rss * 1024


def make_connection(path):
    return Connection(FileStorage2(path))


def populate(connection, transactions=6):
    root = connection.get_root()
    root['items'] = PersistentList()
    connection.commit()
    for i in range(transactions):
        thing = Thing()
        thing.name = 'thing-%d' % i
        root['items'].append(thing)
        connection.commit()
    # An object that becomes unreachable: it must still be copied and
    # counted, because the migration copies the whole confirmed log,
    # not only the objects reachable from the root.
    root['trash'] = Thing()
    connection.commit()
    del root['trash']
    connection.commit()
    return root


def names(connection):
    return [thing.name for thing in connection.get_root()['items']]


class TestMigrate:

    def test_basic_migration_reconciles(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection)
        connection.get_storage().close()
        manifest = Migrator(source, target).migrate()
        assert manifest['status'] == 'published'
        assert manifest['source_end_offset'] == os.path.getsize(source)
        assert manifest['object_count'] > manifest['reachable_count']
        assert manifest['last_record']['oid'] >= 0
        report = verify_migration(source, target)
        assert report['ok']
        assert report['transactions'] == manifest['transaction_count']
        assert report['late_source_transactions'] == 0
        # A reader of the published target sees the same graph.
        reader = Connection(FileStorage(target, readonly=True))
        assert names(reader) == ['thing-%d' % i for i in range(6)]
        reader.get_storage().close()
        # The old archive is still usable.
        old = make_connection(source)
        assert names(old) == ['thing-%d' % i for i in range(6)]
        old.get_root()['after'] = 'migration'
        old.commit()
        old.get_storage().close()
        report = verify_migration(source, target)
        assert report['late_source_transactions'] == 1

    def test_verify_in_new_process(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=3)
        connection.get_storage().close()
        Migrator(source, target).migrate()
        result = subprocess.run(
            [sys.executable, '-m', 'durus.migrate', 'verify', source, target],
            capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report['ok']

    def test_verify_detects_tampering(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=2)
        connection.get_storage().close()
        Migrator(source, target).migrate()
        # Corrupt one record in the published target.
        storage = FileStorage(target)
        oid = int8_to_str(2)
        record = storage.load(oid)
        storage.begin()
        storage.store(oid, record[:-1] + as_bytes('\x00'))
        storage.end()
        storage.close()
        with pytest.raises(VerificationError):
            verify_migration(source, target)

    def test_resume_mid_scan(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=30)
        connection.get_storage().close()
        checkpoints = []
        def hook(phase, info):
            if phase == 'checkpoint':
                checkpoints.append(info['transaction_count'])
                if len(checkpoints) == 2:
                    raise Abort()
        with pytest.raises(Abort):
            Migrator(source, target, event_hook=hook,
                     checkpoint_transactions=4).migrate()
        assert not os.path.exists(target)
        # A torn work file from the interrupted run must be rebuilt.
        with open(target + '.work', 'wb') as f:
            f.write(as_bytes('junk'))
        migrator = Migrator(source, target, checkpoint_transactions=4)
        manifest = migrator.migrate()
        assert manifest['status'] == 'published'
        # The resume continued from the checkpoint instead of
        # unconditionally rescanning the healthy front segments.
        assert migrator.stats['resumed_from_checkpoint']
        assert migrator.stats['scan_start_offset'] > HEADER_SIZE
        assert (migrator.stats['min_transaction_offset'] >=
                migrator.stats['scan_start_offset'])
        report = verify_migration(source, target)
        assert report['ok']
        assert report['transactions'] == manifest['transaction_count']

    def test_torn_source_tail(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=4)
        connection.get_storage().close()
        complete_size = os.path.getsize(source)
        # Leave a half-written transaction at the end of the log.
        with open(source, 'ab') as f:
            f.write(as_bytes('\x00\x00\x02\x00') + as_bytes('half-record'))
        # The old archive cannot be opened normally now...
        with pytest.raises(IOError):
            FileStorage2(source)
        # ...but the migration reconciles the complete prefix...
        manifest = Migrator(source, target).migrate()
        assert manifest['source_end_offset'] == complete_size
        assert manifest['source_size'] > complete_size
        report = verify_migration(source, target)
        assert report['ok']
        # ...and the old archive is still usable after its own repair.
        old = Connection(FileStorage2(source, repair=True))
        assert names(old) == ['thing-%d' % i for i in range(4)]
        old.get_storage().close()
        assert os.path.getsize(source) == complete_size

    def test_catchup_of_confirmed_commits(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        # The old archive keeps accepting confirmed commits during the
        # migration; its connection stays open the whole time.
        connection = make_connection(source)
        root = populate(connection, transactions=3)
        rounds = []
        def hook(phase, info):
            if phase == 'write_done':
                for i in range(3):
                    thing = Thing()
                    thing.name = 'late-%d' % i
                    root['items'].append(thing)
                    connection.commit()
            elif phase == 'catchup_round' and not rounds:
                thing = Thing()
                thing.name = 'later'
                root['items'].append(thing)
                connection.commit()
            if phase == 'catchup_round':
                rounds.append(info['transaction_count'])
        Migrator(source, target, event_hook=hook).migrate()
        assert len(rounds) == 2
        report = verify_migration(source, target)
        assert report['ok']
        # Target readers see one self-consistent graph, late commits included.
        reader = Connection(FileStorage(target, readonly=True))
        expected = ['thing-%d' % i for i in range(3)]
        expected += ['late-%d' % i for i in range(3)] + ['later']
        assert names(reader) == expected
        reader.get_storage().close()
        # The old archive is still usable by its original connection.
        assert names(connection) == expected
        connection.commit()
        connection.get_storage().close()

    def test_target_exists_without_state(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=1)
        connection.get_storage().close()
        with open(target, 'wb') as f:
            f.write(as_bytes('someone elses file'))
        with pytest.raises(MigrationError):
            Migrator(source, target).migrate()

    def test_rerun_is_idempotent(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        connection = make_connection(source)
        populate(connection, transactions=2)
        connection.get_storage().close()
        first = Migrator(source, target).migrate()
        stat = os.stat(target)
        second = Migrator(source, target).migrate()
        assert first == second
        assert os.stat(target).st_ino == stat.st_ino


RECORD_SIZE = 2024
TRANSACTIONS = 16
GROWTH_TRANSACTIONS = 48
RECORDS_PER_TRANSACTION = 512


def build_large_source(path):
    """Write a ~64 MiB FileStorage2 file through the real code path.

    Records form a reference chain from the root so that every object
    is reachable.  The file is packed in the middle of the build and
    then grown further (including one updated record), so it has the
    layout of a real packed-then-grown production file: transactions,
    an index record, and more transactions.
    """
    base = TRANSACTIONS * RECORDS_PER_TRANSACTION
    growth = GROWTH_TRANSACTIONS * RECORDS_PER_TRANSACTION
    total = base + growth
    storage = FileStorage2(path)
    def record(oid_int, limit=total):
        oid = int8_to_str(oid_int)
        refs = (int8_to_str(oid_int + 1) if oid_int + 1 < limit
                else as_bytes(''))
        return oid, pack_record(oid, bytes(RECORD_SIZE - 20), refs)
    def gen_records(first, count, limit=total):
        for i in range(first, first + count):
            yield record(i, limit)
    def write_transactions(first, count, limit=total):
        for t in range(first, first + count):
            for step in storage._write_transaction(
                storage.fp,
                gen_records(t * RECORDS_PER_TRANSACTION,
                            RECORDS_PER_TRANSACTION, limit),
                storage.index):
                pass
    write_transactions(0, TRANSACTIONS, limit=base)
    storage.pack()
    os.unlink(path + '.prepack')
    # Grow the packed file: an update of the last base record (it now
    # references the first new one) followed by new records.
    for step in storage._write_transaction(
        storage.fp, [record(base - 1)], storage.index):
        pass
    write_transactions(TRANSACTIONS, GROWTH_TRANSACTIONS)
    storage.fp.flush()
    storage.fp.fsync()
    storage.close()
    return total


class TestLargeSample:

    def test_recovery_constraints(self, tmp_path):
        source = str(tmp_path / 'old.durus')
        target = str(tmp_path / 'new.durus')
        total = build_large_source(source)
        size = os.path.getsize(source)
        assert size > 60 * 2 ** 20
        gc.collect()
        baseline = peak_rss_bytes()
        checkpoints = []
        def hook(phase, info):
            if phase == 'checkpoint':
                checkpoints.append(info['scan_offset'])
                if len(checkpoints) == 3:
                    raise Abort()
        with pytest.raises(Abort):
            Migrator(source, target, event_hook=hook,
                     checkpoint_transactions=8).migrate()
        migrator = Migrator(source, target, checkpoint_transactions=8)
        manifest = migrator.migrate()
        # Recovery resumed from the checkpoint: the healthy front
        # segments were not rescanned.
        assert migrator.stats['resumed_from_checkpoint']
        assert migrator.stats['scan_start_offset'] == checkpoints[-1]
        assert migrator.stats['log_bytes_scanned'] <= size - checkpoints[-1]
        assert manifest['object_count'] == total
        assert manifest['reachable_count'] == total
        report = verify_migration(source, target)
        assert report['ok']
        assert report['objects'] == total
        assert report['reachable'] == total
        # The migration's extra RSS stays within 24 MiB.
        extra = peak_rss_bytes() - baseline
        assert extra <= 24 * 2 ** 20, extra
        # The old archive was never touched.
        assert os.path.getsize(source) == size
