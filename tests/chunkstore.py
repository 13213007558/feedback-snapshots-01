import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest

from playhouse.sqlite_ext import SqliteExtDatabase
from playhouse.chunkstore import ChunkStore


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Subprocess helper: commits alpha v1 and beta, then crashes (os._exit)
# in the middle of writing alpha v2, leaving an incomplete transaction
# at the tail of the WAL.
CRASH_WRITER = '''
import hashlib
import os
import sys

from playhouse.sqlite_ext import SqliteExtDatabase
from playhouse.chunkstore import ChunkStore


def make_segment(seed, seq, size):
    block = hashlib.sha256(("%s:%d" % (seed, seq)).encode()).digest()
    return (block * (size // 32 + 1))[:size]


db = SqliteExtDatabase(sys.argv[1], pragmas={
    "journal_mode": "wal", "synchronous": "normal", "cache_size": 64})
store = ChunkStore(database=db, segment_size=262144)
store.put("alpha", [make_segment("alpha-v1", i, 262144) for i in range(8)])
store.put("beta", [make_segment("beta", i, 262144) for i in range(4)])

def torn_write():
    for i in range(8):
        if i == 3:
            os._exit(1)  # crash mid-transaction, no commit record
        yield make_segment("alpha-v2", i, 262144)

store.put("alpha", torn_write())
'''


def make_segment(seed, seq, size):
    block = hashlib.sha256(('%s:%d' % (seed, seq)).encode()).digest()
    return (block * (size // 32 + 1))[:size]


def make_content(seed, seg_size, count):
    return [make_segment(seed, i, seg_size) for i in range(count)]


def segment_hashes(segments):
    return [hashlib.sha256(seg).hexdigest() for seg in segments]


def value_hash(segments):
    digest = hashlib.sha256()
    for seg in segments:
        digest.update(seg)
    return digest.hexdigest()


def wal_frame_count(wal_path, page_size):
    size = os.path.getsize(wal_path)
    return (size - 32) // (24 + page_size)


def db_page_size(db_path):
    with open(db_path, 'rb') as fh:
        header = fh.read(18)
    page_size = int.from_bytes(header[16:18], 'big')
    return 65536 if page_size == 1 else page_size


class ChunkStoreTestCase(unittest.TestCase):
    segment_size = 256 * 1024

    def setUp(self):
        self.tempdir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tempdir, 'store.db')
        self.database = SqliteExtDatabase(self.db_path, pragmas={
            'journal_mode': 'wal', 'synchronous': 'normal'})
        self.store = ChunkStore(database=self.database,
                                segment_size=self.segment_size)

    def tearDown(self):
        self.database.close()
        shutil.rmtree(self.tempdir, ignore_errors=True)

    def assert_object_intact(self, reader, key, segments):
        """Check per-segment and whole-value hashes of one object version."""
        expected_seg_hashes = segment_hashes(segments)
        streamed = list(reader.stream(key))
        self.assertEqual(segment_hashes(streamed), expected_seg_hashes)
        info = reader.info(key)
        self.assertEqual(info.digest, value_hash(segments))
        self.assertEqual(info.length, sum(len(seg) for seg in segments))


class TestConcurrentWriteAndSnapshot(ChunkStoreTestCase):
    def test_snapshot_reads_and_parallel_writes(self):
        alpha_v1 = make_content('alpha-v1', self.segment_size, 8)
        alpha_v2 = make_content('alpha-v2', self.segment_size, 8)
        beta = make_content('beta', self.segment_size, 4)

        self.store.put('alpha', alpha_v1)
        self.store.put('beta', beta)

        errors = []

        def write_versions(key, rounds, tag):
            try:
                for i in range(rounds):
                    self.store.put(key, make_content(
                        '%s-%d' % (tag, i), self.segment_size, 2))
            except Exception as exc:
                errors.append(exc)

        # A long-lived reader opens a snapshot before the writers commit.
        with self.store.snapshot() as snap:
            self.assertEqual(snap.info('alpha').digest, value_hash(alpha_v1))

            writers = [
                threading.Thread(target=self.store.put,
                                 args=('alpha', alpha_v2)),
                threading.Thread(target=write_versions, args=('gamma', 5, 'g')),
                threading.Thread(target=write_versions, args=('delta', 5, 'd')),
            ]
            for thread in writers:
                thread.start()
            for thread in writers:
                thread.join()
            self.assertEqual(errors, [])

            # The old snapshot still sees the complete first version of
            # alpha -- per-segment and whole-value hashes match v1.
            self.assert_object_intact(snap, 'alpha', alpha_v1)
            # The committed beta write is preserved as-is.
            self.assert_object_intact(snap, 'beta', beta)

        # New readers see the complete new version, never a mixture.
        self.assert_object_intact(self.store, 'alpha', alpha_v2)
        self.assert_object_intact(self.store, 'beta', beta)
        self.assertEqual(self.store.info('alpha').version, 2)


class TestCrashRecovery(ChunkStoreTestCase):
    def run_crash_writer(self):
        env = dict(os.environ)
        env['PYTHONPATH'] = REPO_ROOT + os.pathsep + env.get('PYTHONPATH', '')
        proc = subprocess.run(
            [sys.executable, '-c', CRASH_WRITER, self.db_path],
            capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 1, proc.stderr)

    def reopen_store(self, db_path=None):
        database = SqliteExtDatabase(db_path or self.db_path, pragmas={
            'journal_mode': 'wal', 'synchronous': 'normal'})
        self.addCleanup(database.close)
        return ChunkStore(database=database, segment_size=self.segment_size)

    def test_crash_mid_write_and_truncated_wal_copy(self):
        self.database.close()
        alpha_v1 = make_content('alpha-v1', self.segment_size, 8)
        beta = make_content('beta', self.segment_size, 4)

        self.run_crash_writer()

        wal_path = self.db_path + '-wal'
        self.assertTrue(os.path.exists(wal_path))
        page_size = db_page_size(self.db_path)
        frames = wal_frame_count(wal_path, page_size)
        self.assertGreater(frames, 1)

        # Replica whose WAL is missing its tail (last frame absent).
        copy_path = os.path.join(self.tempdir, 'copy.db')
        shutil.copyfile(self.db_path, copy_path)
        shutil.copyfile(wal_path, copy_path + '-wal')
        truncated = 32 + (frames - 1) * (24 + page_size)
        with open(copy_path + '-wal', 'r+b') as fh:
            fh.truncate(truncated)

        for path in (self.db_path, copy_path):
            store = self.reopen_store(path)

            # The confirmed version is complete: per-segment and
            # whole-value hashes match alpha v1.
            self.assert_object_intact(store, 'alpha', alpha_v1)
            self.assertEqual(store.info('alpha').version, 1)

            # The successful beta write is preserved as-is.
            self.assert_object_intact(store, 'beta', beta)

            # The unconfirmed version is never pushed to readers.
            leftovers = (store.segment
                         .select()
                         .where((store.segment.key == 'alpha') &
                                (store.segment.version != 1))
                         .count())
            self.assertEqual(leftovers, 0)

    def test_orphan_segments_removed_on_open(self):
        alpha_v1 = make_content('alpha-v1', self.segment_size, 4)
        self.store.put('alpha', alpha_v1)

        # Simulate a torn legacy write: committed segment rows whose
        # manifest row never landed.
        for seq in range(3):
            (self.store.segment
             .insert(key='alpha', version=99, seq=seq,
                     data=make_segment('alpha-v2', seq, self.segment_size))
             .execute())
        self.database.close()

        store = self.reopen_store()
        self.assert_object_intact(store, 'alpha', alpha_v1)
        orphans = (store.segment
                   .select()
                   .where(store.segment.version == 99)
                   .count())
        self.assertEqual(orphans, 0)


class TestStreamingAndLatency(ChunkStoreTestCase):
    def test_streaming_read_memory_bounded(self):
        total = 32 * 1024 * 1024
        count = total // self.segment_size

        def generate():
            for i in range(count):
                yield make_segment('big', i, self.segment_size)

        put_digest = self.store.put('big', generate())

        # Warm up so one-off imports/allocations are not measured.
        self.store.put('warm', b'x')
        self.store.get('warm')

        tracemalloc.start()
        try:
            baseline = tracemalloc.get_traced_memory()[0]
            tracemalloc.reset_peak()
            received = []
            for chunk in self.store.stream('big'):
                received.append(hashlib.sha256(chunk).hexdigest())
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

        extra = peak - baseline
        self.assertLess(extra, 10 * 1024 * 1024,
                        'streaming used %d bytes of extra memory' % extra)
        expected = segment_hashes(make_content('big', self.segment_size, count))
        self.assertEqual(received, expected)
        self.assertEqual(self.store.info('big').digest, put_digest)

    def test_small_write_p99(self):
        latencies = []
        for i in range(200):
            payload = make_segment('small', i, 8 * 1024)
            start = time.perf_counter()
            self.store.put('small-%d' % i, payload)
            latencies.append(time.perf_counter() - start)
        latencies.sort()
        p99 = latencies[int(0.99 * len(latencies)) - 1]
        self.assertLessEqual(
            p99, 0.130, 'small write P99 was %.1f ms' % (p99 * 1000))


if __name__ == '__main__':
    unittest.main()
