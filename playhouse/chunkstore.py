"""
Segmented large-object store on top of peewee.

Objects are split into fixed-size segments stored as rows. Every write
produces a new *version*: all segments plus the manifest row (the commit
point) are written in a single transaction, so concurrent writers and
long-lived read snapshots always observe one complete version of an
object -- never a mixture of two versions. If the process dies mid-write,
the incomplete version is never committed and the previous version
remains intact; any orphaned segment rows left behind by torn writes are
removed when the store is opened.

WAL mode is recommended so that readers holding a snapshot do not block
writers:

    db = SqliteExtDatabase('data.db', pragmas={
        'journal_mode': 'wal', 'synchronous': 'normal'})
    store = ChunkStore(database=db)
"""
import hashlib

from peewee import BigIntegerField
from peewee import BlobField
from peewee import CharField
from peewee import CompositeKey
from peewee import IntegerField
from peewee import Model
from peewee import SqliteDatabase

try:
    from playhouse.sqlite_ext import CSqliteExtDatabase as SqliteExtDatabase
except ImportError:
    from playhouse.sqlite_ext import SqliteExtDatabase


DEFAULT_SEGMENT_SIZE = 1024 * 1024


class CorruptObjectError(Exception):
    """Raised when stored segments do not match the manifest digest."""
    pass


def _iter_bytes(data, segment_size):
    for offset in range(0, len(data), segment_size):
        yield bytes(data[offset:offset + segment_size])


def _coalesce(chunks, segment_size):
    buf = bytearray()
    for chunk in chunks:
        buf += chunk
        while len(buf) >= segment_size:
            yield bytes(buf[:segment_size])
            del buf[:segment_size]
    if buf:
        yield bytes(buf)


class ObjectInfo(object):
    __slots__ = ('key', 'version', 'length', 'digest')

    def __init__(self, key, version, length, digest):
        self.key = key
        self.version = version
        self.length = length
        self.digest = digest

    def __repr__(self):
        return '<ObjectInfo: %s v%s (%s bytes)>' % (
            self.key, self.version, self.length)


class ChunkStore(object):
    """
    Versioned, crash-safe store for large objects split into segments.

    :param Database database: database where objects are stored.
    :param str table_name: base table name; segments live in
        ``<table_name>_segment``.
    :param int segment_size: default segment size in bytes.
    """
    def __init__(self, database=None, table_name='chunkstore',
                 segment_size=DEFAULT_SEGMENT_SIZE):
        self._database = database or SqliteExtDatabase(':memory:')
        self._table_name = table_name
        self._segment_size = segment_size

        db = self._database
        meta_table = table_name
        segment_table = table_name + '_segment'

        class Manifest(Model):
            key = CharField(primary_key=True)
            version = IntegerField()
            length = BigIntegerField()
            digest = CharField(max_length=64)
            class Meta:
                database = db
                table_name = meta_table

        class Segment(Model):
            key = CharField()
            version = IntegerField()
            seq = IntegerField()
            data = BlobField()
            class Meta:
                database = db
                table_name = segment_table
                primary_key = CompositeKey('key', 'version', 'seq')

        self.manifest = Manifest
        self.segment = Segment
        self._database.create_tables([Manifest, Segment], safe=True)
        self.recover()

    def _lock_type(self):
        if isinstance(self._database, SqliteDatabase):
            # Serialize writers up-front so the version read-and-increment
            # inside the transaction cannot race a concurrent writer.
            return 'IMMEDIATE'
        return None

    def _chunks(self, data, segment_size):
        if isinstance(data, (bytes, bytearray, memoryview)):
            return _iter_bytes(data, segment_size)
        return _coalesce(data, segment_size)

    def put(self, key, data, segment_size=None):
        """
        Write ``data`` (bytes or an iterable of byte chunks) as a new
        version of ``key``. Segments and the manifest commit atomically;
        the previous version stays visible to existing snapshots. Returns
        the hex sha256 digest of the complete value.
        """
        segment_size = segment_size or self._segment_size
        digest = hashlib.sha256()
        length = 0
        with self._database.atomic(self._lock_type()):
            row = (self.manifest
                   .select(self.manifest.version)
                   .where(self.manifest.key == key)
                   .first())
            version = row.version + 1 if row is not None else 1
            seq = 0
            for chunk in self._chunks(data, segment_size):
                if not chunk:
                    continue
                (self.segment
                 .insert(key=key, version=version, seq=seq, data=chunk)
                 .execute())
                digest.update(chunk)
                length += len(chunk)
                seq += 1
            # The manifest row is the commit point: a version is only
            # visible to readers once this row exists.
            (self.manifest
             .insert(key=key, version=version, length=length,
                     digest=digest.hexdigest())
             .on_conflict('replace')
             .execute())
            # Superseded segments are removed in the same transaction;
            # WAL snapshots still see the old rows.
            (self.segment
             .delete()
             .where((self.segment.key == key) &
                    (self.segment.version < version))
             .execute())
        return digest.hexdigest()

    def recover(self):
        """Drop segment rows that no manifest row references (torn writes)."""
        live = set(self.manifest
                   .select(self.manifest.key, self.manifest.version)
                   .tuples())
        orphans = (self.segment
                   .select(self.segment.key, self.segment.version)
                   .distinct()
                   .tuples())
        for key, version in orphans:
            if (key, version) not in live:
                (self.segment
                 .delete()
                 .where((self.segment.key == key) &
                        (self.segment.version == version))
                 .execute())

    def _manifest(self, key):
        row = (self.manifest
               .select()
               .where(self.manifest.key == key)
               .first())
        if row is None:
            raise KeyError(key)
        return row

    def _segments(self, key, version):
        return (self.segment
                .select(self.segment.seq, self.segment.data)
                .where((self.segment.key == key) &
                       (self.segment.version == version))
                .order_by(self.segment.seq)
                .tuples()
                .iterator())

    def _check(self, key, row, digest, length):
        if length != row.length or digest.hexdigest() != row.digest:
            raise CorruptObjectError(
                'object %r v%s failed integrity check' % (key, row.version))

    def info(self, key):
        row = self._manifest(key)
        return ObjectInfo(key, row.version, row.length, row.digest)

    def get(self, key, verify=True):
        """Return the complete value of ``key`` as bytes."""
        parts = []
        digest = hashlib.sha256()
        length = 0
        with self._database.atomic():
            row = self._manifest(key)
            for seq, chunk in self._segments(key, row.version):
                parts.append(chunk)
                digest.update(chunk)
                length += len(chunk)
            if verify:
                self._check(key, row, digest, length)
        return b''.join(parts)

    def stream(self, key, verify=True):
        """
        Iterate over the segments of ``key`` without materializing the
        whole value. A read transaction is held for the duration of the
        iteration, giving a consistent snapshot of one version.
        """
        with self._database.atomic():
            row = self._manifest(key)
            digest = hashlib.sha256()
            length = 0
            for seq, chunk in self._segments(key, row.version):
                digest.update(chunk)
                length += len(chunk)
                yield chunk
            if verify:
                self._check(key, row, digest, length)

    def snapshot(self):
        """
        Open a long-lived read snapshot. While the snapshot is open,
        concurrent writers commit new versions without affecting what
        this reader sees. Use as a context manager::

            with store.snapshot() as snap:
                for chunk in snap.stream('key'):
                    ...
        """
        return _Snapshot(self)

    def delete(self, key):
        with self._database.atomic(self._lock_type()):
            self.manifest.delete().where(self.manifest.key == key).execute()
            self.segment.delete().where(self.segment.key == key).execute()

    def __contains__(self, key):
        return self.manifest.select().where(self.manifest.key == key).exists()

    def __len__(self):
        return self.manifest.select().count()

    def keys(self):
        query = self.manifest.select(self.manifest.key).order_by(self.manifest.key)
        return [row.key for row in query]


class _Snapshot(object):
    def __init__(self, store):
        self._store = store
        self._txn = store._database.atomic()

    def __enter__(self):
        self._txn.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._txn.__exit__(exc_type, exc_val, exc_tb)

    def info(self, key):
        store = self._store
        row = store._manifest(key)
        return ObjectInfo(key, row.version, row.length, row.digest)

    def get(self, key, verify=True):
        return b''.join(self.stream(key, verify=verify))

    def stream(self, key, verify=True):
        store = self._store
        row = store._manifest(key)
        digest = hashlib.sha256()
        length = 0
        for seq, chunk in store._segments(key, row.version):
            digest.update(chunk)
            length += len(chunk)
            yield chunk
        if verify:
            store._check(key, row, digest, length)
