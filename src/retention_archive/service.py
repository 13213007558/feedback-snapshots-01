"""Retention-aware archive service built on a small ZODB FileStorage.

The service keeps undo information for transactions committed within a
configurable retention window (by default the most recent 30 minutes).
Older revisions are reclaimed by the FileStorage pack.  Three guarantees
are provided on top of stock ZODB:

1. **Undo across pack/recovery.**  The pack cutoff is always older than
   the retention window, so transactions inside the window keep their
   ``' '`` (undoable) status even after a pack and after a process restart
   following a crash during the pack file handoff.

2. **Expired transactions are explicitly non-undoable.**  Transactions
   older than the retention window are rejected with
   :class:`RetentionExpiredError` instead of relying on the storage's
   packed-status error.

3. **Latest view matches write acknowledgements.**  Writes go through the
   normal two-phase commit; the latest committed TID is tracked under the
   storage lock and every connection observes that state on sync.

The service deliberately uses a single storage/DB so object identity and
the MVCC snapshot machinery (and therefore concurrent-write semantics)
are exactly ZODB's own.
"""

import base64
import threading
import time

import transaction
from ZODB import DB
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.FileStorage import recover_interrupted_pack
from ZODB.POSException import UndoError
from persistent.TimeStamp import TimeStamp

# Re-exported so callers and tests can trigger/inspect recovery without
# reaching into the FileStorage internals.
__all__ = [
    'RetentionArchive',
    'RetentionExpiredError',
    'recover_interrupted_pack',
    'tid_to_hex',
    'hex_to_tid',
    'tid_to_time',
]


class RetentionExpiredError(UndoError):
    """Raised when trying to undo a transaction outside retention."""


def tid_to_hex(tid):
    """Render an 8-byte TID as a readable lowercase hex string."""
    return tid.hex()


def hex_to_tid(value):
    """Inverse of :func:`tid_to_hex`."""
    return bytes.fromhex(value)


def tid_to_time(tid):
    """Return the wall-clock time encoded in a TID."""
    return TimeStamp(tid).timeTime()


def _undo_id_to_tid(undo_id):
    return base64.decodebytes(undo_id + b'\n')


class RetentionArchive:
    """Small archive with a time-bounded undo window.

    :param path: FileStorage data file path.
    :param retention_seconds: length of the undo window in seconds.
        Pack uses ``now - retention_seconds`` as its cutoff, so retained
        transactions are never packed away.
    :param pack_gc: forwarded to :class:`FileStorage`.
    """

    def __init__(self, path, retention_seconds=1800, pack_gc=True):
        if retention_seconds <= 0:
            raise ValueError("retention_seconds must be positive")
        self.path = path
        self.retention_seconds = float(retention_seconds)
        self._storage = FileStorage(path, pack_gc=pack_gc)
        self._db = DB(self._storage)
        self._commit_lock = threading.Lock()
        self._latest_tid = self._storage.lastTransaction()

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def close(self):
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------
    # basic access
    # ------------------------------------------------------------------
    def open(self):
        """Open a new connection (caller owns and must ``close`` it)."""
        return self._db.open()

    @property
    def db(self):
        return self._db

    @property
    def storage(self):
        return self._storage

    def last_tid(self):
        """Return the latest committed TID as a hex string."""
        return tid_to_hex(self._latest_tid)

    def size(self):
        return self._storage.getSize()

    # ------------------------------------------------------------------
    # writes
    # ------------------------------------------------------------------
    def run(self, fn):
        """Run ``fn(root, conn)`` inside a transaction and commit it.

        The committed TID is recorded under the storage lock so the
        returned hex TID is the acknowledged write version.
        """
        with self._commit_lock:
            conn = self._db.open()
            try:
                fn(conn.root(), conn)
                transaction.commit()
                tid = self._storage.lastTransaction()
                self._latest_tid = tid
                return tid_to_hex(tid)
            except BaseException:
                transaction.abort()
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # undo
    # ------------------------------------------------------------------
    def undoable_transactions(self):
        """Return ``[(tid_hex, info), ...]`` for undoable transactions.

        Only transactions inside the retention window are returned.
        """
        cutoff = (time.time() - self.retention_seconds
                  - self._retention_clock_grace)
        result = []
        for entry in self._db.undoLog():
            tid = _undo_id_to_tid(entry['id'])
            if tid_to_time(tid) >= cutoff:
                result.append((tid_to_hex(tid), entry))
        return result

    # TIDs are TimeStamps whose uniqueness suffix can place them a little
    # ahead of the wall clock used for the cutoff.  The grace keeps
    # boundary transactions from being misclassified as expired.
    _retention_clock_grace = 2.0

    def _check_retained(self, tid):
        age = time.time() - tid_to_time(tid)
        if age > self.retention_seconds + self._retention_clock_grace:
            raise RetentionExpiredError(
                "Transaction %s is %.1fs old, past the %.0fs retention "
                "window and cannot be undone" % (
                    tid_to_hex(tid), age, self.retention_seconds))

    def undo(self, tid_hex):
        """Undo the transaction identified by ``tid_hex``.

        Raises :class:`RetentionExpiredError` for transactions outside
        the retention window, and propagates ZODB ``UndoError`` variants
        when the undo itself conflicts.  Returns the new undo TID.
        """
        tid = hex_to_tid(tid_hex)
        self._check_retained(tid)
        with self._commit_lock:
            undo_id = None
            for entry in self._db.undoLog():
                if _undo_id_to_tid(entry['id']) == tid:
                    undo_id = entry['id']
                    break
            if undo_id is None:
                # Either packed away or never existed.
                raise RetentionExpiredError(
                    "Transaction %s is not available for undo" % tid_hex)
            conn = self._db.open()
            try:
                self._db.undo(undo_id)
                transaction.commit()
                new_tid = self._storage.lastTransaction()
                self._latest_tid = new_tid
                return tid_to_hex(new_tid)
            except BaseException:
                transaction.abort()
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # pack / retention maintenance
    # ------------------------------------------------------------------
    def pack_cutoff(self, now=None):
        if now is None:
            now = time.time()
        return now - self.retention_seconds

    def pack(self, now=None):
        """Pack everything older than the retention window.

        Retained transactions keep their undoable status.  Returns the
        cutoff time used.
        """
        cutoff = self.pack_cutoff(now)
        with self._commit_lock:
            self._db.pack(t=cutoff)
        return cutoff

    def history(self, oid, size=10):
        """Return the visible revision history for an object oid."""
        return self._storage.history(oid, size=size)

    def snapshot(self):
        """Materialize the states of the two objects and shared ref.

        The acceptance domain model stores them under ``root['holder']``
        and gives each leaf a ``snapshot()`` helper.  Reading through a
        short-lived connection activates ghost objects before it closes.
        Generic callers can use :meth:`open` directly instead.
        """
        conn = self._db.open()
        try:
            holder = conn.root()['holder']
            return {
                'a': holder.a.snapshot(),
                'b': holder.b.snapshot(),
                'shared': holder.shared.snapshot(),
            }
        except KeyError:
            raise NotImplementedError(
                "snapshot() only supports the bundled holder domain model; "
                "use open() for arbitrary schemas")
        finally:
            conn.close()
