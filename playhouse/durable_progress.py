"""Durable progress tracking for SQLite-backed write pipelines.

The rowid (lastrowid) of a freshly inserted row is not a safe resume
position. Two distinct properties of SQLite break the assumption that "the
largest rowid we have seen" corresponds to the latest *committed* business
row:

1. Rowids are allocated from a shared counter on the writing connection.
   When a savepoint (or a transaction) is rolled back on that connection,
   the rowids consumed inside the rolled-back scope are not returned, yet a
   later, unrelated request committing on the same connection receives
   rowids past the hole. Persisting "max rowid seen" therefore attributes
   rows that were rolled back for one request to the progress of another
   request.
2. Without AUTOINCREMENT, rowids of deleted or rolled-back rows are reused,
   so a rowid does not durably identify a business row across process
   restarts either.

:class:`DurableProgress` replaces the rowid with an application-assigned,
monotonic, never-reused sequence and persists an explicit confirmation
watermark. A sequence only becomes part of the confirmed watermark once the
transaction that wrote its business row has committed; sequences whose
transaction was rolled back are recorded as gaps and are never attributed
to another request.

Persisted state:

* a single state row holding ``watermark`` (the highest sequence such that
  every sequence up to and including it is committed, with no gap at or
  below it) and ``next_seq`` (one past the highest sequence ever reserved).
* a gap table holding the rolled-back sequences that still sit above the
  watermark.

The write path is kept close to raw SQLite throughput by two choices:

* sequence numbers are served from a reservation window whose upper bound
  is persisted in one short transaction before the window is used, so an
  ordinary business write allocates without any extra transaction and does
  not touch the progress tables inside its own transaction;
* the watermark is advanced periodically (or immediately when a gap is
  opened or retired), so a single-row indexed update is amortized over
  many business writes.

The highest committed sequence above the watermark is either tracked in
memory during a process lifetime or, after a restart, derived from
``MAX(sequence_column)`` of the business table -- an indexed B-tree lookup
that is O(log n). On open the persisted watermark is reconciled with that
durable truth and the smallest open gap, so a checkpoint batch that had not
been flushed when the process was killed cannot make the resume position
lag behind committed rows or jump past a rolled-back sequence. Recovery
therefore reads one state row, the indexed gap entries above the watermark,
one indexed ``MIN(gap)`` seek and at most one indexed ``MAX`` lookup, so its
cost does not grow when the history grows tenfold.

Canonical service loop (one tracked unit per request; the business sequence
column is the app-assigned, never-reused identity):

.. code-block:: python

    progress = DurableProgress(db, business_sequence=('biz', 'seq'))
    with progress.tracked() as tracked:
        db.execute_sql('INSERT INTO biz (seq, biz_key) VALUES (?, ?)',
                       (tracked.seq, biz_key))
    # A savepoint-scoped attempt that is undone inside an otherwise open
    # outer transaction is reported with mark_rolled_back(); its sequence
    # becomes a persistent gap and is never handed to another request.
    progress.resume()  # after reopening the database

"""


def _connection_in_transaction(database):
    """True when the underlying SQLite connection has an open SQL txn.

    Peewee's transaction stack only tracks transactions opened through its
    own context managers; code that issues a raw ``BEGIN`` (or a savepoint
    flow on a shared connection) leaves the stack empty while the SQLite
    connection itself is already in a transaction.
    """
    conn = getattr(database._state, 'conn', None)
    return conn is not None and bool(getattr(conn, 'in_transaction', False))


class TrackedTransaction(object):
    """Context manager for one tracked unit of work.

    A monotonic, never-reused sequence is handed out (from the durable
    reservation window) before the business work runs. On a clean exit the
    business row commits and the sequence is acknowledged; on an exception
    (or an explicit :meth:`rollback`) the business work is undone and the
    sequence is recorded as a gap.
    """

    def __init__(self, progress):
        self.progress = progress
        self.seq = None
        self._rolled_back = False
        self._transaction = None

    def __enter__(self):
        database = self.progress.database
        ambient_transaction = (database.in_transaction() or
                               _connection_in_transaction(database))
        # Top up the reservation window before opening the business
        # transaction so the allocator can commit in its own transaction
        # instead of nesting inside this one. When an ambient transaction is
        # already open the reservation joins it (see _short_transaction).
        if self.progress._next_seq > self.progress._reserved_until and \
                not ambient_transaction:
            self.progress._reserve()
        if not ambient_transaction:
            self._transaction = database.transaction()
            self._transaction.__enter__()
        self.seq = self.progress.next_sequence()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is not None and not self._rolled_back:
            self.progress.rollback([self.seq])
        elif not self._rolled_back:
            self.progress.commit([self.seq])
        if self._transaction is not None:
            self.progress.database.pop_transaction()
            self._transaction = None
        return False

    def rollback(self):
        """Explicitly roll back the work done under this context."""
        if not self._rolled_back:
            self.progress.rollback([self.seq])
            self._rolled_back = True


class DurableProgress(object):
    """Persist a resume position that follows committed business rows only.

    :param database: a peewee SQLite database, typically the shared writing
        connection. WAL journal mode is recommended so that readers keep a
        stable snapshot while writes proceed.
    :param str table_name: prefix for the progress-tracking tables.
    :param int reserve_size: sequences reserved per allocator transaction.
    :param int checkpoint_every: number of newly confirmed sequences that
        accumulate in memory before the watermark is flushed. A rollback or
        gap resolution always flushes immediately.
    :param tuple business_sequence: optional ``(table, column)`` naming the
        business table's sequence column. When provided, the highest
        committed sequence is recovered after a restart with an indexed
        ``MAX(column)`` lookup instead of being unknown until new writes
        arrive.
    """

    def __init__(self, database, table_name='durable_progress',
                 reserve_size=64, checkpoint_every=256,
                 business_sequence=None):
        if reserve_size < 1:
            raise ValueError('reserve_size must be >= 1')
        if checkpoint_every < 1:
            raise ValueError('checkpoint_every must be >= 1')
        self.database = database
        self.reserve_size = reserve_size
        self.checkpoint_every = checkpoint_every
        self.business_sequence = business_sequence
        self.state_table = '%s_state' % table_name
        self.gap_table = '%s_gap' % table_name
        self._gaps = set()
        self._watermark = 0
        self._next_seq = 1
        self._reserved_until = 0
        # Highest sequence whose business transaction has committed, even
        # if a gap keeps it out of the watermark. In-memory only; recovered
        # from the business table's MAX(sequence) after a restart.
        self._highest_committed = 0
        self._since_flush = 0
        self.create_tables()

    def create_tables(self):
        """Create the progress-tracking tables if they do not exist."""
        self.database.execute_sql(
            'CREATE TABLE IF NOT EXISTS %s ('
            'id INTEGER PRIMARY KEY CHECK (id = 1), '
            'watermark INTEGER NOT NULL, '
            'next_seq INTEGER NOT NULL)' % self.state_table)
        self.database.execute_sql(
            'CREATE TABLE IF NOT EXISTS %s (seq INTEGER PRIMARY KEY)'
            % self.gap_table)
        self.database.execute_sql(
            'INSERT OR IGNORE INTO %s (id, watermark, next_seq) '
            'VALUES (1, 0, 1)' % self.state_table)
        self._load_state()

    def _load_state(self):
        # One state row plus the indexed gaps above the watermark; both are
        # independent of the business table's size.
        self._watermark, self._next_seq = self.database.execute_sql(
            'SELECT watermark, next_seq FROM %s WHERE id = 1'
            % self.state_table).fetchone()
        self._gaps = set(row[0] for row in self.database.execute_sql(
            'SELECT seq FROM %s WHERE seq > ? ORDER BY seq'
            % self.gap_table, (self._watermark,)).fetchall())
        # No reservation is carried in memory; the unissued tail of the
        # last window is skipped after a restart so nothing is reissued.
        self._reserved_until = self._next_seq - 1
        self._highest_committed = self._recover_highest_committed()
        self._since_flush = 0
        self._reconcile_watermark()

    def _reconcile_watermark(self):
        """Align a possibly lagging persisted watermark with durable truth.

        Periodic checkpoints only flush every ``checkpoint_every``
        confirmations, and a process can be killed before the next flush.
        After reopening, the safe frontier is the smaller of the highest
        committed business sequence (an indexed ``MAX`` seek) and one less
        than the smallest still-open gap (an indexed primary-key seek).
        Neither query scans the business history. The advance is persisted so
        ``confirmed_position()`` and a subsequent :meth:`resume` agree.
        """
        if not self.business_sequence:
            return
        first_gap = self.database.execute_sql(
            'SELECT MIN(seq) FROM %s WHERE seq > ?' % self.gap_table,
            (self._watermark,)).fetchone()[0]
        frontier = self._highest_committed
        if first_gap is not None:
            frontier = min(frontier, first_gap - 1)
        if frontier < self._watermark:
            frontier = self._watermark
        if frontier > self._watermark:
            obsolete = [seq for seq in self._gaps if seq <= frontier]
            self._store_watermark(frontier, obsolete)

    def _store_watermark(self, candidate, obsolete=()):
        """Persist the watermark and retire gaps at or below it atomically."""
        def update_watermark():
            self.database.execute_sql(
                'UPDATE %s SET watermark = ? WHERE id = 1'
                % self.state_table, (candidate,))
            if obsolete:
                placeholders = ','.join('?' for _ in obsolete)
                self.database.execute_sql(
                    'DELETE FROM %s WHERE seq IN (%s)'
                    % (self.gap_table, placeholders), tuple(obsolete))
        self._short_transaction(update_watermark)
        self._watermark = candidate
        for seq in obsolete:
            self._gaps.discard(seq)

    def _recover_highest_committed(self):
        if not self.business_sequence:
            return self._watermark
        table, column = self.business_sequence
        exists = self.database.execute_sql(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (table,)).fetchone()
        if not exists:
            return self._watermark
        row = self.database.execute_sql(
            'SELECT MAX(%s) FROM %s' % (column, table)).fetchone()
        highest = row[0]
        return highest if highest is not None else self._watermark

    # -- sequence allocation ------------------------------------------------

    def next_sequence(self):
        """Return the next monotonic, never-reused sequence number.

        Values are served from a reservation window whose upper bound is
        persisted before the window is used. Exhausting a window reserves a
        new one in a single short transaction, so allocation is amortized
        to a small fraction of one transaction per business write.
        """
        if self._next_seq > self._reserved_until:
            self._reserve()
        seq = self._next_seq
        self._next_seq += 1
        return seq

    def _reserve(self):
        self._short_transaction(lambda: self.database.execute_sql(
            'UPDATE %s SET next_seq = next_seq + ? WHERE id = 1'
            % self.state_table, (self.reserve_size,)))
        self._reserved_until = self.database.execute_sql(
            'SELECT next_seq - 1 FROM %s WHERE id = 1'
            % self.state_table).fetchone()[0]

    def tracked(self):
        """Return a context manager tracking one unit of business work."""
        return TrackedTransaction(self)

    # -- transaction boundaries --------------------------------------------

    def begin(self):
        """Open a write transaction on the shared writing connection."""
        if not self.database.in_transaction():
            self.database.begin()

    def _short_transaction(self, fn):
        """Run progress writes in their own transaction when none is open."""
        conn = getattr(self.database._state, 'conn', None)
        if self.database.in_transaction() or (
                conn is not None and conn.in_transaction):
            return fn()
        self.database.begin()
        try:
            result = fn()
            self.database.commit()
            return result
        except Exception:
            self.database.rollback()
            raise

    def commit(self, sequences=()):
        """Commit the current transaction and acknowledge its sequences.

        The business transaction commits first; its sequences are then
        tracked in memory and the durable watermark is flushed once enough
        confirmations accumulate. No progress-table write happens inside the
        business transaction, keeping per-write overhead minimal.

        :param sequences: sequences whose business rows commit here.
        :returns: the new confirmed watermark.
        """
        self.database.commit()
        if sequences:
            self._note_commit(set(sequences))
        return self._watermark

    def rollback(self, sequences=()):
        """Roll back the current transaction, recording its sequences as gaps.

        The business rows are undone and the consumed sequences are
        persisted as gaps in a fresh transaction, so they can never be
        mistaken for another request's committed work. Sequence numbers are
        never reused because the allocator's durable ``next_seq`` only
        moves forward.

        :param sequences: sequences allocated inside the rolled-back
            transaction.
        """
        if self.database.in_transaction():
            self.database.rollback()
        if sequences:
            self._record_gaps(set(sequences))
            self._flush_watermark()

    def mark_rolled_back(self, sequences):
        """Record sequences whose savepoint was rolled back.

        Use this when a savepoint inside a still-open outer transaction is
        rolled back (``ROLLBACK TO SAVEPOINT``): the outer transaction
        stays alive, but the business rows written for ``sequences`` are
        gone. Recording them as gaps guarantees their sequence numbers are
        never attributed to another request's committed work.

        :param sequences: sequences whose savepoint-scoped work was undone.
        """
        self._record_gaps(set(sequences))
        self._flush_watermark()

    def resolve_gap(self, seq):
        """Mark a previously rolled-back sequence as retried and committed.

        Business retries write a new row under a freshly allocated sequence,
        but the old sequence still blocks watermark advancement. Once the
        retry's business row has committed, call this to retire the gap and
        let the watermark catch up over the now-contiguous history.

        :returns: the new confirmed watermark.
        """
        if seq in self._gaps:
            self._short_transaction(lambda: self.database.execute_sql(
                'DELETE FROM %s WHERE seq = ?' % self.gap_table, (seq,)))
            self._gaps.discard(seq)
            self._flush_watermark()
        return self._watermark

    def flush(self):
        """Force the in-memory confirmation state to be persisted."""
        self._flush_watermark()
        return self._watermark

    def _note_commit(self, sequences):
        for seq in sequences:
            if seq > self._highest_committed:
                self._highest_committed = seq
            self._since_flush += 1
        if self._since_flush >= self.checkpoint_every:
            self._flush_watermark()

    def _record_gaps(self, sequences):
        fresh = sorted(seq for seq in sequences
                       if seq > self._watermark and seq not in self._gaps)
        if not fresh:
            return

        def insert_gaps():
            for seq in fresh:
                self.database.execute_sql(
                    'INSERT OR IGNORE INTO %s (seq) VALUES (?)'
                    % self.gap_table, (seq,))
        self._short_transaction(insert_gaps)
        self._gaps.update(fresh)

    def _contiguous_watermark(self):
        candidate = self._watermark
        while (candidate + 1) <= self._highest_committed and \
                (candidate + 1) not in self._gaps:
            candidate += 1
        return candidate

    def _flush_watermark(self):
        candidate = self._contiguous_watermark()
        if candidate == self._watermark:
            return
        obsolete = [seq for seq in self._gaps if seq <= candidate]
        self._store_watermark(candidate, obsolete)
        self._since_flush = 0

    # -- recovery -----------------------------------------------------------

    @property
    def watermark(self):
        """Highest sequence with no uncommitted gap at or below it."""
        return self._watermark

    def confirmed_position(self):
        """Return the durable resume position (confirmed watermark)."""
        return self.database.execute_sql(
            'SELECT watermark FROM %s WHERE id = 1' % self.state_table
        ).fetchone()[0]

    def pending_sequences(self):
        """Return the rolled-back sequences still past the watermark.

        The result comes from the indexed gap table plus the single state
        row, so its cost tracks the number of open gaps rather than the
        amount of history.
        """
        return [row[0] for row in self.database.execute_sql(
            'SELECT seq FROM %s WHERE seq > ? ORDER BY seq'
            % self.gap_table, (self._watermark,)).fetchall()]

    def is_confirmed(self, seq):
        """Return True if ``seq`` is at or below the confirmed watermark."""
        return seq <= self._watermark

    def resume(self):
        """Reload state from disk, e.g. after reopening the database.

        :returns: the confirmed watermark to resume from.
        """
        self._load_state()
        return self._watermark
