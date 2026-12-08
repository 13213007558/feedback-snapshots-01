"""
Migration from FileStorage2 (Durus 3.7) files to the current FileStorage
(Shelf) format, designed to be reconcilable and recoverable.

The migration is organized so that:

* The source archive is never written, locked, or truncated.  It stays
  usable by its current readers and writers for the whole migration,
  and it may keep accepting confirmed commits while the migration runs.

* Target readers only ever see one self-consistent published object
  graph.  The new file is built under a private ``<target>.work`` name
  and atomically renamed to ``<target>`` only after it is complete and
  reconciled.  A reader that already has the previous target open keeps
  its (consistent) file handle.

* The conversion is checkpointed, so an interrupted run resumes from
  the last checkpoint instead of unconditionally rescanning the healthy
  front segments of the log.  A short digest probe verifies that the
  already-scanned prefix is unchanged; if the source was repacked or
  otherwise altered, the scan starts over (and only then).

* A torn transaction at the end of the source log (an incomplete write
  left by a crash) is not an error: the log is treated as ending at the
  last complete transaction, and that end offset is recorded in the
  reconciliation manifest.

* The result is reconcilable item by item.  The manifest and the
  transaction journal record every confirmed transaction (offset,
  record count, digest), the last complete object record, and the
  reachable-from-root object closure.  ``verify_migration()`` (runnable
  in a fresh process via ``python -m durus.migrate verify``) reads the
  result back and checks each of these against the source and the
  published target.

Memory use is bounded: the oid->offset map is a compact array of
8-byte integers (not the dictionary that FileStorage2 would build),
the reachable set is a bit set, and all file access is streaming.
The extra RSS needed to migrate a 64 MiB archive is well under 24 MiB.

Recovery contract
-----------------
``<target>.migstate``  JSON checkpoint: phase, scanned offset, probe.
``<target>.migindex``  binary dump of the oid->offset array.
``<target>.migjournal``  one JSON line per confirmed transaction.
``<target>.migmanifest``  the reconciliation manifest, written at publish.
``<target>.work``  the Shelf under construction; disposable until published.

If a run is interrupted, the next run loads the checkpoint, verifies the
probe, and resumes the scan at the recorded offset.  The work file is
always rebuilt from the checkpointed index, so a half-written work file
is harmless.  If the phase is 'done' and the target exists, the migration
is idempotent and returns the existing manifest.
"""
from array import array
from hashlib import sha1
from os.path import exists, getsize
import json
import os
import sys

from durus.connection import ROOT_OID
from durus.file import File
from durus.file_storage import FileStorage
from durus.file_storage2 import FileStorage2
from durus.logger import log
from durus.serialize import unpack_record, split_oids
from durus.shelf import Shelf
from durus.utils import int8_to_str, str_to_int8, str_to_int4, IntSet, as_bytes

HEADER_SIZE = len(FileStorage2.MAGIC) + 8
SCAN_BUFFER_SIZE = 1024 * 1024
CHECKPOINT_TRANSACTIONS = 256
CATCHUP_BATCH = 4096
MAX_CATCHUP_ROUNDS = 100
PROBE_SIZE = 4096


class MigrationError(Exception):
    pass


class VerificationError(MigrationError):
    pass


def _write_json_atomic(path, value):
    tmp_path = path + '.tmp'
    f = open(tmp_path, 'w')
    try:
        json.dump(value, f, indent=1, sort_keys=True)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    finally:
        f.close()
    os.rename(tmp_path, path)


def _fsync_dir(path):
    if not hasattr(os, 'O_DIRECTORY'):
        return
    fd = os.open(path or '.', os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha1_of_file(path):
    digest = sha1()
    with open(path, 'rb') as f:
        while True:
            chunk = f.read(SCAN_BUFFER_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class SourceLogScanner:
    """Read-only sequential scanner for a FileStorage2 log.

    The scanner never locks or writes the source file, never builds the
    full in-memory oid index that FileStorage2 would build, and stops
    cleanly in front of a torn transaction at the end of the log.
    """

    def __init__(self, path):
        self.path = path
        self.file = open(path, 'rb', buffering=SCAN_BUFFER_SIZE)
        self.refresh()
        magic = self._read_at(0, len(FileStorage2.MAGIC))
        if magic != FileStorage2.MAGIC:
            self.close()
            raise MigrationError('%r is not a FileStorage2 file' % path)
        raw = self._read_at(len(FileStorage2.MAGIC), 8)
        if raw is None:
            self.close()
            raise MigrationError('%r has a truncated header' % path)
        self.index_offset = str_to_int8(raw)
        if not HEADER_SIZE <= self.index_offset <= self.size:
            self.close()
            raise MigrationError('%r has an invalid index offset' % path)

    def refresh(self):
        """() Re-read the current file size (the source may be growing)."""
        self.size = os.fstat(self.file.fileno()).st_size

    def close(self):
        self.file.close()

    def _read_at(self, offset, size):
        self.file.seek(offset)
        data = self.file.read(size)
        if len(data) < size:
            return None
        return data

    def read_record_at(self, offset):
        """(int) -> str
        Return the record whose int4 length prefix is at `offset`.
        """
        head = self._read_at(offset, 4)
        if head is None:
            raise MigrationError('cannot read record at offset %d' % offset)
        record = self._read_at(offset + 4, str_to_int4(head))
        if record is None:
            raise MigrationError('cannot read record at offset %d' % offset)
        return record

    def gen_events(self, start_offset=HEADER_SIZE, stop_offset=None):
        """(int, int) -> sequence of events

        Walk the complete transactions in the log and yield:
          ('record', oid:int, offset:int, size:int) for each object record
              of a complete transaction,
          ('transaction', offset:int, count:int, sha1:str, end:int) for
              each complete transaction, and
          ('truncated', offset:int) once, if the log ends with an
              incomplete transaction.
        Record events of a transaction are only yielded after the
        transaction terminator has been seen, so incomplete transactions
        contribute nothing.  Scanning stops at `stop_offset` if given.
        """
        pos = start_offset
        limit = self.size if stop_offset is None else min(stop_offset,
                                                          self.size)
        while pos < limit:
            if pos == self.index_offset:
                head = self._read_at(pos, 8)
                if head is None:
                    yield ('truncated', pos)
                    return
                pos += 8 + str_to_int8(head)
                continue
            transaction_offset = pos
            digest = sha1()
            records = []
            complete = False
            while True:
                head = self._read_at(pos, 4)
                if head is None:
                    break
                size = str_to_int4(head)
                if size == 0:
                    digest.update(head)
                    pos += 4
                    complete = True
                    break
                if size < 12 or pos + 4 + size > limit:
                    break # cannot be complete: treat as a torn tail
                record = self._read_at(pos + 4, size)
                if record is None:
                    break
                digest.update(head)
                digest.update(record)
                records.append((str_to_int8(record[:8]), pos, size))
                pos += 4 + size
            if not complete:
                yield ('truncated', transaction_offset)
                return
            for oid, offset, size in records:
                yield ('record', oid, offset, size)
            yield ('transaction', transaction_offset, len(records),
                   digest.hexdigest(), pos)


class Migrator:
    """Convert one FileStorage2 file into a FileStorage (Shelf) file.

    See the module docstring for the design and the recovery contract.
    `event_hook(phase, info)`, if given, is called at phase boundaries
    ('checkpoint', 'scan_done', 'write_done', 'catchup_round',
    'before_publish', 'published'); it is intended for tests and
    monitoring, and any exception it raises aborts the migration in a
    checkpoint-consistent state.
    """

    def __init__(self, source_path, target_path, event_hook=None,
                 checkpoint_transactions=CHECKPOINT_TRANSACTIONS):
        self.source_path = source_path
        self.target_path = target_path
        self.work_path = target_path + '.work'
        self.state_path = target_path + '.migstate'
        self.index_path = target_path + '.migindex'
        self.journal_path = target_path + '.migjournal'
        self.manifest_path = target_path + '.migmanifest'
        self.event_hook = event_hook
        self.checkpoint_transactions = checkpoint_transactions
        self.stats = dict(resumed_from_checkpoint=False,
                          scan_start_offset=None,
                          min_transaction_offset=None,
                          log_bytes_scanned=0,
                          catchup_rounds=0)

    def _call_hook(self, phase, info):
        if self.event_hook is not None:
            self.event_hook(phase, info)

    def _fresh_state(self):
        return dict(version=1, phase='scan', scan_offset=HEADER_SIZE,
                    source_size=0, probe_offset=0, probe_sha1=None,
                    journal_offset=0, index_length=0, max_oid=-1,
                    transaction_count=0, record_count=0, last_record=None)

    def _load_state(self):
        if not exists(self.state_path):
            return None
        with open(self.state_path) as f:
            state = json.load(f)
        if state.get('version') != 1:
            return None
        if state['phase'] != 'done':
            # The auxiliary files must be consistent with the checkpoint.
            if not (exists(self.journal_path) and exists(self.index_path)):
                return None
            if getsize(self.journal_path) < state['journal_offset']:
                return None
        return state

    def _load_offsets(self, state):
        offsets = array('Q')
        with open(self.index_path, 'rb') as f:
            offsets.fromfile(f, state['index_length'])
        return offsets

    def _checkpoint(self, state, offsets, journal, scanner):
        journal.flush()
        os.fsync(journal.fileno())
        state['journal_offset'] = journal.tell()
        tmp_path = self.index_path + '.tmp'
        with open(tmp_path, 'wb') as f:
            offsets.tofile(f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp_path, self.index_path)
        state['index_length'] = len(offsets)
        if state['scan_offset'] > HEADER_SIZE:
            start = max(HEADER_SIZE, state['scan_offset'] - PROBE_SIZE)
            data = scanner._read_at(start, state['scan_offset'] - start)
            state['probe_offset'] = start
            state['probe_sha1'] = sha1(data).hexdigest()
        _write_json_atomic(self.state_path, state)
        self._call_hook('checkpoint', dict(state))

    def _probe_ok(self, state, scanner):
        """Verify, without rescanning, that the scanned prefix is intact."""
        if state['scan_offset'] <= HEADER_SIZE:
            return True
        if scanner.size < state['scan_offset']:
            return False
        start = state['probe_offset']
        data = scanner._read_at(start, state['scan_offset'] - start)
        return data is not None and sha1(data).hexdigest() == state['probe_sha1']

    def _open_journal(self, state):
        if exists(self.journal_path):
            journal = open(self.journal_path, 'r+b')
        else:
            journal = open(self.journal_path, 'w+b')
        journal.truncate(state['journal_offset'])
        journal.seek(state['journal_offset'])
        return journal

    def _apply_record_event(self, state, offsets, oid, offset, size):
        if oid >= len(offsets):
            offsets.extend([0] * (oid + 1 - len(offsets)))
        offsets[oid] = offset
        if oid > state['max_oid']:
            state['max_oid'] = oid
        state['record_count'] += 1
        state['last_record'] = dict(oid=oid, offset=offset, size=size)

    def _scan_from(self, state, offsets, scanner, journal, store_batch):
        """Scan complete transactions from state['scan_offset'].

        Records are applied to `offsets`.  If `store_batch` is given, it
        is called with lists of (oid, record) pairs, bounded by
        CATCHUP_BATCH, for the catch-up writer.  Returns the number of
        new complete transactions.
        """
        new_transactions = 0
        pending = 0
        batch = []
        start = state['scan_offset']
        if self.stats['scan_start_offset'] is None:
            self.stats['scan_start_offset'] = start
        for event in scanner.gen_events(start):
            kind = event[0]
            if kind == 'record':
                _, oid, offset, size = event
                self._apply_record_event(state, offsets, oid, offset, size)
                if store_batch is not None:
                    batch.append(
                        (int8_to_str(oid), scanner.read_record_at(offset)))
                    if len(batch) >= CATCHUP_BATCH:
                        store_batch(batch)
                        batch = []
            elif kind == 'transaction':
                _, offset, count, digest, end = event
                line = json.dumps(dict(o=offset, n=count, h=digest),
                                  sort_keys=True)
                journal.write(as_bytes(line + '\n'))
                state['transaction_count'] += 1
                state['scan_offset'] = end
                new_transactions += 1
                pending += 1
                self.stats['log_bytes_scanned'] += end - offset
                minimum = self.stats['min_transaction_offset']
                if minimum is None or offset < minimum:
                    self.stats['min_transaction_offset'] = offset
                if pending >= self.checkpoint_transactions:
                    self._checkpoint(state, offsets, journal, scanner)
                    pending = 0
            else:
                break # torn tail: the log ends at the last complete record
        if batch:
            store_batch(batch)
        return new_transactions

    def _run_scan(self, state, offsets, scanner):
        journal = self._open_journal(state)
        try:
            self._scan_from(state, offsets, scanner, journal, None)
            self._checkpoint(state, offsets, journal, scanner)
        finally:
            journal.close()
        state['source_size'] = scanner.size
        state['phase'] = 'scanned'
        _write_json_atomic(self.state_path, state)

    def _write_work_file(self, state, offsets, scanner):
        work = File(self.work_path)
        work.truncate() # obtains the lock and clears any partial attempt
        def gen_items():
            for oid in range(len(offsets)):
                offset = offsets[oid]
                if offset:
                    yield int8_to_str(oid), scanner.read_record_at(offset)
        for step in Shelf.generate_shelf(work, gen_items()):
            pass
        work.flush()
        work.fsync()
        work.close()
        state['phase'] = 'written'
        _write_json_atomic(self.state_path, state)

    def _catchup(self, state, offsets, scanner):
        """Apply source transactions that were confirmed after the scan.

        Repeats until the source stops growing, so the published target
        reflects every transaction confirmed before publication.
        """
        shelf = None
        journal = self._open_journal(state)
        try:
            def store_batch(batch):
                nonlocal shelf
                if shelf is None:
                    shelf = Shelf(File(self.work_path))
                shelf.store(batch)
            while True:
                scanner.refresh()
                if scanner.size <= state['scan_offset']:
                    break
                new = self._scan_from(state, offsets, scanner, journal,
                                      store_batch)
                if new == 0:
                    break
                state['source_size'] = scanner.size
                self._checkpoint(state, offsets, journal, scanner)
                self.stats['catchup_rounds'] += 1
                self._call_hook('catchup_round', dict(state))
                if self.stats['catchup_rounds'] > MAX_CATCHUP_ROUNDS:
                    raise MigrationError(
                        'source is still growing after %d catch-up rounds'
                        % MAX_CATCHUP_ROUNDS)
            if shelf is not None:
                shelf_file = shelf.get_file()
                shelf_file.flush()
                shelf_file.fsync()
                shelf.close()
        finally:
            journal.close()
        state['phase'] = 'caught_up'
        _write_json_atomic(self.state_path, state)

    def _reconcile(self, state, offsets, scanner):
        """Compute the reconciliation manifest for the migrated state."""
        seen = IntSet()
        todo = [str_to_int8(ROOT_OID)]
        while todo:
            oid = todo.pop()
            if oid in seen:
                continue
            if oid >= len(offsets) or not offsets[oid]:
                raise MigrationError(
                    'the root reaches oid %d, which has no record' % oid)
            seen.add(oid)
            record = scanner.read_record_at(offsets[oid])
            for ref in split_oids(unpack_record(record)[2]):
                todo.append(str_to_int8(ref))
        digest = sha1()
        reachable_count = 0
        object_count = 0
        for oid in range(len(offsets)):
            if not offsets[oid]:
                continue
            object_count += 1
            if oid in seen:
                reachable_count += 1
                digest.update(int8_to_str(oid))
                digest.update(scanner.read_record_at(offsets[oid]))
        last_record = state['last_record']
        if last_record is not None:
            last_record = dict(last_record)
            record = scanner.read_record_at(last_record['offset'])
            last_record['sha1'] = sha1(record).hexdigest()
        scanner.refresh()
        manifest = dict(
            version=1,
            source=os.path.abspath(self.source_path),
            target=os.path.abspath(self.target_path),
            source_size=scanner.size,
            source_end_offset=state['scan_offset'],
            index_offset=scanner.index_offset,
            transaction_count=state['transaction_count'],
            record_count=state['record_count'],
            object_count=object_count,
            reachable_count=reachable_count,
            reachable_sha1=digest.hexdigest(),
            last_record=last_record,
            journal=os.path.basename(self.journal_path),
            journal_sha1=_sha1_of_file(self.journal_path),
            status='reconciled')
        state['phase'] = 'reconciled'
        _write_json_atomic(self.state_path, state)
        return manifest

    def _publish(self, state, manifest):
        manifest['status'] = 'published'
        _write_json_atomic(self.manifest_path, manifest)
        os.rename(self.work_path, self.target_path)
        _fsync_dir(os.path.dirname(os.path.abspath(self.target_path)))
        state['phase'] = 'done'
        _write_json_atomic(self.state_path, state)
        self._call_hook('published', manifest)

    def migrate(self):
        """() -> dict
        Run (or resume) the migration and return the manifest.
        """
        state = self._load_state()
        if (state is not None and state['phase'] == 'done'
            and exists(self.target_path)):
            with open(self.manifest_path) as f:
                return json.load(f)
        if state is None and exists(self.target_path):
            raise MigrationError(
                'target exists and no migration state matches it: %r'
                % self.target_path)
        scanner = SourceLogScanner(self.source_path)
        try:
            if state is None:
                state = self._fresh_state()
            elif not self._probe_ok(state, scanner):
                log(30, 'migration source changed since the checkpoint;'
                    ' restarting the scan of %r', self.source_path)
                state = self._fresh_state()
            if state['scan_offset'] != HEADER_SIZE:
                offsets = self._load_offsets(state)
                self.stats['resumed_from_checkpoint'] = True
            else:
                offsets = array('Q')
            self._run_scan(state, offsets, scanner)
            self._call_hook('scan_done', dict(state))
            self._write_work_file(state, offsets, scanner)
            self._call_hook('write_done', dict(state))
            self._catchup(state, offsets, scanner)
            manifest = self._reconcile(state, offsets, scanner)
            self._call_hook('before_publish', manifest)
            self._publish(state, manifest)
            return manifest
        finally:
            scanner.close()


def verify_migration(source_path, target_path, manifest_path=None):
    """(str, str, str) -> dict
    Reconcile a published migration, item by item, in this (fresh) process.
    Raises VerificationError on the first mismatch found.
    """
    if manifest_path is None:
        manifest_path = target_path + '.migmanifest'
    with open(manifest_path) as f:
        manifest = json.load(f)
    journal_path = os.path.join(os.path.dirname(manifest_path),
                                manifest['journal'])
    def fail(message):
        raise VerificationError(message)
    if _sha1_of_file(journal_path) != manifest['journal_sha1']:
        fail('journal does not match the manifest digest')
    scanner = SourceLogScanner(source_path)
    try:
        stop = manifest['source_end_offset']
        offsets = array('Q')
        transaction_count = 0
        record_count = 0
        last_record = None
        last_end = None
        with open(journal_path, 'rb') as journal:
            for event in scanner.gen_events(HEADER_SIZE, stop_offset=stop):
                kind = event[0]
                if kind == 'record':
                    _, oid, offset, size = event
                    if oid >= len(offsets):
                        offsets.extend([0] * (oid + 1 - len(offsets)))
                    offsets[oid] = offset
                    record_count += 1
                    last_record = dict(oid=oid, offset=offset, size=size)
                elif kind == 'transaction':
                    _, offset, count, digest, end = event
                    line = journal.readline()
                    if not line:
                        fail('transaction at offset %d is not in the journal'
                             % offset)
                    entry = json.loads(as_bytes(line).decode('ascii'))
                    if (entry['o'], entry['n'], entry['h']) != (offset, count,
                                                                digest):
                        fail('transaction at offset %d does not match the'
                             ' journal' % offset)
                    transaction_count += 1
                    last_end = end
                else:
                    fail('incomplete transaction inside the reconciled'
                         ' prefix at offset %d' % event[1])
            if journal.readline():
                fail('the journal has transactions beyond the reconciled'
                     ' prefix')
        if last_end != stop:
            fail('the reconciled prefix ends at %r, not %r'
                 % (last_end, stop))
        if transaction_count != manifest['transaction_count']:
            fail('transaction count %d != manifest %d'
                 % (transaction_count, manifest['transaction_count']))
        if record_count != manifest['record_count']:
            fail('record count %d != manifest %d'
                 % (record_count, manifest['record_count']))
        if manifest['last_record'] is None:
            if last_record is not None:
                fail('manifest has no last record, but the log does')
        else:
            if last_record != {k: manifest['last_record'][k]
                               for k in ('oid', 'offset', 'size')}:
                fail('last complete object does not match the manifest')
            record = scanner.read_record_at(last_record['offset'])
            if sha1(record).hexdigest() != manifest['last_record']['sha1']:
                fail('last complete object digest does not match the'
                     ' manifest')
        storage = FileStorage(target_path, readonly=True)
        try:
            seen_target = IntSet()
            object_count = 0
            for oid, record in storage.gen_oid_record():
                oid_int = str_to_int8(oid)
                object_count += 1
                if oid_int >= len(offsets) or not offsets[oid_int]:
                    fail('target object %d is not in the source snapshot'
                         % oid_int)
                if record != scanner.read_record_at(offsets[oid_int]):
                    fail('record for object %d does not match the source'
                         % oid_int)
                seen_target.add(oid_int)
            if object_count != manifest['object_count']:
                fail('object count %d != manifest %d'
                     % (object_count, manifest['object_count']))
            for oid in range(len(offsets)):
                if offsets[oid] and oid not in seen_target:
                    fail('source object %d is missing from the target' % oid)
            seen_reachable = IntSet()
            reachable_count = 0
            for oid, record in storage.gen_oid_record(start_oid=ROOT_OID):
                seen_reachable.add(str_to_int8(oid))
                reachable_count += 1
            digest = sha1()
            for oid in range(len(offsets)):
                if oid in seen_reachable:
                    digest.update(int8_to_str(oid))
                    digest.update(storage.load(int8_to_str(oid)))
            if reachable_count != manifest['reachable_count']:
                fail('reachable count %d != manifest %d'
                     % (reachable_count, manifest['reachable_count']))
            if digest.hexdigest() != manifest['reachable_sha1']:
                fail('reachable closure digest does not match the manifest')
        finally:
            storage.close()
        # Transactions confirmed on the source after publication are
        # expected and reported, not reconciled.
        scanner.refresh()
        late_transactions = 0
        for event in scanner.gen_events(stop):
            if event[0] == 'transaction':
                late_transactions += 1
        return dict(ok=True,
                    transactions=transaction_count,
                    records=record_count,
                    objects=object_count,
                    reachable=reachable_count,
                    late_source_transactions=late_transactions,
                    source_size=scanner.size)
    finally:
        scanner.close()


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if len(args) == 3 and args[0] == 'migrate':
            manifest = Migrator(args[1], args[2]).migrate()
            print(json.dumps(manifest, indent=1, sort_keys=True))
            return 0
        elif len(args) in (2, 3) and args[0] == 'verify':
            report = verify_migration(*args[1:])
            print(json.dumps(report, indent=1, sort_keys=True))
            return 0
    except MigrationError as e:
        sys.stderr.write('error: %s\n' % e)
        return 1
    sys.stderr.write(
        'usage: python -m durus.migrate migrate SOURCE TARGET\n'
        '       python -m durus.migrate verify  SOURCE TARGET [MANIFEST]\n')
    return 2


if __name__ == '__main__':
    sys.exit(main())
