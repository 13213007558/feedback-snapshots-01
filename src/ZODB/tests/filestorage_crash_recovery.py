"""Crash/recovery harness proving FileStorage tail-transaction atomicity.

A service request commits one transaction holding three object
revisions.  The process may die at different points of the two-phase
commit, so on reopen the tail transaction is either fully visible or
fully invisible -- the on-disk status byte written by ``tpc_finish``
is the atomic hinge.  This harness reproduces both exit points in
child processes (via ``os._exit``), recovers by reopening the storage
in independent processes, and proves the result by reads:

* confirmed history is preserved unchanged,
* the unconfirmed tail transaction is all-or-nothing,
* an idempotent retry by business request number leaves exactly one
  final result.

Every step prints a terminal record of transaction boundaries, exit
points and the object versions seen after reopening.

Run the full matrix with::

    python -m ZODB.tests.filestorage_crash_recovery demo [WORKDIR]
"""
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from io import BytesIO

from ZODB._compat import PersistentPickler
from ZODB._compat import Unpickler
from ZODB._compat import _protocol
from ZODB.Connection import TransactionMetaData
from ZODB.FileStorage import FileStorage
from ZODB.POSException import POSKeyError
from ZODB.tests.MinPO import MinPO
from ZODB.utils import p64
from ZODB.utils import u64
from ZODB.utils import z64

CONFIRMED_OIDS = [p64(1), p64(2), p64(3)]
BUSINESS_OIDS = [p64(11), p64(12), p64(13)]
POST_RECOVERY_OID = p64(21)
FILL_OID_BASE = 1000
DEFAULT_SIZE = 16 * 2 ** 20
FILL_CHUNK = 256 * 2 ** 10
CRASH_EXIT_CODE = 2


def log(message):
    print('[{}] {}'.format(
        time.strftime('%H:%M:%S'), message), flush=True)


def zodb_pickle(obj):
    """Create a pickle in the format expected by ZODB."""
    f = BytesIO()
    p = PersistentPickler(lambda o: None, f, _protocol)
    klass = obj.__class__
    p.dump(((klass.__module__, klass.__name__), None))
    p.dump(obj.__getstate__())
    return f.getvalue()


def zodb_unpickle(data):
    """Unpickle an object stored using the format expected by ZODB."""
    f = BytesIO(data)
    u = Unpickler(f)
    u.persistent_load = lambda pid: None
    klass_info = u.load()
    modname, klassname = klass_info[0]
    __import__(modname)
    inst = getattr(sys.modules[modname], klassname)()
    inst.__setstate__(u.load())
    return inst


def commit_records(storage, records, description=''):
    """Commit one transaction of (oid, MinPO-value) records; return tid."""
    t = TransactionMetaData(description=description)
    storage.tpc_begin(t)
    for oid, value in records:
        storage.store(oid, z64, zodb_pickle(MinPO(value)), '', t)
    storage.tpc_vote(t)
    return storage.tpc_finish(t)


def print_boundaries(storage, label):
    """Print the committed transaction boundaries visible to a reader."""
    for txn in storage.iterator():
        oids = [u64(record.oid) for record in txn]
        log('BOUNDARY {} tid={} status={!r} records={} oids={}'.format(
            label, txn.tid.hex(), txn.status, len(oids), oids))


def expected_path(db):
    return db + '.expected.json'


def do_setup(db, count=3):
    """Create the database and commit the confirmed history."""
    storage = FileStorage(db)
    expected = {}
    for i, oid in enumerate(CONFIRMED_OIDS[:count]):
        value = ('confirmed', i)
        tid = commit_records(storage, [(oid, value)],
                             description='confirmed-{}'.format(i))
        expected[str(u64(oid))] = {'value': list(value), 'tid': tid.hex()}
        log('SETUP committed oid={} value={!r} tid={}'.format(
            u64(oid), value, tid.hex()))
    storage.close()
    with open(expected_path(db), 'w') as f:
        json.dump(expected, f)
    log('SETUP done db={} size={}'.format(db, os.path.getsize(db)))


def do_fill(db, target):
    """Grow the database with normal transactions to >= target bytes."""
    storage = FileStorage(db)
    oid_serial = 0
    while os.path.getsize(db) < target:
        records = [
            (p64(FILL_OID_BASE + oid_serial + i),
             ('fill', oid_serial + i, b'x' * FILL_CHUNK))
            for i in range(4)
        ]
        oid_serial += 4
        commit_records(storage, records, description='fill')
    storage.close()
    size = os.path.getsize(db)
    log('FILL done db={} size={} ({} MiB)'.format(
        db, size, size // 2 ** 20))
    print('FILL_BYTES={}'.format(size), flush=True)


def do_crash(db, reqno, mode):
    """Commit three revisions for reqno, dying at the requested point.

    mode=before_finish: die after tpc_vote -- the tail transaction is
    on disk only with the checkpoint status and must be truncated on
    recovery.  mode=after_finish: die after tpc_finish -- the tail
    transaction is durable and must survive recovery.
    """
    storage = FileStorage(db)
    t = TransactionMetaData(description='request {}'.format(reqno))
    storage.tpc_begin(t)
    log('CRASH reqno={} phase=tpc_begin'.format(reqno))
    for i, oid in enumerate(BUSINESS_OIDS):
        storage.store(oid, z64, zodb_pickle(MinPO(('result', reqno, i))),
                      '', t)
    log('CRASH reqno={} phase=stored 3 revisions'.format(reqno))
    storage.tpc_vote(t)
    log('CRASH reqno={} phase=tpc_vote_done'.format(reqno))
    if mode == 'before_finish':
        print('EXIT_POINT=after_tpc_vote', flush=True)
        os._exit(CRASH_EXIT_CODE)
    assert mode == 'after_finish', mode
    tid = storage.tpc_finish(t)
    log('CRASH reqno={} phase=tpc_finish_done tid={}'.format(
        reqno, tid.hex()))
    print('EXIT_POINT=after_tpc_finish', flush=True)
    os._exit(CRASH_EXIT_CODE)


def load_value(storage, oid):
    """Return (value, serial) for oid, or None if it has no revision."""
    try:
        data, serial = storage.load(oid)
    except POSKeyError:
        return None
    return zodb_unpickle(data).value, serial


def do_check(db, reqno):
    """Independently reopen and prove the recovery result by reads."""
    start = time.monotonic()
    storage = FileStorage(db)
    recovery = time.monotonic() - start
    print('RECOVERY_SECONDS={:.3f}'.format(recovery), flush=True)
    log('CHECK reopened db={} lastTransaction={} size={}'.format(
        db, storage.lastTransaction().hex(), os.path.getsize(db)))
    print_boundaries(storage, 'check')

    ok = True
    if os.path.exists(expected_path(db)):
        with open(expected_path(db)) as f:
            expected = json.load(f)
        for oid in CONFIRMED_OIDS:
            want = expected.get(str(u64(oid)))
            if want is None:
                continue
            got = load_value(storage, oid)
            if (got is None or tuple(want['value']) != got[0]
                    or want['tid'] != got[1].hex()):
                ok = False
                log('CHECK oid={} HISTORY_MISMATCH want={!r} got={!r}'
                    .format(u64(oid), want, got))
            else:
                log('CHECK oid={} history value={!r} serial={}'.format(
                    u64(oid), got[0], got[1].hex()))
        print('HISTORY_OK' if ok else 'HISTORY_MISMATCH', flush=True)

    visible = 0
    for i, oid in enumerate(BUSINESS_OIDS):
        got = load_value(storage, oid)
        if got is None:
            log('CHECK oid={} MISSING'.format(u64(oid)))
            continue
        value, serial = got
        visible += 1
        log('CHECK oid={} value={!r} serial={}'.format(
            u64(oid), value, serial.hex()))
        if value != ('result', reqno, i):
            ok = False
            log('CHECK oid={} UNEXPECTED_VALUE'.format(u64(oid)))
    if visible not in (0, len(BUSINESS_OIDS)):
        ok = False
    print('TAIL_VISIBLE={}/{}'.format(visible, len(BUSINESS_OIDS)),
          flush=True)
    storage.close()
    print('CHECK_OK' if ok else 'CHECK_FAIL', flush=True)
    return 0 if ok else 1


def do_retry(db, reqno):
    """Idempotently apply the business request after a timeout.

    The retry is keyed on the business request number carried inside
    the committed revisions: if the crashed attempt actually landed,
    the retry is a no-op; otherwise it commits the three revisions.
    Either way exactly one final result remains for reqno.
    """
    storage = FileStorage(db)
    got = load_value(storage, BUSINESS_OIDS[0])
    if got is not None:
        value, serial = got
        if value[1] == reqno:
            log('RETRY reqno={} already committed serial={} -> no-op'
                .format(reqno, serial.hex()))
            print('RETRY=DUPLICATE_NOOP', flush=True)
            storage.close()
            return 0
        log('RETRY reqno={} conflicts with {!r}'.format(reqno, value))
        storage.close()
        return 3
    tid = commit_records(
        storage,
        [(oid, ('result', reqno, i))
         for i, oid in enumerate(BUSINESS_OIDS)],
        description='request {} (retry)'.format(reqno))
    storage.close()
    log('RETRY reqno={} applied tid={}'.format(reqno, tid.hex()))
    print('RETRY=APPLIED tid={}'.format(tid.hex()), flush=True)
    return 0


def do_count(db, reqno):
    """Count committed transactions carrying reqno; check final reads."""
    storage = FileStorage(db)
    tids = set()
    records = 0
    for txn in storage.iterator():
        for record in txn:
            if record.oid not in BUSINESS_OIDS or record.data is None:
                continue
            value = zodb_unpickle(record.data).value
            if value[1] == reqno:
                tids.add(txn.tid)
                records += 1
    print('RESULT_TXNS={}'.format(len(tids)), flush=True)
    print('RESULT_RECORDS={}'.format(records), flush=True)
    for tid in sorted(tids):
        log('COUNT reqno={} committed in tid={}'.format(reqno, tid.hex()))
    ok = len(tids) == 1
    for i, oid in enumerate(BUSINESS_OIDS):
        got = load_value(storage, oid)
        if got is None or got[0] != ('result', reqno, i):
            ok = False
    print('FINAL_OK' if ok else 'FINAL_MISMATCH', flush=True)
    storage.close()
    return 0 if ok else 1


def do_next_txn(db):
    """Commit one ordinary transaction after recovery and read it back."""
    storage = FileStorage(db)
    tid = commit_records(storage, [(POST_RECOVERY_OID, ('post-recovery',))],
                         description='post-recovery')
    got = load_value(storage, POST_RECOVERY_OID)
    storage.close()
    ok = got is not None and got[0] == ('post-recovery',)
    log('NEXT_TXN tid={} committed and readable'.format(tid.hex()))
    print('NEXT_TXN_OK' if ok else 'NEXT_TXN_FAIL', flush=True)
    return 0 if ok else 1


def run_step(arguments, expect=0):
    """Run one harness step in a child process, streaming its output."""
    cmd = [sys.executable, '-m',
           'ZODB.tests.filestorage_crash_recovery'] + list(arguments)
    log('RUN {}'.format(' '.join(cmd[3:])))
    started = time.monotonic()
    proc = subprocess.run(cmd, timeout=300)
    elapsed = time.monotonic() - started
    log('EXIT code={} after {:.3f}s'.format(proc.returncode, elapsed))
    if proc.returncode != expect:
        raise AssertionError(
            '{} exited {}, expected {}'.format(
                arguments, proc.returncode, expect))


def run_demo(workdir):
    """Reproduce both crash exit points and the 16 MiB recovery."""
    failures = []

    def step(arguments, expect=0):
        try:
            run_step(arguments, expect)
        except AssertionError as err:
            failures.append(str(err))

    for mode in ('before_finish', 'after_finish'):
        db = os.path.join(workdir, 'demo-{}.fs'.format(mode))
        reqno = 'R-{}'.format(mode)
        log('=== scenario: crash {} ==='.format(mode.replace('_', ' ')))
        step(['setup', db])
        step(['crash', db, reqno, mode], expect=CRASH_EXIT_CODE)
        step(['check', db, reqno])
        step(['retry', db, reqno])
        step(['count', db, reqno])
        step(['next-txn', db])

    db = os.path.join(workdir, 'demo-16m.fs')
    reqno = 'R-16m'
    log('=== scenario: 16 MiB database recovery ===')
    step(['setup', db])
    step(['fill', db, str(DEFAULT_SIZE)])
    step(['crash', db, reqno, 'before_finish'], expect=CRASH_EXIT_CODE)
    step(['check', db, reqno])
    step(['retry', db, reqno])
    step(['count', db, reqno])
    step(['next-txn', db])

    if failures:
        print('DEMO FAIL')
        for failure in failures:
            print('  ' + failure)
        return 1
    print('DEMO PASS')
    return 0


def main(argv=None):
    logging.basicConfig(
        level=logging.WARNING,
        format='[zodb] %(levelname)s %(name)s: %(message)s')
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv.pop(0)
    if command == 'demo':
        workdir = argv[0] if argv else tempfile.mkdtemp(
            prefix='zodb-crash-demo-')
        os.makedirs(workdir, exist_ok=True)
        log('DEMO workdir={}'.format(workdir))
        return run_demo(workdir)
    db = argv.pop(0)
    if command == 'setup':
        do_setup(db, int(argv[0]) if argv else 3)
        return 0
    if command == 'fill':
        do_fill(db, int(argv[0]))
        return 0
    if command == 'crash':
        do_crash(db, argv[0], argv[1])
        return 0  # unreachable: do_crash ends in os._exit
    if command == 'check':
        return do_check(db, argv[0])
    if command == 'retry':
        return do_retry(db, argv[0])
    if command == 'count':
        return do_count(db, argv[0])
    if command == 'next-txn':
        return do_next_txn(db)
    raise SystemExit('unknown command: {!r}'.format(command))


if __name__ == '__main__':
    sys.exit(main())
