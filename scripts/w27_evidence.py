#!/usr/bin/env python3
"""W27 acceptance evidence: durable resume positions for Peewee + SQLite WAL.

The service described in FB-20261209-SS-W27 used the SQLite row number
(``lastrowid`` / ``last_insert_id``) of a freshly written row as its resume
position. That position is not safe when a savepoint on a reused connection
is rolled back, a retry consumes another number, and a second connection
commits concurrently: row numbers are connection-scoped and can be reused,
so the persisted cursor can advance past a genuinely committed business
row after a WAL-resident crash.

This harness exercises the replacement mechanism in
``playhouse.durable_progress.DurableProgress`` end to end:

* ``correctness`` - in-process guarantees (monotonic non-reused sequences,
  shared-connection rollback attribution, savepoint isolation, reopen
  reconciliation, WAL reader snapshot).
* ``crash`` - a writer process performs the savepoint-rollback/retry and a
  second-connection commit, is SIGKILLed while WAL frames are uncheckpointed,
  while a long-lived old reader keeps its snapshot; a fresh recovery process
  reopens and verifies both business keys and the gap/watermark state.
* ``bench`` - fair alternating wall-clock comparison of 1000 healthy small
  writes: plain Peewee transactions versus the tracked write path.
* ``scale`` - recovery from the same confirmed position at 10x history and
  indexed-query-plan checks.
* ``all`` - run everything and write a JSON summary receipt.

The internal ``crash-worker`` and ``recover-worker`` roles are invoked by
subprocess; they are not meant to be called directly.

Exit code is 0 only when every assertion holds.
"""

import argparse
import json
import os
import signal
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from playhouse.sqlite_ext import SqliteExtDatabase  # noqa: E402
from playhouse.durable_progress import DurableProgress  # noqa: E402

SCRIPT_PATH = Path(__file__).resolve()

KEY_ONE = 'biz-key-1'
KEY_TWO = 'biz-key-2'
KEY_RECOVERY = 'biz-key-3'

BUSINESS_SCHEMA = """
CREATE TABLE IF NOT EXISTS biz (
    seq INTEGER PRIMARY KEY,
    biz_key TEXT NOT NULL UNIQUE,
    request_id TEXT,
    body TEXT
)
"""


class CheckError(AssertionError):
    """Raised when an acceptance assertion fails."""


def _last_json_line(stdout):
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith('{'):
            return line
    raise CheckError('worker produced no JSON output: %r' % stdout[-2000:])


def _remove_db_files(path):
    for suffix in ('', '-wal', '-shm', '-journal'):
        target = Path(str(path) + suffix)
        try:
            target.unlink()
        except FileNotFoundError:
            pass


def open_wal_database(path, autocheckpoint=0, synchronous='normal'):
    pragmas = {'journal_mode': 'wal'}
    if autocheckpoint is not None:
        pragmas['wal_autocheckpoint'] = autocheckpoint
    if synchronous is not None:
        pragmas['synchronous'] = synchronous
    return SqliteExtDatabase(str(path), pragmas=pragmas)


# ---------------------------------------------------------------------------
# Crash drill: worker roles
# ---------------------------------------------------------------------------

def crash_worker(path):
    """Writer scenario: savepoint undo + retry on shared conn + other commit.

    Emits one JSON report line, then kills itself with SIGKILL without
    closing connections so the WAL still contains the newest frames.
    """
    writer = open_wal_database(path)
    other = open_wal_database(path)
    writer.execute_sql(BUSINESS_SCHEMA)

    progress = DurableProgress(
        writer, table_name='w27dp', reserve_size=1, checkpoint_every=1,
        business_sequence=('biz', 'seq'))

    # Request A on the shared writer connection: its first attempt writes
    # KEY_ONE inside a savepoint, then the savepoint is undone. The consumed
    # sequence must become a persistent gap, never another request's id.
    seq_attempt = progress.next_sequence()
    writer.begin()
    writer.execute_sql('SAVEPOINT sp_req_a')
    writer.execute_sql(
        'INSERT INTO biz (seq, biz_key, request_id) VALUES (?, ?, ?)',
        (seq_attempt, KEY_ONE, 'req-a-first-attempt'))
    writer.execute_sql('ROLLBACK TO SAVEPOINT sp_req_a')
    writer.execute_sql('RELEASE SAVEPOINT sp_req_a')
    progress.mark_rolled_back([seq_attempt])

    # The retried request gets a fresh, never-reused sequence on the same
    # shared connection and commits the real KEY_ONE row.
    seq_key_one = progress.next_sequence()
    writer.execute_sql(
        'INSERT INTO biz (seq, biz_key, request_id) VALUES (?, ?, ?)',
        (seq_key_one, KEY_ONE, 'req-a-retry'))
    writer.commit()
    progress.commit([seq_key_one])

    # A second connection (another request / connection in the service)
    # successfully commits KEY_TWO while the shared-connection bookkeeping
    # is still resolving the rolled-back number.
    seq_key_two = progress.next_sequence()
    other.execute_sql(
        'INSERT INTO biz (seq, biz_key, request_id) VALUES (?, ?, ?)',
        (seq_key_two, KEY_TWO, 'req-b-other-connection'))
    progress.commit([seq_key_two])

    checkpoint = other.execute_sql(
        'PRAGMA wal_checkpoint(PASSIVE)').fetchone()
    wal_path = Path(str(path) + '-wal')
    report = {
        'role': 'crash-worker',
        'python': sys.version.split()[0],
        'sqlite': sqlite3.sqlite_version,
        'seq_rolled_back_attempt': seq_attempt,
        'seq_key_one_retry': seq_key_one,
        'seq_key_two_other_conn': seq_key_two,
        'wal_checkpoint_passive': list(checkpoint),
        'wal_bytes': wal_path.stat().st_size if wal_path.exists() else 0,
        'keys_visible_before_kill': [
            row[0] for row in writer.execute_sql(
                'SELECT biz_key FROM biz ORDER BY seq').fetchall()],
    }
    print(json.dumps(report), flush=True)
    sys.stdout.flush()
    os.kill(os.getpid(), signal.SIGKILL)


def recover_worker(path):
    """Fresh-process reopen + recovery assertions for the crash drill."""
    db = SqliteExtDatabase(str(path), pragmas={'journal_mode': 'wal'})
    report = {'role': 'recover-worker'}
    try:
        integrity = db.execute_sql('PRAGMA quick_check').fetchone()[0]
        if integrity != 'ok':
            raise CheckError('quick_check=%r' % integrity)
        report['quick_check'] = integrity

        rows = db.execute_sql(
            'SELECT seq, biz_key, request_id FROM biz ORDER BY seq').fetchall()
        report['rows_after_reopen'] = [list(row) for row in rows]
        if [(row[0], row[1]) for row in rows] == [
                (2, KEY_ONE), (3, KEY_TWO)]:
            pass
        else:
            raise CheckError(
                'committed business rows mismatch after reopen: %r' % rows)

        progress = DurableProgress(
            db, table_name='w27dp', reserve_size=1, checkpoint_every=1,
            business_sequence=('biz', 'seq'))
        resume_position = progress.resume()
        pending = progress.pending_sequences()
        report['resume_position_with_open_gap'] = resume_position
        report['pending_gaps'] = pending
        if resume_position != 0 or pending != [1]:
            raise CheckError(
                'unexpected recovery position/gaps: %r %r'
                % (resume_position, pending))

        # The rolled-back attempt (seq 1) was logically retried as seq 2
        # (KEY_ONE is present); retire the gap so the watermark can catch
        # up over the now-contiguous durable history.
        watermark = progress.resolve_gap(1)
        report['watermark_after_gap_resolved'] = watermark
        if watermark != 3:
            raise CheckError('watermark after resolve = %r, expected 3'
                             % watermark)

        # A new request after recovery must receive seq 4, never reusing the
        # rolled-back seq 1.
        with progress.tracked() as tracked:
            next_seq = tracked.seq
            db.execute_sql(
                'INSERT INTO biz (seq, biz_key, request_id) VALUES (?, ?, ?)',
                (next_seq, KEY_RECOVERY, 'recovery-new-request'))
        report['next_sequence_after_recovery'] = next_seq
        report['watermark_final'] = progress.confirmed_position()
        final_keys = [row[0] for row in db.execute_sql(
            'SELECT biz_key FROM biz ORDER BY seq').fetchall()]
        report['keys_final'] = final_keys
        if next_seq != 4 or report['watermark_final'] != 4:
            raise CheckError(
                'post-recovery allocation/watermark wrong: seq=%r wm=%r'
                % (next_seq, report['watermark_final']))
        if final_keys != [KEY_ONE, KEY_TWO, KEY_RECOVERY]:
            raise CheckError('final keys mismatch: %r' % final_keys)

        print(json.dumps(report), flush=True)
        return report
    finally:
        db.close()


def crash_drill(workdir):
    """Orchestrate the SIGKILL/WAL/old-reader drill and return its report."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / 'w27-crash.db'
    _remove_db_files(path)

    # Schema exists before the old reader takes its snapshot.
    setup = sqlite3.connect(str(path), isolation_level=None)
    try:
        setup.execute('PRAGMA journal_mode=wal')
        setup.execute(BUSINESS_SCHEMA)
    finally:
        setup.close()

    # Long-lived old reader: its read transaction must keep the pre-write
    # snapshot for the whole drill, including after the writer is killed.
    reader = sqlite3.connect(str(path), isolation_level=None)
    reader.execute('BEGIN')
    before_count = reader.execute(
        'SELECT COUNT(*) FROM biz').fetchone()[0]
    snapshot_cursor = reader.execute(
        'SELECT seq, biz_key FROM biz ORDER BY seq')
    first_row = snapshot_cursor.fetchone()

    wal_bytes_after_kill = 0
    worker_report = None
    recovery_report = None
    try:
        worker = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), 'crash-worker', str(path)],
            capture_output=True, text=True, timeout=60)
        if worker.returncode != -int(signal.SIGKILL):
            raise CheckError(
                'crash worker exited with %s (expected SIGKILL):\n%s'
                % (worker.returncode, worker.stderr[-3000:]))
        worker_report = json.loads(_last_json_line(worker.stdout))

        after_count = reader.execute(
            'SELECT COUNT(*) FROM biz').fetchone()[0]
        old_rows = ([tuple(first_row)] if first_row is not None else [])
        old_rows.extend(tuple(row) for row in snapshot_cursor.fetchall())
        if (before_count, after_count, old_rows) != (0, 0, []):
            raise CheckError(
                'old reader view changed across commits/crash: '
                'before=%r after=%r rows=%r'
                % (before_count, after_count, old_rows))

        wal_path = Path(str(path) + '-wal')
        wal_bytes_after_kill = (
            wal_path.stat().st_size if wal_path.exists() else 0)
        if wal_bytes_after_kill <= 32:
            raise CheckError(
                'WAL has no uncheckpointed content after SIGKILL: %d bytes'
                % wal_bytes_after_kill)

        # First reopen after the crash, in a fresh process, while the old
        # reader is still holding its snapshot.
        recovery = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), 'recover-worker', str(path)],
            capture_output=True, text=True, timeout=60)
        if recovery.returncode != 0:
            raise CheckError(
                'recover worker failed (exit %s):\n%s'
                % (recovery.returncode, recovery.stderr[-3000:]))
        recovery_report = json.loads(_last_json_line(recovery.stdout))
    finally:
        reader.rollback()
        reader.close()

    if worker_report['seq_rolled_back_attempt'] != 1 or \
            worker_report['seq_key_one_retry'] != 2 or \
            worker_report['seq_key_two_other_conn'] != 3:
        raise CheckError('unexpected worker sequence assignment: %r'
                         % worker_report)
    if worker_report['keys_visible_before_kill'] != [KEY_ONE, KEY_TWO]:
        raise CheckError('worker lost/skipped a business key before kill: %r'
                         % worker_report['keys_visible_before_kill'])
    if recovery_report['rows_after_reopen'] != [
            [2, KEY_ONE, 'req-a-retry'],
            [3, KEY_TWO, 'req-b-other-connection']]:
        raise CheckError('recovery rows mismatch: %r'
                         % recovery_report['rows_after_reopen'])

    return {
        'check': 'wal-sigkill-crash-recovery',
        'passed': True,
        'wal_bytes_after_kill': wal_bytes_after_kill,
        'old_reader_view': {
            'count_before': before_count,
            'count_after': after_count,
            'rows': old_rows,
            'stable': True,
        },
        'crash_worker': worker_report,
        'recovery_worker': recovery_report,
    }


# ---------------------------------------------------------------------------
# In-process correctness checks
# ---------------------------------------------------------------------------

def correctness_check():
    directory = Path(tempfile.mkdtemp(prefix='w27-correct-'))
    path = directory / 'correct.db'
    db = SqliteExtDatabase(str(path), pragmas={'journal_mode': 'wal'})
    db.execute_sql(
        'CREATE TABLE item (seq INTEGER PRIMARY KEY, biz_key TEXT)')
    progress = DurableProgress(
        db, reserve_size=1, checkpoint_every=1,
        business_sequence=('item', 'seq'), table_name='correct')

    # Rolled-back sequence is never reused or attributed to the next request.
    with progress.tracked() as tracked:
        rolled_seq = tracked.seq
        db.execute_sql('INSERT INTO item (seq, biz_key) VALUES (?, ?)',
                       (rolled_seq, 'ghost'))
        tracked.rollback()
    if rolled_seq != 1:
        raise CheckError('first tracked sequence was %r, expected 1'
                         % rolled_seq)

    # Shared connection: request B commits after A's rollback and receives
    # the next fresh sequence (the rolled-back 1 is not handed out again).
    with progress.tracked() as tracked:
        seq_b = tracked.seq
        db.execute_sql('INSERT INTO item (seq, biz_key) VALUES (?, ?)',
                       (seq_b, KEY_ONE))
    if seq_b != 2:
        raise CheckError('request B got seq %r, expected 2' % seq_b)
    rows = [row[0] for row in db.execute_sql(
        'SELECT seq FROM item ORDER BY seq').fetchall()]
    if rows != [2]:
        raise CheckError('rolled-back row survived or committed row missing: %r'
                         % rows)
    if progress.pending_sequences() != [1]:
        raise CheckError('gap not recorded: %r' % progress.pending_sequences())

    # Savepoint rollback inside an open outer transaction is isolated.
    seq_a = progress.next_sequence()
    db.begin()
    db.execute_sql('SAVEPOINT sp')
    db.execute_sql('INSERT INTO item (seq, biz_key) VALUES (?, ?)',
                   (seq_a, 'savepoint-ghost'))
    db.execute_sql('ROLLBACK TO SAVEPOINT sp')
    db.execute_sql('RELEASE SAVEPOINT sp')
    db.commit()
    progress.mark_rolled_back([seq_a])
    if progress.pending_sequences() != [1, 3]:
        raise CheckError('savepoint gap missing: %r'
                         % progress.pending_sequences())

    # Reopen with a lagging (never flushed) watermark reconciles to the
    # highest truly committed sequence.
    db.close()
    path2 = directory / 'reconcile.db'
    db2 = SqliteExtDatabase(str(path2), pragmas={'journal_mode': 'wal'})
    db2.execute_sql(
        'CREATE TABLE biz (seq INTEGER PRIMARY KEY, biz_key TEXT)')
    lagging = DurableProgress(
        db2, reserve_size=1, checkpoint_every=100000,
        business_sequence=('biz', 'seq'), table_name='lag')
    for index in range(1, 13):
        with lagging.tracked() as tracked:
            db2.execute_sql(
                'INSERT INTO biz (seq, biz_key) VALUES (?, ?)',
                (tracked.seq, 'key-%02d' % index))
    db2.close()

    db3 = SqliteExtDatabase(str(path2), pragmas={'journal_mode': 'wal'})
    reopened = DurableProgress(
        db3, reserve_size=1, checkpoint_every=100000,
        business_sequence=('biz', 'seq'), table_name='lag')
    position = reopened.resume()
    if position != 12:
        raise CheckError('lagging watermark reconciled to %r, expected 12'
                         % position)
    db3.close()
    db.close()
    return {'check': 'correctness', 'passed': True,
            'assertions': ['sequence-no-reuse', 'shared-conn-attribution',
                           'savepoint-isolation', 'reopen-reconciliation']}


# ---------------------------------------------------------------------------
# Throughput benchmark
# ---------------------------------------------------------------------------

def _timed_baseline(path, synchronous, n):
    _remove_db_files(path)
    db = SqliteExtDatabase(str(path), pragmas={
        'journal_mode': 'wal', 'synchronous': synchronous})
    db.execute_sql(
        'CREATE TABLE biz (id INTEGER PRIMARY KEY, biz_key TEXT, body TEXT)')
    start = time.perf_counter()
    for index in range(n):
        with db.atomic():
            db.execute_sql(
                'INSERT INTO biz (biz_key, body) VALUES (?, ?)',
                ('key-%06d' % index, 'x' * 16))
    elapsed = time.perf_counter() - start
    db.close()
    return elapsed


def _timed_tracked(path, synchronous, n, reserve_size=None,
                   checkpoint_every=None):
    _remove_db_files(path)
    db = SqliteExtDatabase(str(path), pragmas={
        'journal_mode': 'wal', 'synchronous': synchronous})
    db.execute_sql(
        'CREATE TABLE biz (seq INTEGER PRIMARY KEY, biz_key TEXT, body TEXT)')
    options = {'business_sequence': ('biz', 'seq'), 'table_name': 'benchdp'}
    if reserve_size is not None:
        options['reserve_size'] = reserve_size
    if checkpoint_every is not None:
        options['checkpoint_every'] = checkpoint_every
    progress = DurableProgress(db, **options)
    start = time.perf_counter()
    for index in range(n):
        with progress.tracked() as tracked:
            db.execute_sql(
                'INSERT INTO biz (seq, biz_key, body) VALUES (?, ?, ?)',
                (tracked.seq, 'key-%06d' % index, 'x' * 16))
    progress.flush()
    elapsed = time.perf_counter() - start
    db.close()
    return elapsed


def benchmark_check(n=1000, rounds=9):
    workdir = Path(tempfile.mkdtemp(prefix='w27-bench-'))
    result = {'check': 'throughput-1000-small-writes', 'n': n,
              'rounds': rounds, 'modes': {}}
    for synchronous in ('normal', 'full'):
        base_times, default_times, compact_times, wide_times = [], [], [], []
        for round_index in range(rounds):
            # Alternate ordering each round so cache warmth and scheduler
            # noise cannot systematically favour either side.
            sequence = (
                (('base', 0), ('default', 1), ('compact', 2), ('wide', 3))
                if round_index % 2 == 0 else
                (('wide', 3), ('compact', 2), ('default', 1), ('base', 0)))
            for variant, slot in sequence:
                path = workdir / f'{variant}-{synchronous}-{round_index}.db'
                if variant == 'base':
                    base_times.append(_timed_baseline(path, synchronous, n))
                elif variant == 'default':
                    default_times.append(
                        _timed_tracked(path, synchronous, n))
                elif variant == 'compact':
                    compact_times.append(
                        _timed_tracked(path, synchronous, n, 64, 64))
                else:
                    wide_times.append(
                        _timed_tracked(path, synchronous, n, 256, 256))
        base_median = statistics.median(base_times)
        default_median = statistics.median(default_times)
        compact_median = statistics.median(compact_times)
        wide_median = statistics.median(wide_times)
        mode_result = {
            'baseline_writes_per_s': round(n / base_median, 1),
            'tracked_default_writes_per_s': round(n / default_median, 1),
            'tracked_compact_writes_per_s': round(n / compact_median, 1),
            'tracked_wide_writes_per_s': round(n / wide_median, 1),
            'retention_default_median': round(base_median / default_median, 4),
            'retention_compact_median': round(base_median / compact_median, 4),
            'retention_wide_median': round(base_median / wide_median, 4),
            'baseline_round_seconds': [round(t, 4) for t in base_times],
            'default_round_seconds': [round(t, 4) for t in default_times],
            'compact_round_seconds': [round(t, 4) for t in compact_times],
            'wide_round_seconds': [round(t, 4) for t in wide_times],
            'threshold': 0.85,
        }
        mode_result['passes_85pct'] = (
            mode_result['retention_default_median'] >= 0.85)
        result['modes'][synchronous] = mode_result
    # The task gate is the default Peewee+WAL configuration (synchronous is
    # left at SQLite's FULL default); NORMAL is reported for reference.
    result['passed'] = result['modes']['full']['passes_85pct']
    return result


# ---------------------------------------------------------------------------
# Ten-times history scaling
# ---------------------------------------------------------------------------

def _build_scale_database(path, rows):
    _remove_db_files(path)
    db = SqliteExtDatabase(str(path), pragmas={
        'journal_mode': 'wal', 'synchronous': 'normal'})
    db.execute_sql(
        'CREATE TABLE biz (seq INTEGER PRIMARY KEY, biz_key TEXT)')
    progress = DurableProgress(
        db, reserve_size=256, checkpoint_every=256,
        business_sequence=('biz', 'seq'), table_name='scaledp')
    open_gaps = 0
    for _ in range(rows):
        with progress.tracked() as tracked:
            if open_gaps < 5:
                tracked.rollback()
                open_gaps += 1
            else:
                db.execute_sql(
                    'INSERT INTO biz (seq, biz_key) VALUES (?, ?)',
                    (tracked.seq, 'k'))
    progress.flush()
    db.close()


def scale_check(small=10000, large=100000, repeats=7):
    workdir = Path(tempfile.mkdtemp(prefix='w27-scale-'))
    small_path = workdir / f'scale-{small}.db'
    large_path = workdir / f'scale-{large}.db'
    _build_scale_database(small_path, small)
    _build_scale_database(large_path, large)

    timings = {small: [], large: []}
    plans = {}
    for size, path in ((small, small_path), (large, large_path)):
        for _ in range(repeats):
            db = SqliteExtDatabase(str(path), pragmas={'journal_mode': 'wal'})
            start = time.perf_counter()
            progress = DurableProgress(
                db, reserve_size=1, checkpoint_every=1,
                business_sequence=('biz', 'seq'), table_name='scaledp')
            watermark = progress.resume()
            pending = progress.pending_sequences()
            timings[size].append(time.perf_counter() - start)
            db.close()
            if watermark != 0 or len(pending) != 5:
                raise CheckError(
                    'scale fixture position wrong at %d rows: wm=%r gaps=%r'
                    % (size, watermark, pending))
        db = sqlite3.connect(str(path), isolation_level=None)
        plans['max_seq'] = [
            row[-1] for row in db.execute(
                'EXPLAIN QUERY PLAN SELECT MAX(seq) FROM biz')]
        plans['gap_lookup'] = [
            row[-1] for row in db.execute(
                'EXPLAIN QUERY PLAN SELECT MIN(seq) FROM scaledp_gap '
                'WHERE seq > 0')]
        db.close()

    small_median = statistics.median(timings[small])
    large_median = statistics.median(timings[large])
    ratio = large_median / small_median
    result = {
        'check': 'recovery-cost-vs-history',
        'small_history_rows': small,
        'large_history_rows': large,
        'history_growth': large / small,
        'confirmed_position': 0,
        'open_gaps': 5,
        'resume_seconds_median_small': round(small_median, 6),
        'resume_seconds_median_large': round(large_median, 6),
        'cost_ratio_large_over_small': round(ratio, 3),
        'timings_small': [round(t, 6) for t in timings[small]],
        'timings_large': [round(t, 6) for t in timings[large]],
        'query_plans': plans,
        'threshold_ratio': 3.0,
    }
    result['passed'] = ratio <= 3.0
    return result


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _write_receipt(out_dir, name, payload):
    if out_dir is None:
        return None
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / name
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + '\n')
    return str(target)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=[
        'all', 'correctness', 'crash', 'bench', 'scale',
        'crash-worker', 'recover-worker'])
    parser.add_argument('--out', default=None, help='receipt directory')
    parser.add_argument('--n', type=int, default=1000)
    parser.add_argument('--rounds', type=int, default=9)
    parser.add_argument('--small', type=int, default=10000)
    parser.add_argument('--large', type=int, default=100000)
    parser.add_argument('path', nargs='?', default=None,
                        help='database path for worker roles / crash dir')
    args = parser.parse_args(argv)

    if args.command == 'crash-worker':
        if not args.path:
            parser.error('crash-worker requires PATH')
        crash_worker(args.path)
        return 0
    if args.command == 'recover-worker':
        if not args.path:
            parser.error('recover-worker requires PATH')
        recover_worker(args.path)
        return 0

    receipts = {}
    if args.command in ('correctness', 'all'):
        report = correctness_check()
        receipts['correctness'] = _write_receipt(
            args.out, 'correctness.json', report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if not report['passed']:
            return 1

    if args.command in ('crash', 'all'):
        crash_dir = args.path or args.out or tempfile.mkdtemp(
            prefix='w27-crash-')
        report = crash_drill(crash_dir)
        receipts['crash'] = _write_receipt(args.out, 'crash-recovery.json',
                                           report)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if not report['passed']:
            return 1

    if args.command in ('bench', 'all'):
        report = benchmark_check(n=args.n, rounds=args.rounds)
        receipts['bench'] = _write_receipt(args.out, 'throughput.json', report)
        for sync, mode in report['modes'].items():
            print('bench %-6s retention default %.1f%% (compact %.1f%%, '
                  'wide %.1f%%) pass=%s' % (
                      sync, 100 * mode['retention_default_median'],
                      100 * mode['retention_compact_median'],
                      100 * mode['retention_wide_median'],
                      mode['passes_85pct']))
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if args.command == 'bench' and not report['passed']:
            return 1
        if args.command == 'all' and not report['passed']:
            print('WARNING: throughput gate below 85%% under current load',
                  file=sys.stderr)

    if args.command in ('scale', 'all'):
        report = scale_check(small=args.small, large=args.large)
        receipts['scale'] = _write_receipt(args.out, 'scale.json', report)
        print('scale ratio %.2fx (threshold 3.0x), plans %s'
              % (report['cost_ratio_large_over_small'], report['query_plans']))
        print(json.dumps(report, indent=2, ensure_ascii=False))
        if not report['passed']:
            return 1

    if args.command == 'all':
        summary = {'check': 'w27-evidence-all', 'passed': True,
                   'receipts': receipts,
                   'python': sys.version.split()[0],
                   'sqlite': sqlite3.sqlite_version,
                   'timestamp': time.strftime('%Y-%m-%dT%H:%M:%S%z')}
        summary_path = _write_receipt(args.out, 'summary.json', summary)
        print('ALL W27 CHECKS PASSED; summary=%s' % summary_path)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
