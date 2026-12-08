"""Subprocess worker that crashes during the pack file handoff.

Invoked by ``test_crash_recovery.py``.  It builds a small archive, then
forces the process to terminate (``os._exit``) at a chosen point around
the two renames that swap the packed file into place.

Crash points:

* ``before_first_rename`` - exit right as ``data.fs -> data.fs.old``
  would happen (the staged ``.pack`` file survives, data file intact).
* ``between_renames`` - let the first rename complete, then exit before
  ``data.fs.pack -> data.fs`` (data file temporarily missing).
* ``after_second_rename`` - let both renames complete, then exit before
  the storage reopens the new file (new data file in place, ``.old``
  left behind).
"""

import os
import sys
import time

from retention_archive.service import RetentionArchive, tid_to_time
from retention_archive.tests.model import Holder


CRASH_POINTS = (
    'before_first_rename',
    'between_renames',
    'after_second_rename',
)


def build_archive(path):
    archive = RetentionArchive(path, retention_seconds=1800)
    archive.run(lambda root, conn: root.__setitem__('holder', Holder()))

    holder_oid = None
    # Many obsolete revisions that the pack can reclaim.
    for i in range(40):
        archive.run(
            lambda root, conn, i=i: setattr(
                root['holder'].a, 'old_%d' % i, b'x' * 200))

    time.sleep(1.1)  # cross the TID second boundary

    def t1(root, conn):
        root['holder'].a.part_x = 'T1'
        root['holder'].shared.ref = 'T1'

    def t2(root, conn):
        root['holder'].a.part_y = 'T2'
        root['holder'].b.part_z = 'T2'

    tid1 = archive.run(t1)
    tid2 = archive.run(t2)

    conn = archive.open()
    holder_oid = conn.root()['holder'].a._p_oid
    conn.close()

    # Cutoff between the old revisions and the two retained transactions.
    cutoff = tid_to_time(bytes.fromhex(tid1)) - 0.5
    return archive, cutoff, tid1, tid2, holder_oid


def install_crash_hook(crash_point):
    real_rename = os.rename

    def crashing_rename(src, dst):
        is_first_handoff = (str(src).endswith('data.fs')
                            and str(dst).endswith('data.fs.old'))
        is_second_handoff = (str(src).endswith('data.fs.pack')
                             and str(dst).endswith('data.fs'))
        if crash_point == 'before_first_rename' and is_first_handoff:
            sys.stderr.write('CRASH before first rename\n')
            sys.stderr.flush()
            os._exit(7)
        result = real_rename(src, dst)
        if crash_point == 'between_renames' and is_first_handoff:
            sys.stderr.write('CRASH between renames\n')
            sys.stderr.flush()
            os._exit(7)
        if crash_point == 'after_second_rename' and is_second_handoff:
            sys.stderr.write('CRASH after second rename\n')
            sys.stderr.flush()
            os._exit(7)
        return result

    # FileStorage.pack calls the built-in ``os.rename``.  Replacing it in
    # this worker process redirects only the subprocess's rename calls.
    os.rename = crashing_rename


def main():
    crash_point = sys.argv[1]
    path = sys.argv[2]
    if crash_point not in CRASH_POINTS:
        raise SystemExit('unknown crash point %r' % crash_point)

    archive, cutoff, tid1, tid2, holder_oid = build_archive(path)
    with open(path + '.expected', 'w') as fh:
        fh.write('%s\n%s\n%s\n%s\n' % (
            tid1, tid2, holder_oid.hex(), str(cutoff)))

    install_crash_hook(crash_point)
    try:
        archive.db.pack(t=cutoff)
    except SystemExit:
        raise
    finally:
        # Not reached on a crash, but keep the storage tidy otherwise.
        archive.close()


if __name__ == '__main__':
    main()
