##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Hard-exit crash scenarios used by test_concurrent.

Usage: _crash_scenario.py <db-path> <mode> <storage-class>

Modes:
  finish - exit after the merged transaction record was flushed/fsynced
  vote   - exit immediately after tpc_vote wrote the checkpoint record
"""

import os
import sys

import transaction

from ZODB import DB
from ZODB.concurrent import DurableFileStorage
from ZODB.concurrent import MergeableMapping
from ZODB.FileStorage.FileStorage import FileStorage


CRASH_EXIT_CODE = 42

STORAGES = {
    'FileStorage': FileStorage,
    'DurableFileStorage': DurableFileStorage,
}


def main(path, mode, storage_name):
    storage_cls = STORAGES[storage_name]
    storage = storage_cls(path)
    db = DB(storage)
    conn = db.open()
    if not conn.root():
        conn.root()['acc'] = MergeableMapping(total=0)
        transaction.commit()

    if mode == 'vote':
        # The MVCC adapter caches a bound storage.tpc_vote on the instance
        # when the transaction begins, so the hook has to replace that cached
        # attribute rather than the storage method itself.
        base_storage = db._mvcc_storage._storage
        adapter_instance = conn._storage
        real_vote = base_storage.tpc_vote

        def vote_and_die(transaction_obj):
            real_vote(transaction_obj)
            sys.stderr.flush()
            os._exit(CRASH_EXIT_CODE)

        adapter_instance.tpc_vote = vote_and_die
        conn.root()['acc']['total'] += 7
        transaction.commit()
        return

    tm1 = transaction.TransactionManager()
    tm2 = transaction.TransactionManager()
    c1 = db.open(tm1)
    c2 = db.open(tm2)
    a1 = c1.root()['acc']
    a2 = c2.root()['acc']
    _ = (a1['total'], a2['total'])

    a1['total'] += 10
    a1['side'] = 'one'
    tm1.commit()
    c1.close()

    a2['total'] += 5
    a2['other'] = 'two'

    def crash_finish_finish(tid):
        storage._file.flush()
        os.fsync(storage._file.fileno())
        sys.stderr.flush()
        os._exit(CRASH_EXIT_CODE)

    storage._finish_finish = crash_finish_finish
    tm2.commit()


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3])
