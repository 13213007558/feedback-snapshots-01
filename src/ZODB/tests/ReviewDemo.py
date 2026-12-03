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
"""Reproducible demonstration of :mod:`ZODB.review`.

Run it from the repository root::

    .venv/bin/python src/ZODB/tests/ReviewDemo.py

It writes three ordinary versions of one persistent mapping into an
in-memory ZODB, places the historical boundary between the first two
commits, then writes a third current value while reusing the reader.
"""

import datetime
import json
import time

import persistent.mapping
import transaction
from persistent.TimeStamp import TimeStamp

from ZODB.MappingStorage import DB
from ZODB.review import ReviewSession
from ZODB.utils import u64


def tid_int(tid):
    return u64(tid)


def run():
    db = DB()
    conn = db.open()
    root = conn.root()
    item = root['item'] = persistent.mapping.PersistentMapping(value=1)
    transaction.commit()
    tid1 = db.lastTransaction()
    oid = item._p_oid

    time.sleep(0.02)
    item['value'] = 2
    transaction.commit()
    tid2 = db.lastTransaction()

    lower = TimeStamp(tid1).timeTime()
    upper = TimeStamp(tid2).timeTime()
    boundary_at = datetime.datetime.fromtimestamp(
        (lower + upper) / 2.0, datetime.timezone.utc)

    rows = []
    with ReviewSession(db, at=boundary_at) as session:
        shallow = session.read(oid)
        detailed = session.read(oid, evidence=True)

        for entry in shallow:
            rows.append({
                'view': entry.view,
                'value': entry.value['value'],
                'provenance': entry.evidence.provenance,
                'record_tid': None,
                'object_serial': None,
                'note': ('only the normalized query boundary is known'
                         if entry.evidence.is_boundary_only() else None),
            })
        for entry in detailed:
            evidence = entry.evidence
            rows.append({
                'view': entry.view,
                'value': entry.value['value'],
                'provenance': evidence.provenance,
                'record_tid': tid_int(evidence.record_tid),
                'object_serial': tid_int(evidence.object_serial),
                'next_tid': (None if evidence.next_tid is None
                             else tid_int(evidence.next_tid)),
                'proves_origin': evidence.proves_origin(),
                'explains_boundary': evidence.explains_boundary(),
                'connection_reused': evidence.connection_reused,
            })

        # Third ordinary current version while the review stays open.
        time.sleep(0.02)
        item['value'] = 3
        root['after'] = persistent.mapping.PersistentMapping(value='new')
        transaction.commit()
        tid3 = db.lastTransaction()

        after_write = session.read(oid, evidence=True)
        reused = session.reuse_reader()
        after_reuse = session.read(oid, evidence=True)

    boundary_before = u64(session.boundary)
    result = {
        'tids': {
            'first': tid_int(tid1),
            'second': tid_int(tid2),
            'third': tid_int(tid3),
        },
        'boundary': {
            'requested_at': boundary_at.isoformat(),
            'normalized_before': boundary_before,
            'sits_between': [tid_int(tid1), tid_int(tid2)],
        },
        'rows': rows,
        'after_third_write': {
            'current_value': after_write.current_value['value'],
            'historical_value': after_write.historical_value['value'],
            'current_record': tid_int(
                after_write.current.evidence.record_tid),
            'historical_record': tid_int(
                after_write.historical.evidence.record_tid),
        },
        'reader_reused': reused,
        'after_reader_reuse': {
            'historical_value': after_reuse.historical_value['value'],
            'historical_record': tid_int(
                after_reuse.historical.evidence.record_tid),
            'connection_reused': (
                after_reuse.historical.evidence.connection_reused),
        },
    }
    conn.close()
    db.close()
    return result


def main():
    result = run()
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
