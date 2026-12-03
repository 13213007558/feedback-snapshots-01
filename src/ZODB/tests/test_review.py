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
"""Acceptance tests for :mod:`ZODB.review`.

The scenario is deliberately small and ordinary:

1. Write three normal versions of one persistent mapping in an in-memory
   storage (``value`` 1, 2 and 3).
2. Put the historical boundary strictly between the first and second
   commits, i.e. it selects version 1 while version 2 already exists.
3. After the review has run, commit version 3 and reuse the historical
   reader through the database pool.
4. Compare object values with the real transaction ids in both views and
   show when only the query boundary is known versus when the origin of
   the record is actually proven.
"""

import datetime
import time
import unittest

import persistent.mapping
import transaction
from persistent.TimeStamp import TimeStamp

from ZODB.MappingStorage import DB as open_mapping_db
from ZODB.POSException import ReadOnlyHistoryError
from ZODB.review import BOUNDARY
from ZODB.review import RECORD
from ZODB.review import ReviewSession
from ZODB.review import review
from ZODB.utils import u64


def _mapping_db():
    return open_mapping_db()


class ReviewAcceptanceTests(unittest.TestCase):

    def setUp(self):
        self.db = _mapping_db()
        self.conn = self.db.open()
        self.root = self.conn.root()

    def tearDown(self):
        try:
            self.conn.close()
        finally:
            self.db.close()

    def _write(self, value):
        item = self.root.get('item')
        if item is None:
            item = self.root['item'] = (
                persistent.mapping.PersistentMapping(value=value))
        else:
            item['value'] = value
        transaction.commit()
        return self.db.lastTransaction()

    def _between(self, first, second):
        """A UTC datetime strictly between two transaction ids."""
        lower = TimeStamp(first).timeTime()
        upper = TimeStamp(second).timeTime()
        self.assertLess(lower, upper)
        return datetime.datetime.fromtimestamp(
            (lower + upper) / 2.0, datetime.timezone.utc)

    def _scenario(self):
        self.tid1 = self._write(1)
        self.oid = self.root['item']._p_oid

        time.sleep(0.02)
        self.tid2 = self._write(2)
        self.boundary_at = self._between(self.tid1, self.tid2)
        return self.oid

    def test_boundary_only_evidence_records_the_request(self):
        oid = self._scenario()

        with ReviewSession(self.db, at=self.boundary_at) as session:
            review = session.read(oid)

            self.assertEqual(review.current_value['value'], 2)
            self.assertEqual(review.historical_value['value'], 1)
            # The two views share one oid but real, different versions.
            current = review.current.evidence
            historical = review.historical.evidence

            # Without evidence only the query boundary is known.
            self.assertEqual(historical.provenance, BOUNDARY)
            self.assertTrue(historical.is_boundary_only())
            self.assertIsNone(historical.record_tid)
            self.assertIsNone(historical.object_serial)
            self.assertFalse(historical.proves_origin())

            # The caller's request and the normalized boundary are kept
            # separate, and the boundary is not a record id.
            self.assertNotEqual(historical.requested_boundary,
                                self.tid1)
            self.assertNotEqual(historical.requested_boundary,
                                self.tid2)
            self.assertEqual(historical.requested_boundary,
                             session.boundary)

            # No caller boundary exists for the current view.
            self.assertIsNone(current.requested_boundary)
            self.assertTrue(current.is_boundary_only())
            self.assertIsNone(current.requested)

    def test_evidence_proves_the_record_selected_in_each_view(self):
        oid = self._scenario()

        with ReviewSession(self.db, at=self.boundary_at) as session:
            review = session.read(oid, evidence=True)
            historical = review.historical.evidence
            current = review.current.evidence

            # The real record behind the historical value is version 1,
            # not the boundary and not the newer revision.
            self.assertEqual(historical.provenance, RECORD)
            self.assertEqual(historical.record_tid, self.tid1)
            self.assertEqual(historical.object_serial, self.tid1)
            self.assertEqual(historical.next_tid, self.tid2)
            self.assertTrue(historical.proves_origin(self.tid1))
            self.assertTrue(historical.proves_origin())
            self.assertFalse(historical.proves_origin(self.tid2))
            self.assertTrue(historical.explains_boundary())

            # The current view reports version 2 before version 3 exists.
            self.assertEqual(current.record_tid, self.tid2)
            self.assertEqual(current.object_serial, self.tid2)
            self.assertIsNone(current.next_tid)
            self.assertTrue(current.proves_origin(self.tid2))
            self.assertFalse(current.proves_origin(self.tid1))
            self.assertFalse(current.explains_boundary())

    def test_third_write_and_reader_reuse_keep_views_distinct(self):
        oid = self._scenario()

        with ReviewSession(self.db, at=self.boundary_at) as session:
            before = session.read(oid, evidence=True)
            self.assertEqual(before.current_value['value'], 2)

            # One more current write while the review is open.
            time.sleep(0.02)
            self.tid3 = self._write(3)

            after = session.read(oid, evidence=True)
            historical = after.historical.evidence
            current = after.current.evidence

            # The current view moved on to version 3 ...
            self.assertEqual(after.current_value['value'], 3)
            self.assertEqual(current.record_tid, self.tid3)
            self.assertEqual(current.object_serial, self.tid3)
            self.assertTrue(current.proves_origin(self.tid3))

            # ... while the historical view still shows version 1.
            self.assertEqual(after.historical_value['value'], 1)
            self.assertEqual(historical.record_tid, self.tid1)
            self.assertEqual(historical.object_serial, self.tid1)
            self.assertEqual(historical.next_tid, self.tid2)
            self.assertTrue(historical.proves_origin(self.tid1))
            self.assertTrue(historical.explains_boundary())

            # Return the historical reader to the pool and borrow it
            # again for the same boundary.
            self.assertTrue(session.reuse_reader())
            self.assertTrue(session.reader_reused)

            reused = session.read(oid, evidence=True)
            self.assertEqual(reused.historical_value['value'], 1)
            # The cached historical object still reports version 1 even
            # though the reader object itself was handed back by the db.
            self.assertEqual(reused.historical.evidence.object_serial,
                             self.tid1)
            self.assertTrue(reused.historical.evidence.connection_reused)
            self.assertEqual(
                reused.historical.evidence.record_tid, self.tid1)
            self.assertEqual(reused.historical.evidence.next_tid, self.tid2)
            self.assertTrue(reused.historical.evidence.proves_origin(
                self.tid1))
            self.assertEqual(reused.current_value['value'], 3)

    def test_historical_connection_stays_read_only(self):
        oid = self._scenario()

        with ReviewSession(self.db, at=self.boundary_at) as session:
            historical = session.historical_connection
            self.assertTrue(historical.isReadOnly())

            item = historical.get(oid)
            self.assertEqual(item['value'], 1)
            item['value'] = 99

            with self.assertRaises(ReadOnlyHistoryError):
                session.transaction_manager.commit()
            session.transaction_manager.abort()

            # The failed write did not disturb the stored versions.
            item = historical.get(oid)
            self.assertEqual(item['value'], 1)

        self.assertEqual(self.root['item']['value'], 2)

    def test_evidence_is_json_friendly_and_names_both_requests(self):
        oid = self._scenario()

        with ReviewSession(self.db, at=self.boundary_at) as session:
            review = session.read(oid, evidence=True)
            as_dict = review.historical.evidence.as_dict()

            self.assertEqual(as_dict['oid'], self.oid.hex())
            self.assertEqual(as_dict['view'], 'historical')
            self.assertEqual(as_dict['record_tid'], self.tid1.hex())
            self.assertEqual(as_dict['object_serial'], self.tid1.hex())
            self.assertEqual(as_dict['requested_boundary'],
                             session.boundary.hex())
            self.assertEqual(as_dict['provenance'], RECORD)
            self.assertEqual(as_dict['requested'], {
                'datetime': self.boundary_at.isoformat()})

            current = review.current.evidence.as_dict()
            self.assertIsNone(current['requested'])
            self.assertIsNone(current['requested_boundary'])

    def test_before_boundary_selects_the_older_revision(self):
        oid = self._scenario()

        # ``before=tid2`` means "just before version 2", so the
        # historical value is version 1 with exactly the same record.
        with ReviewSession(self.db, before=self.tid2) as session:
            review = session.read(oid, evidence=True)
            historical = review.historical.evidence
            self.assertEqual(review.historical_value['value'], 1)
            self.assertEqual(historical.record_tid, self.tid1)
            self.assertEqual(historical.object_serial, self.tid1)
            self.assertTrue(historical.proves_origin(self.tid1))

            # The requested value is the caller's tid while the
            # stored boundary is the normalized ``before`` value.
            self.assertEqual(historical.requested, self.tid2)
            self.assertEqual(historical.requested_boundary, session.boundary)
            self.assertGreater(
                u64(historical.requested_boundary), u64(self.tid1))

    def test_convenience_function_reads_both_views(self):
        oid = self._scenario()
        result = review(self.db, oid, at=self.boundary_at, evidence=True)
        self.assertEqual(result.current_value['value'], 2)
        self.assertEqual(result.historical_value['value'], 1)
        self.assertEqual(result.historical.evidence.record_tid, self.tid1)

    def test_database_entry_point(self):
        oid = self._scenario()
        with self.db.review(at=self.boundary_at) as session:
            result = session.read(oid, evidence=True)
        self.assertEqual(result.historical_value['value'], 1)
        self.assertEqual(result.historical.evidence.record_tid, self.tid1)

    def test_review_requires_a_boundary(self):
        with self.assertRaises(ValueError):
            ReviewSession(self.db)
        with self.assertRaises(ValueError):
            review(self.db, b'\x00' * 8)
        with self.assertRaises(ValueError):
            self.db.review()


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromName(__name__)
