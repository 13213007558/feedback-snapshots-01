import datetime
import os
import tempfile

from peewee import *
from playhouse.sqlite_changelog import ChangeLog
from playhouse.sqlite_changelog import NetChange

from .base import ModelTestCase
from .base import TestModel
from .base import requires_models
from .base import skip_unless


database = SqliteDatabase(':memory:', pragmas={'foreign_keys': 1})


class Person(TestModel):
    name = TextField()
    dob = DateField()


class Note(TestModel):
    person = ForeignKeyField(Person, on_delete='CASCADE')
    content = TextField()
    timestamp = TimestampField()
    status = IntegerField(default=0)


class CT1(TestModel):
    f1 = TextField()
    f2 = IntegerField(null=True)
    f3 = FloatField()
    fi = IntegerField()


class CT2(TestModel):
    data = JSONField()  # Diff of json?


changelog = ChangeLog(database)
CL = changelog.model


class TestChangeLog(ModelTestCase):
    database = database
    requires = [Person, Note]

    def setUp(self):
        super(TestChangeLog, self).setUp()
        changelog.install(Person)
        changelog.install(Note, skip_fields=['timestamp'])
        self.last_index = 0

    def assertChanges(self, changes, last_index=None):
        last_index = last_index or self.last_index
        query = (CL
                 .select(CL.action, CL.table, CL.changes)
                 .order_by(CL.id)
                 .offset(last_index))
        accum = list(query.tuples())
        self.last_index += len(accum)
        self.assertEqual(accum, changes)

    def test_changelog(self):
        huey = Person.create(name='huey', dob=datetime.date(2010, 5, 1))
        zaizee = Person.create(name='zaizee', dob=datetime.date(2013, 1, 1))
        self.assertChanges([
            ('INSERT', 'person', {'name': [None, 'huey'],
                                  'dob': [None, '2010-05-01']}),
            ('INSERT', 'person', {'name': [None, 'zaizee'],
                                  'dob': [None, '2013-01-01']})])

        zaizee.dob = datetime.date(2013, 2, 2)
        zaizee.save()
        self.assertChanges([
            ('UPDATE', 'person', {'dob': ['2013-01-01', '2013-02-02']})])

        zaizee.name = 'zaizee-x'
        zaizee.dob = datetime.date(2013, 3, 3)
        zaizee.save()

        huey.save()  # No changes.

        self.assertChanges([
            ('UPDATE', 'person', {'name': ['zaizee', 'zaizee-x'],
                                  'dob': ['2013-02-02', '2013-03-03']}),
            ('UPDATE', 'person', {})])

        zaizee.delete_instance()
        self.assertChanges([
            ('DELETE', 'person', {'name': ['zaizee-x', None],
                                  'dob': ['2013-03-03', None]})])

        nh1 = Note.create(person=huey, content='huey1', status=1)
        nh2 = Note.create(person=huey, content='huey2', status=2)
        self.assertChanges([
            ('INSERT', 'note', {'person_id': [None, huey.id],
                                'content': [None, 'huey1'],
                                'status': [None, 1]}),
            ('INSERT', 'note', {'person_id': [None, huey.id],
                                'content': [None, 'huey2'],
                                'status': [None, 2]})])

        nh1.content = 'huey1-x'
        nh1.status = 0
        nh1.save()

        mickey = Person.create(name='mickey', dob=datetime.date(2009, 8, 1))
        nh2.person = mickey
        nh2.save()

        self.assertChanges([
            ('UPDATE', 'note', {'content': ['huey1', 'huey1-x'],
                                'status': [1, 0]}),
            ('INSERT', 'person', {'name': [None, 'mickey'],
                                  'dob': [None, '2009-08-01']}),
            ('UPDATE', 'note', {'person_id': [huey.id, mickey.id]})])

        mickey.delete_instance()
        self.assertChanges([
            ('DELETE', 'note', {'person_id': [mickey.id, None],
                                'content': ['huey2', None],
                                'status': [2, None]}),
            ('DELETE', 'person', {'name': ['mickey', None],
                                  'dob': ['2009-08-01', None]})])

    @requires_models(CT1)
    def test_changelog_details(self):
        changelog.install(CT1, skip_fields=['fi'], insert=False, delete=False)

        c1 = CT1.create(f1='v1', f2=1, f3=1.5, fi=0)
        self.assertChanges([])

        CT1.update(f1='v1-x', f2=2, f3=2.5, fi=1).execute()
        self.assertChanges([
            ('UPDATE', 'ct1', {
                'f1': ['v1', 'v1-x'],
                'f2': [1, 2],
                'f3': [1.5, 2.5]})])

        c1.f2 = None
        c1.save()  # Overwrites previously-changed fields.
        self.assertChanges([('UPDATE', 'ct1', {
            'f1': ['v1-x', 'v1'],
            'f2': [2, None],
            'f3': [2.5, 1.5]})])

        c1.delete_instance()
        self.assertChanges([])

    @requires_models(CT2)
    def test_changelog_jsonfield(self):
        changelog.install(CT2)

        ca = CT2.create(data={'k1': 'v1'})
        cb = CT2.create(data=['i0', 'i1', 'i2'])
        cc = CT2.create(data='hello')

        self.assertChanges([
            ('INSERT', 'ct2', {'data': [None, {'k1': 'v1'}]}),
            ('INSERT', 'ct2', {'data': [None, ['i0', 'i1', 'i2']]}),
            ('INSERT', 'ct2', {'data': [None, 'hello']})])

        ca.data['k1'] = 'v1-x'
        cb.data.append('i3')
        cc.data = 'world'

        ca.save()
        cb.save()
        cc.save()

        self.assertChanges([
            ('UPDATE', 'ct2', {'data': [{'k1': 'v1'}, {'k1': 'v1-x'}]}),
            ('UPDATE', 'ct2', {'data': [['i0', 'i1', 'i2'],
                                        ['i0', 'i1', 'i2', 'i3']]}),
            ('UPDATE', 'ct2', {'data': ['hello', 'world']})])

        cc.data = 13.37
        cc.save()
        self.assertChanges([('UPDATE', 'ct2', {'data': ['world', 13.37]})])

        ca.delete_instance()
        self.assertChanges([
            ('DELETE', 'ct2', {'data': [{'k1': 'v1-x'}, None]})])


class Ledger(TestModel):
    business_key = TextField(primary_key=True)
    value = TextField(null=True)
    note = TextField(null=True)


def _net(tuples):
    return [NetChange(*t) for t in tuples]


class TestNetChanges(ModelTestCase):
    database = database
    requires = [Ledger]

    def setUp(self):
        super(TestNetChanges, self).setUp()
        changelog.install(Ledger)

    def assertNet(self, expected, receipt=None):
        if receipt is not None:
            net = receipt.net_changes()
        else:
            net = changelog.net_changes()
        self.assertEqual(net, _net(expected))

    def test_insert_then_delete_is_erased(self):
        with changelog.receipt() as receipt:
            Ledger.create(business_key='k-temp', value='v1')
            Ledger.delete().where(Ledger.business_key == 'k-temp').execute()
        self.assertNet([], receipt)
        recon = receipt.reconcile(driver_rowcount=2)
        self.assertEqual(recon.operations, 2)
        self.assertEqual(recon.net_changes, [])
        # No net change survives, yet the driver observed two row writes.
        self.assertEqual(recon.unexplained, 0)
        self.assertEqual(recon.unattributed, 0)

    def test_delete_then_recreate_is_not_an_update(self):
        Ledger.create(business_key='k1', value='original')
        with changelog.receipt() as receipt:
            Ledger.delete().where(Ledger.business_key == 'k1').execute()
            Ledger.insert(business_key='k1', value='rebuilt').execute()
            Ledger.update(value='rebuilt-2').where(
                Ledger.business_key == 'k1').execute()
        self.assertNet([
            ('ledger', 'k1', 'RECREATE',
             {'value': ['original', 'rebuilt-2']}, 3)], receipt)

    def test_ordinary_update_merges_intermediate_values(self):
        Ledger.create(business_key='k1', value='v0')
        with changelog.receipt() as receipt:
            Ledger.update(value='v1').where(
                Ledger.business_key == 'k1').execute()
            Ledger.update(value='v2').where(
                Ledger.business_key == 'k1').execute()
        self.assertNet([('ledger', 'k1', 'UPDATE',
                         {'value': ['v0', 'v2']}, 2)], receipt)

    def test_insert_then_update_is_insert(self):
        with changelog.receipt() as receipt:
            Ledger.create(business_key='k1', value='v1')
            Ledger.update(value='v2').where(
                Ledger.business_key == 'k1').execute()
        self.assertNet([('ledger', 'k1', 'INSERT',
                         {'value': [None, 'v2']}, 2)],
                       receipt)

    def test_delete_is_delete(self):
        Ledger.create(business_key='k1', value='v1')
        with changelog.receipt() as receipt:
            Ledger.delete().where(Ledger.business_key == 'k1').execute()
        self.assertNet([('ledger', 'k1', 'DELETE',
                         {'value': ['v1', None]}, 1)],
                       receipt)

    def test_savepoint_rollback_discards_net_change(self):
        Ledger.create(business_key='k1', value='v0')
        with changelog.receipt() as receipt:
            with self.database.atomic():
                with self.database.atomic() as sp:
                    Ledger.update(value='temp').where(
                        Ledger.business_key == 'k1').execute()
                    sp.rollback()
                Ledger.update(value='final').where(
                    Ledger.business_key == 'k1').execute()
        self.assertNet([('ledger', 'k1', 'UPDATE',
                         {'value': ['v0', 'final']}, 1)], receipt)
        sp_records = receipt.savepoints
        self.assertEqual(len(sp_records), 1)
        self.assertEqual(sp_records[0].disposition, 'rolled_back')
        self.assertEqual(sp_records[0].discarded, 1)
        recon = receipt.reconcile()
        self.assertEqual(recon.operations, 1)
        self.assertEqual(recon.savepoint_discarded, 1)
        # The rolled-back update and its changelog row both remain in
        # total_changes, so the counter cannot be explained by net changes.
        # 1 base write + 1 committed changelog row = 2 explained; the other
        # 2 come from the rolled-back update and its changelog row.
        self.assertEqual(recon.total_changes, 4)
        # A discarded base-table write also wrote a changelog row, so both
        # remain in the cumulative counter.
        self.assertEqual(recon.total_changes - 2 * recon.operations,
                         2 * recon.savepoint_discarded)

    def test_released_savepoint_is_reported(self):
        with changelog.receipt() as receipt:
            with self.database.atomic():
                with self.database.atomic() as sp:
                    Ledger.create(business_key='k1', value='v1')
                    sp.commit()
        self.assertEqual(receipt.savepoints[0].disposition, 'released')
        self.assertEqual(receipt.savepoints[0].operations, 1)
        self.assertNet([('ledger', 'k1', 'INSERT',
                         {'value': [None, 'v1']}, 1)],
                       receipt)

    def test_window_since_is_respected(self):
        Ledger.create(business_key='k1', value='v1')
        cid = changelog.current_id()
        Ledger.update(value='v2').where(
            Ledger.business_key == 'k1').execute()
        Ledger.update(value='v3').where(
            Ledger.business_key == 'k1').execute()

        # An explicit checkpoint merges only rows after it.
        self.assertEqual(changelog.net_changes(since=cid),
                         [NetChange('ledger', 'k1', 'UPDATE',
                                    {'value': ['v1', 'v3']}, 2)])
        # A receipt starts a new window at the latest committed id.
        with changelog.receipt() as receipt:
            Ledger.update(value='v4').where(
                Ledger.business_key == 'k1').execute()
        self.assertEqual(receipt.net_changes(),
                         [NetChange('ledger', 'k1', 'UPDATE',
                                    {'value': ['v3', 'v4']}, 1)])

    def test_update_that_cancels_out_is_omitted(self):
        Ledger.create(business_key='k1', value='v0')
        with changelog.receipt() as receipt:
            Ledger.update(value='v1').where(
                Ledger.business_key == 'k1').execute()
            Ledger.update(value='v0').where(
                Ledger.business_key == 'k1').execute()
        self.assertNet([], receipt)
        self.assertEqual(receipt.reconcile().operations, 2)

    def test_multiple_tables_are_reported_separately(self):
        class Journal(TestModel):
            business_key = TextField(primary_key=True)
            value = TextField(null=True)
            class Meta:
                database = self.database
                legacy_table_names = False

        Journal.create_table()
        changelog.install(Journal)
        with changelog.receipt() as receipt:
            Ledger.insert(business_key='k1', value='v1').execute()
            Journal.insert(business_key='j1', value='v1').execute()
            Journal.update(value='v2').where(
                Journal.business_key == 'j1').execute()
        changes = receipt.net_changes()
        self.assertEqual(
            [(c.table, c.primary_key, c.action) for c in changes],
            [('journal', 'j1', 'INSERT'), ('ledger', 'k1', 'INSERT')])
        # Filtering by table restricts the merge to that table's keys.
        self.assertEqual([c.table for c in receipt.net_changes(table='journal')],
                         ['journal'])


class TestFileDatabase(ModelTestCase):
    """Two independent connections against a temporary file-backed database."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmpdir, 'ledger.db')
        self.writer = SqliteDatabase(self.db_path, pragmas={
            'foreign_keys': 1})
        self.reader = SqliteDatabase(self.db_path, pragmas={
            'foreign_keys': 1})

        class WriterLedger(TestModel):
            business_key = TextField(primary_key=True)
            value = TextField(null=True)
            note = TextField(null=True)
            class Meta:
                database = self.writer
                table_name = 'ledger_file'

        class ReaderLedger(TestModel):
            business_key = TextField(primary_key=True)
            value = TextField(null=True)
            note = TextField(null=True)
            class Meta:
                database = self.reader
                table_name = 'ledger_file'

        self.WriterLedger = WriterLedger
        self.ReaderLedger = ReaderLedger

        self.writer.create_tables([self.WriterLedger])
        self.receipts = ChangeLog(self.writer)
        self.receipts.install(self.WriterLedger)
        self.reader_changelog = ChangeLog(self.reader)
        self.reader.connect()
        self.reader.execute_sql('SELECT 1').fetchone()
        super(TestFileDatabase, self).setUp()

    def tearDown(self):
        try:
            super(TestFileDatabase, self).tearDown()
        finally:
            for db in (self.writer, self.reader):
                try:
                    if not db.is_closed():
                        db.close()
                except Exception:
                    pass
            for suffix in ('', '-wal', '-shm'):
                try:
                    os.unlink(self.db_path + suffix)
                except OSError:
                    pass
            try:
                os.rmdir(self.tmpdir)
            except OSError:
                pass

    def reader_visible(self):
        return [(row.business_key, row.value)
                for row in self.ReaderLedger
                        .select()
                        .order_by(self.ReaderLedger.business_key)]

    def writer_visible(self):
        return [(row.business_key, row.value)
                for row in self.WriterLedger
                        .select()
                        .order_by(self.WriterLedger.business_key)]

    def test_two_connections_commit_boundary(self):
        Ledger = self.WriterLedger

        # Seed a committed row, visible to both connections.
        with self.writer.atomic():
            Ledger.insert(business_key='k1', value='v0').execute()
        self.assertEqual(self.reader_visible(), [('k1', 'v0')])

        driver_rows = 0
        with self.receipts.receipt() as receipt:
            with self.writer.atomic():
                # Batch upsert: updates k1, inserts k2 and k3.
                driver_rows += (Ledger
                                .insert_many([
                                    {'business_key': 'k1', 'value': 'v1'},
                                    {'business_key': 'k2', 'value': 'v2'},
                                    {'business_key': 'k3', 'value': 'v3'}])
                                .on_conflict(
                                    conflict_target=[Ledger.business_key],
                                    update={Ledger.value:
                                            SQL('EXCLUDED.value')})
                                .execute())

                # Inner savepoint: an update that is rolled back.
                with self.writer.atomic() as sp:
                    driver_rows += Ledger.update(value='bad').where(
                        Ledger.business_key == 'k1').execute()
                    sp.rollback()

                # Outer update, with a different value.
                driver_rows += Ledger.update(value='final').where(
                    Ledger.business_key == 'k1').execute()

                # Insert then delete in the same transaction: no net change.
                driver_rows += (Ledger.insert(business_key='k-temp', value='t')
                                .as_rowcount().execute())
                driver_rows += Ledger.delete().where(
                    Ledger.business_key == 'k-temp').execute()

                # Uncommitted data is not visible to the independent reader,
                # nor is uncommitted changelog data.
                self.assertEqual(self.reader_visible(), [('k1', 'v0')])
                self.assertEqual(
                    self.reader_changelog.net_changes(
                        since=receipt.start_id), [])

        # After commit, both connections observe the same state.
        self.assertEqual(
            self.writer_visible(),
            [('k1', 'final'), ('k2', 'v2'), ('k3', 'v3')])
        self.assertEqual(
            self.reader_visible(),
            [('k1', 'final'), ('k2', 'v2'), ('k3', 'v3')])
        expected = _net([
            ('ledger_file', 'k1', 'UPDATE',
             {'value': ['v0', 'final']}, 2),
            ('ledger_file', 'k2', 'INSERT',
             {'value': [None, 'v2']}, 1),
            ('ledger_file', 'k3', 'INSERT',
             {'value': [None, 'v3']}, 1)])
        def as_tuple(n):
            return (n.table, n.primary_key, n.action, n.changes, n.n_ops)
        self.assertEqual(
            [as_tuple(n) for n in
             self.reader_changelog.net_changes(since=receipt.start_id)],
            [as_tuple(n) for n in expected])
        self.assertEqual([as_tuple(n) for n in receipt.net_changes()],
                         [as_tuple(n) for n in expected])

        # Commit-time accounting: 6 base-table row writes were committed
        # (the savepoint's k1 update was rolled back) and 6 changelog rows
        # were committed. The driver saw 7 base writes.
        self.assertEqual(driver_rows, 7)
        self.assertEqual(len(receipt.raw_changes()), 6)
        recon = receipt.reconcile(driver_rowcount=driver_rows)
        self.assertEqual(recon.operations, 6)
        self.assertEqual(recon.unexplained, 1)
        self.assertEqual(recon.savepoint_discarded, 1)
        self.assertEqual(recon.unattributed, 0)
        # 6 base + 6 changelog + 2 rolled-back rows (change + changelog).
        self.assertEqual(recon.total_changes, 14)

        # The savepoint that was rolled back is retained for diagnosis; the
        # synthetic re-begin Peewee issues after it is not a separate scope.
        self.assertEqual([(r.disposition, r.discarded)
                          for r in receipt.savepoints],
                         [('rolled_back', 1)])

    def test_outer_commit_failure_then_retry(self):
        Ledger = self.WriterLedger

        with self.writer.atomic():
            Ledger.insert(business_key='k1', value='v0').execute()

        # A deferred FK lets the transaction run and fail at COMMIT time.
        self.writer.execute_sql(
            'CREATE TABLE "child" ("id" INTEGER PRIMARY KEY, "pid" TEXT '
            'REFERENCES "ledger_file" ("business_key") DEFERRABLE INITIALLY '
            'DEFERRED)')

        with self.receipts.receipt() as receipt:
            with self.assertRaisesCtx(IntegrityError):
                with self.writer.atomic():
                    Ledger.update(value='v1').where(
                        Ledger.business_key == 'k1').execute()
                    self.writer.execute_sql(
                        'INSERT INTO "child" ("pid") VALUES (?)',
                        ('missing',))
                    Ledger.insert(business_key='k-fail', value='x').execute()

            # Failed commit: the transaction is rolled back automatically.
            self.assertFalse(self.writer.in_transaction())

            # Failed commit: the reader sees the pre-transaction state.
            self.assertEqual(self.reader_visible(), [('k1', 'v0')])
            self.assertEqual(
                self.reader_changelog.net_changes(since=receipt.start_id), [])
            # The failed attempt left no committed changelog rows, but its
            # row changes (and changelog rows) remain in total_changes.
            failed = receipt.reconcile()
            self.assertEqual(failed.operations, 0)
            self.assertTrue(failed.total_changes >= 1)

        # After the failed commit the connection is clean; retry succeeds.
        with self.receipts.receipt() as retry:
            with self.writer.atomic():
                Ledger.update(value='v1').where(
                    Ledger.business_key == 'k1').execute()
                Ledger.insert(business_key='k-new', value='n').execute()

        self.assertEqual(self.reader_visible(),
                         [('k-new', 'n'), ('k1', 'v1')])
        self.assertEqual(
            retry.net_changes(),
            _net([
                ('ledger_file', 'k-new', 'INSERT',
                 {'value': [None, 'n']}, 1),
                ('ledger_file', 'k1', 'UPDATE', {'value': ['v0', 'v1']}, 1)]))

        # The retry's net changes match the observable state; the earlier
        # failed attempt contributed only to the cumulative counter.
        self.assertEqual(len(retry.raw_changes()), 2)

    def test_recreate_across_connections(self):
        Ledger = self.WriterLedger
        with self.writer.atomic():
            Ledger.insert(business_key='k1', value='original').execute()
        self.assertEqual(self.reader_visible(), [('k1', 'original')])

        with self.receipts.receipt() as receipt:
            with self.writer.atomic():
                Ledger.delete().where(
                    Ledger.business_key == 'k1').execute()
                Ledger.insert(business_key='k1', value='rebuilt').execute()
        self.assertEqual(self.reader_visible(), [('k1', 'rebuilt')])
        self.assertEqual(
            self.reader_changelog.net_changes(since=receipt.start_id),
            _net([('ledger_file', 'k1', 'RECREATE',
                   {'value': ['original', 'rebuilt']}, 2)]))
