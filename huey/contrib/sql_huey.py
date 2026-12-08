from functools import partial
import operator
import time
import uuid

from peewee import *
from playhouse.db_url import connect as db_url_connect

from huey.api import Huey
from huey.constants import EmptyData
from huey.exceptions import ConfigurationError
from huey.storage import BaseStorage
from huey.storage import DEFAULT_RESERVATION
from huey.storage import Claim
from huey.storage import owner_is_alive
from huey.storage import process_owner


class BytesBlobField(BlobField):
    def python_value(self, value):
        return value if isinstance(value, bytes) else bytes(value)


class SqlStorage(BaseStorage):
    def __init__(self, name='huey', database=None, create_tables=True,
                 **kwargs):
        super(SqlStorage, self).__init__(name)

        if database is None:
            raise ConfigurationError('Use of SqlStorage requires a '
                                     'database= argument, which should be a '
                                     'peewee database or a connection string.')

        if isinstance(database, Database):
            self.database = database
        else:
            # Treat database argument as a URL connection string.
            self.database = db_url_connect(database)

        # Use BEGIN IMMEDIATE w/ SQLite.
        if isinstance(self.database, SqliteDatabase):
            self.atomic = partial(self.database.atomic, 'IMMEDIATE')
        else:
            self.atomic = self.database.atomic

        self.KV, self.Schedule, self.Task, self.Counter, self.Claim = (
            self.create_models())
        if create_tables:
            self.create_tables()

        # Check for FOR UPDATE SKIP LOCKED support.
        if isinstance(self.database, PostgresqlDatabase):
            self.for_update = 'FOR UPDATE SKIP LOCKED'
        elif isinstance(self.database, MySQLDatabase):
            self.for_update = 'FOR UPDATE SKIP LOCKED'  # Assume support.
            # Try to determine if we're using MariaDB or MySQL.
            version, = self.database.execute_sql('select version()').fetchone()
            if 'mariadb' in str(version).lower():
                # MariaDB added support in 10.6.0.
                if self.database.server_version < (10, 6):
                    self.for_update = 'FOR UPDATE'
            elif self.database.server_version < (8, 0, 1):
                # MySQL added support in 8.0.1.
                self.for_update = 'FOR UPDATE'
        else:
            self.for_update = None

    def create_models(self):
        class Base(Model):
            class Meta:
                database = self.database

        class KV(Base):
            queue = CharField()
            key = CharField()
            value = BytesBlobField()
            class Meta:
                primary_key = CompositeKey('queue', 'key')

        class Schedule(Base):
            queue = CharField()
            data = BytesBlobField()
            timestamp = TimestampField(resolution=1000)
            class Meta:
                indexes = ((('queue', 'timestamp'), False),)

        class Task(Base):
            queue = CharField()
            data = BytesBlobField()
            priority = FloatField(default=0.0)

        Task.add_index(Task.priority.desc(), Task.id)

        class Counter(Base):
            queue = CharField()
            key = CharField()
            value = IntegerField()
            class Meta:
                primary_key = CompositeKey('queue', 'key')

        class Claim(Base):
            queue = CharField()
            key = CharField()
            token = CharField()
            claim_time = DoubleField()
            expires = DoubleField()
            owner = CharField(null=True)
            class Meta:
                table_name = 'kv_claim'
                primary_key = CompositeKey('queue', 'key')

        return (KV, Schedule, Task, Counter, Claim)

    def create_tables(self):
        with self.database:
            self.database.create_tables([self.KV, self.Schedule, self.Task,
                                         self.Counter, self.Claim])

    def initialize_schema(self):
        # Shared entrypoint for the create_huey_tables management command.
        self.create_tables()

    def drop_tables(self):
        with self.database:
            self.database.drop_tables([self.KV, self.Schedule, self.Task,
                                       self.Counter, self.Claim])

    def close(self):
        closed = self.database.close()
        # A pool keeps the conn idle, and forked workers would share it.
        if hasattr(self.database, 'close_idle'):
            self.database.close_idle()
        return closed

    def tasks(self, *columns):
        return self.Task.select(*columns).where(self.Task.queue == self.name)

    def schedule(self, *columns):
        return (self.Schedule.select(*columns)
                .where(self.Schedule.queue == self.name))

    def kv(self, *columns):
        return self.KV.select(*columns).where(self.KV.queue == self.name)

    def check_conn(self):
        if not self.database.is_connection_usable():
            self.database.close()
            self.database.connect()

    def enqueue(self, data, priority=None):
        self.check_conn()
        self.Task.create(queue=self.name, data=data, priority=priority or 0)

    def dequeue(self):
        self.check_conn()
        query = (self.tasks(self.Task.id, self.Task.data)
                 .order_by(self.Task.priority.desc(), self.Task.id)
                 .limit(1))
        if self.for_update:
            query = query.for_update(self.for_update)

        with self.atomic():
            try:
                task = query.get()
            except self.Task.DoesNotExist:
                return

            nrows = self.Task.delete().where(self.Task.id == task.id).execute()
            if nrows == 1:
                return task.data

    def queue_size(self):
        return self.tasks().count()

    def enqueued_items(self, limit=None):
        query = self.tasks(self.Task.data).order_by(self.Task.priority.desc(),
                                                    self.Task.id)
        if limit is not None:
            query = query.limit(limit)
        return list(map(operator.itemgetter(0), query.tuples()))

    def flush_queue(self):
        self.Task.delete().where(self.Task.queue == self.name).execute()

    def add_to_schedule(self, data, timestamp):
        self.check_conn()
        self.Schedule.create(queue=self.name, data=data, timestamp=timestamp)

    def read_schedule(self, timestamp):
        self.check_conn()
        query = (self.schedule(self.Schedule.id, self.Schedule.data)
                 .where(self.Schedule.timestamp <= timestamp)
                 .order_by(self.Schedule.timestamp, self.Schedule.id)
                 .tuples())
        if self.for_update:
            query = query.for_update(self.for_update)

        with self.atomic():
            results = list(query)
            if not results:
                return []

            id_list, data = zip(*results)
            for chunk in chunked(id_list, 500):
                (self.Schedule
                 .delete()
                 .where(self.Schedule.id.in_(chunk))
                 .execute())

            return list(data)

    def schedule_size(self):
        return self.schedule().count()

    def scheduled_items(self, limit=None):
        tasks = (self.schedule(self.Schedule.data)
                 .order_by(self.Schedule.timestamp)
                 .tuples())
        if limit:
            tasks = tasks.limit(limit)
        return list(map(operator.itemgetter(0), tasks))

    def flush_schedule(self):
        (self.Schedule
         .delete()
         .where(self.Schedule.queue == self.name)
         .execute())

    def put_data(self, key, value, is_result=False):
        self.check_conn()
        with self.atomic():
            if isinstance(self.database, PostgresqlDatabase):
                (self.KV
                 .insert(queue=self.name, key=key, value=value)
                 .on_conflict(conflict_target=[self.KV.queue, self.KV.key],
                              preserve=[self.KV.value])
                 .execute())
            else:
                (self.KV
                 .replace(queue=self.name, key=key, value=value)
                 .execute())

            # A fresh value supersedes any pending claim for the old one.
            (self.Claim
             .delete()
             .where((self.Claim.queue == self.name) &
                    (self.Claim.key == key))
             .execute())

    def peek_data(self, key):
        self.check_conn()
        try:
            kv = self.kv(self.KV.value).where(self.KV.key == key).get()
        except self.KV.DoesNotExist:
            return EmptyData
        else:
            return kv.value

    def peek_many(self, keys):
        self.check_conn()
        return dict(self.kv(self.KV.key, self.KV.value)
                    .where(self.KV.key.in_(keys)).tuples())

    def pop_data(self, key):
        self.check_conn()
        query = self.kv().where(self.KV.key == key)
        if self.for_update:
            query = query.for_update(self.for_update)

        with self.atomic():
            try:
                kv = query.get()
            except self.KV.DoesNotExist:
                return EmptyData
            else:
                dq = self.KV.delete().where(
                    (self.KV.queue == self.name) &
                    (self.KV.key == key))
                if dq.execute() == 1:
                    (self.Claim
                     .delete()
                     .where((self.Claim.queue == self.name) &
                            (self.Claim.key == key))
                     .execute())
                    return kv.value
                return EmptyData

    def consume_data(self, key):
        self.check_conn()
        query = self.kv().where(self.KV.key == key)
        if self.for_update:
            query = query.for_update(self.for_update)

        with self.atomic():
            claim = (self.Claim
                     .select()
                     .where((self.Claim.queue == self.name) &
                            (self.Claim.key == key))
                     .first())
            if (claim is not None and claim.expires > time.time() and
                    owner_is_alive(claim.owner)):
                return EmptyData

            try:
                kv = query.get()
            except self.KV.DoesNotExist:
                return EmptyData

            # Fast path: the common one-reader case has no claim row to
            # delete, so it stays on the same two statements as pop_data().
            deleted = (self.KV
                       .delete()
                       .where((self.KV.queue == self.name) &
                              (self.KV.key == key))
                       .execute())
            if deleted != 1:
                return EmptyData
            if claim is not None:
                (self.Claim
                 .delete()
                 .where((self.Claim.queue == self.name) &
                        (self.Claim.key == key) &
                        (self.Claim.token == claim.token))
                 .execute())
            return kv.value

    def peek_claim(self, key):
        self.check_conn()
        try:
            claim = (self.Claim
                     .select()
                     .where((self.Claim.queue == self.name) &
                            (self.Claim.key == key))
                     .get())
        except self.Claim.DoesNotExist:
            return EmptyData
        value = self.peek_data(key)
        if value is EmptyData:
            return EmptyData
        return Claim(key, value, claim.token, claim.claim_time, claim.expires,
                     claim.owner)

    def claim_data(self, key, token=None,
                   reservation=DEFAULT_RESERVATION):
        self.check_conn()
        token = token or uuid.uuid4().hex
        query = self.kv().where(self.KV.key == key)
        if self.for_update:
            query = query.for_update(self.for_update)

        with self.atomic():
            try:
                kv = query.get()
            except self.KV.DoesNotExist:
                return EmptyData

            now = time.time()
            existing = (self.Claim
                        .select()
                        .where((self.Claim.queue == self.name) &
                               (self.Claim.key == key))
                        .first())
            if (existing is not None and existing.expires > now and
                    owner_is_alive(existing.owner)):
                return EmptyData

            owner = process_owner()
            expires = now + reservation
            (self.Claim
             .replace(queue=self.name, key=key, token=token, claim_time=now,
                      expires=expires, owner=owner)
             .execute())
            return Claim(key, kv.value, token, now, expires, owner)

    def confirm_data(self, claim):
        self.check_conn()
        with self.atomic():
            # Consume the claim row first: its rowcount proves we still own
            # this delivery. A stale token must never delete the value.
            claimed = (self.Claim
                       .delete()
                       .where((self.Claim.queue == self.name) &
                              (self.Claim.key == claim.key) &
                              (self.Claim.token == claim.token))
                       .execute())
            if claimed != 1:
                return False

            deleted = (self.KV
                       .delete()
                       .where((self.KV.queue == self.name) &
                              (self.KV.key == claim.key))
                       .execute())
            return deleted == 1

    def release_data(self, claim):
        self.check_conn()
        with self.atomic():
            deleted = (self.Claim
                       .delete()
                       .where((self.Claim.queue == self.name) &
                              (self.Claim.key == claim.key) &
                              (self.Claim.token == claim.token))
                       .execute())
            return deleted == 1

    def has_data_for_key(self, key):
        self.check_conn()
        return self.kv().where(self.KV.key == key).exists()

    def put_if_empty(self, key, value, ttl=None):
        if ttl is not None:
            raise NotImplementedError('ttl is not supported by this storage.')
        self.check_conn()
        try:
            with self.atomic():
                self.KV.insert(queue=self.name, key=key, value=value).execute()
        except IntegrityError:
            return False
        else:
            return True

    def incr(self, key, amount=1):
        self.check_conn()
        with self.atomic():
            if isinstance(self.database, MySQLDatabase):
                self._incr_mysql(key, amount)
            else:
                self._incr(key, amount)

            return self.Counter.get(
                (self.Counter.queue == self.name) &
                (self.Counter.key == key)).value

    def _incr_mysql(self, key, amount=1):
        (self.Counter
         .insert(queue=self.name, key=key, value=amount)
         .on_conflict(update={self.Counter.value: self.Counter.value + amount})
         .execute())

    def _incr(self, key, amount=1):
        (self.Counter
         .insert(queue=self.name, key=key, value=amount)
         .on_conflict(
             conflict_target=(self.Counter.queue, self.Counter.key),
             update={self.Counter.value: self.Counter.value + amount})
         .execute())

    def delete_counter(self, key):
        self.check_conn()
        with self.atomic():
            self.Counter.delete().where(
                (self.Counter.queue == self.name) &
                (self.Counter.key == key)).execute()

    def result_store_size(self):
        return self.kv().count()

    def result_items(self):
        query = self.kv(self.KV.key, self.KV.value).tuples()
        return dict((k, v) for k, v in query.iterator())

    def flush_results(self):
        self.KV.delete().where(self.KV.queue == self.name).execute()
        self.Claim.delete().where(self.Claim.queue == self.name).execute()

    def flush_counters(self):
        self.Counter.delete().where(self.Counter.queue == self.name).execute()


SqlHuey = partial(Huey, storage_class=SqlStorage)
