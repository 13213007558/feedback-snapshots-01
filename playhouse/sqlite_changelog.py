import re

from peewee import *
from playhouse.sqlite_ext import JSONField


class BaseChangeLog(Model):
    timestamp = DateTimeField(constraints=[SQL('DEFAULT CURRENT_TIMESTAMP')])
    action = TextField()
    table = TextField()
    primary_key = IntegerField()
    changes = JSONField()


class NetChange(object):
    """A net change for one business key, computed from committed rows.

    Net changes are read from the changelog itself, so a net change only
    becomes visible when the transaction that wrote the changelog rows has
    committed. A reader using a separate connection never sees uncommitted
    or rolled-back operations.

    The net change is computed over a window of committed changelog rows
    (usually one transaction, as captured by a :class:`ChangeReceipt`).
    ``action`` is one of:

    * ``'INSERT'`` - the first recorded action in the window was an insert
      and the key still exists afterwards.
    * ``'UPDATE'`` - the key existed before and after, and only ``changes``
      differs. The old value is the earliest old value in the window and the
      new value is the latest new value; intermediate values are merged away.
    * ``'DELETE'`` - the key was removed in the window and is still absent.
    * ``'RECREATE'`` - the first recorded action was a delete and the key was
      later inserted again. This is kept distinct from ``'UPDATE'`` so a
      caller can tell a delete-then-recreate apart from an ordinary update.

    ``changes`` uses the same ``{column: [old, new]}`` shape as the raw
    changelog. ``n_ops`` is the number of committed raw changelog rows that
    were merged into this net change, so a caller can reconcile the raw
    operation count against the net changes.
    """

    __slots__ = ('table', 'primary_key', 'action', 'changes', 'n_ops')

    def __init__(self, table, primary_key, action, changes, n_ops=0):
        self.table = table
        self.primary_key = primary_key
        self.action = action
        self.changes = changes
        self.n_ops = n_ops

    def __repr__(self):
        return ('NetChange(table=%r, primary_key=%r, action=%r, changes=%r)'
                % (self.table, self.primary_key, self.action, self.changes))

    def _as_tuple(self):
        return (self.table, self.primary_key, self.action, self.changes,
                self.n_ops)

    def __eq__(self, other):
        if not isinstance(other, NetChange):
            return NotImplemented
        return self._as_tuple() == other._as_tuple()

    def __ne__(self, other):
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    def __hash__(self):
        return hash(self._as_tuple())


class SavepointRecord(object):
    """Disposition of one savepoint observed while reading a receipt."""

    __slots__ = ('name', 'disposition', 'operations', 'discarded')

    def __init__(self, name, disposition, operations, discarded):
        self.name = name
        self.disposition = disposition  # 'released' or 'rolled_back'.
        self.operations = operations
        self.discarded = discarded

    def __repr__(self):
        return ('SavepointRecord(name=%r, disposition=%r, operations=%r, '
                'discarded=%r)' % (self.name, self.disposition,
                                   self.operations, self.discarded))

    def _as_tuple(self):
        return (self.name, self.disposition, self.operations, self.discarded)

    def __eq__(self, other):
        if not isinstance(other, SavepointRecord):
            return NotImplemented
        return self._as_tuple() == other._as_tuple()

    def __ne__(self, other):
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    def __hash__(self):
        return hash(self._as_tuple())


class Reconciliation(object):
    """Reconciles committed changelog rows, net changes and driver counts.

    Drivers report work per statement. SQLite's ``total_changes`` counter is
    cumulative and does not decrease when a savepoint is rolled back or a
    commit fails, so it can include operations that are no longer observable.
    ``unexplained`` is the part of the caller-supplied driver row count that
    is not represented by committed changelog rows. ``savepoint_discarded``
    attributes part of it to rolled-back savepoints; ``unattributed`` is what
    remains (for example, rows written by a transaction whose commit failed).
    """

    __slots__ = ('operations', 'net_changes', 'driver_rowcount',
                 'total_changes', 'unexplained', 'savepoint_discarded',
                 'unattributed', 'savepoints')

    def __init__(self, operations, net_changes, driver_rowcount,
                 total_changes, unexplained, savepoint_discarded,
                 unattributed, savepoints):
        self.operations = operations
        self.net_changes = net_changes
        self.driver_rowcount = driver_rowcount
        self.total_changes = total_changes
        self.unexplained = unexplained
        self.savepoint_discarded = savepoint_discarded
        self.unattributed = unattributed
        self.savepoints = savepoints

    def __repr__(self):
        return (
            'Reconciliation(operations=%r, net_changes=%r, '
            'driver_rowcount=%r, total_changes=%r, unexplained=%r, '
            'savepoint_discarded=%r, unattributed=%r)'
            % (self.operations, self.net_changes, self.driver_rowcount,
               self.total_changes, self.unexplained,
               self.savepoint_discarded, self.unattributed))


class ChangeReceipt(object):
    """Bookmark committed changelog positions for later net-change reads.

    Use as a context manager so savepoint statements issued inside are
    observed::

        with changelog.receipt() as receipt:
            with db.atomic():
                ...batch writes...
        changes = receipt.net_changes()

    The receipt keeps the changelog id visible when it began. Reading net
    changes afterwards only considers rows that have committed, so rows
    discarded by a savepoint rollback or a failed outer commit are absent.
    Savepoint disposition (released or rolled back, and how many changelog
    rows were discarded) is recorded in ``savepoints``.
    """

    def __init__(self, changelog, track_savepoints=True):
        self.changelog = changelog
        self.start_id = changelog.current_id()
        self.start_count = changelog.row_count()
        self.start_total_changes = changelog.total_changes()
        self.savepoints = []
        self._track_savepoints = track_savepoints
        # Stack of savepoint bookmarks, innermost last. Each entry is a
        # mutable dict so the high-water mark can follow inserted rows.
        self._stack = []
        self._released = set()
        self._busy = False
        self._hook = None

    def _event(self, event):
        if self._busy or not self._track_savepoints:
            return
        sql = (event.sql or '').strip().rstrip(';').strip()
        match = re.match(
            r'^(SAVEPOINT|RELEASE SAVEPOINT|ROLLBACK TO SAVEPOINT)\s+'
            r'("[^"]+"|\S+)', sql, re.I)
        if match:
            action = match.group(1).upper()
            name = match.group(2).strip('"')
            if action == 'SAVEPOINT':
                self._begin_savepoint(name)
            elif action == 'RELEASE SAVEPOINT':
                self._release_savepoint(name)
            else:
                self._rollback_savepoint(name)
            return
        # Track the changelog id visible after ordinary statements so a
        # later rollback can report how much it discarded. ROLLBACK is
        # executed before the query hook fires, so the id is gone by then.
        if self._stack and re.match(r'^(INSERT|UPDATE|DELETE|REPLACE)\b',
                                    sql, re.I):
            current = self._pending()
            for entry in self._stack:
                if current > entry['high_water']:
                    entry['high_water'] = current

    def _begin_savepoint(self, name):
        # Peewee reuses the savepoint id when it auto-begins a new savepoint
        # after commit/rollback. The synthetic re-begin is not a new scope.
        if name in self._released:
            self._released.discard(name)
            self._stack.append({'name': name, 'start': None,
                                'high_water': self._pending(),
                                'synthetic': True})
        else:
            current = self._pending()
            self._stack.append({'name': name, 'start': current,
                                'high_water': current, 'synthetic': False})

    def _release_savepoint(self, name):
        entry = self._pop(name)
        if entry is None:
            return
        if entry.get('synthetic'):
            return
        start = entry['start'] if entry['start'] is not None else 0
        self.savepoints.append(SavepointRecord(
            name, 'released', max(0, entry['high_water'] - start), 0))

    def _rollback_savepoint(self, name):
        entry = self._pop(name)
        if entry is None:
            return
        start = entry['start'] if entry['start'] is not None else 0
        self.savepoints.append(SavepointRecord(
            name, 'rolled_back', 0, max(0, entry['high_water'] - start)))
        # The next statement against this id is either the automatic
        # re-begin, or a RELEASE of that re-begin.
        self._released.add(name)

    def _pop(self, name):
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index]['name'] == name:
                return self._stack.pop(index)

    def _pending(self):
        # Querying the changelog inside the hook fires the hook again, so
        # guard against re-entry and fold the nested event out.
        self._busy = True
        try:
            return self.changelog.pending_count()
        finally:
            self._busy = False

    def __enter__(self):
        if self._hook is None:
            self._hook = self._event
            self.changelog.db.query_hooks.append(self._hook)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()
        return False

    def stop(self):
        if self._hook is not None:
            try:
                self.changelog.db.query_hooks.remove(self._hook)
            except ValueError:
                pass
            self._hook = None

    def net_changes(self, table=None):
        return self.changelog.net_changes(since=self.start_id, table=table)

    def raw_changes(self, table=None):
        return self.changelog.raw_changes(since=self.start_id, table=table)

    def reconcile(self, driver_rowcount=None, total_changes=None):
        """Account for driver-reported work against committed operations.

        :param driver_rowcount: Sum of row counts returned by the driver for
            the base-table writes in this window (for example, the values
            returned by ``as_rowcount()``). If omitted, only the committed
            changelog rows and savepoints are reported.
        :param total_changes: The writer connection's cumulative
            ``total_changes`` delta over this window. Each tracked change
            normally adds one row change plus one changelog row, so this is
            compared against ``2 * operations``.
        """
        rows = self.changelog.raw_changes(since=self.start_id)
        operations = len(rows)
        net_changes = self.changelog._merge_changes(rows)
        savepoint_discarded = sum(
            record.discarded for record in self.savepoints
            if record.disposition == 'rolled_back')
        unexplained = None
        unattributed = None
        if driver_rowcount is not None:
            unexplained = driver_rowcount - operations
            unattributed = unexplained - savepoint_discarded
        if total_changes is None:
            total_changes = self.changelog.total_changes() - \
                self.start_total_changes
        return Reconciliation(
            operations, net_changes, driver_rowcount, total_changes,
            unexplained, savepoint_discarded, unattributed, self.savepoints)


class ChangeLog(object):
    # Model class that will serve as the base for the changelog. This model
    # will be subclassed and mapped to your application database.
    base_model = BaseChangeLog

    # Template for the triggers that handle updating the changelog table.
    # table: table name
    # action: insert / update / delete
    # new_old: NEW or OLD (OLD is for DELETE)
    # primary_key: table primary key column name
    # column_array: output of build_column_array()
    # change_table: changelog table name
    template = """CREATE TRIGGER IF NOT EXISTS %(table)s_changes_%(action)s
    AFTER %(action)s ON %(table)s
    BEGIN
        INSERT INTO %(change_table)s
            ("action", "table", "primary_key", "changes")
        SELECT
            '%(action)s', '%(table)s', %(new_old)s."%(primary_key)s", "changes"
        FROM (
            SELECT json_group_object(
                col,
                json_array(
                    case when json_valid("oldval") then json("oldval")
                        else "oldval" end,
                    case when json_valid("newval") then json("newval")
                        else "newval" end)
                ) AS "changes"
            FROM (
                SELECT json_extract(value, '$[0]') as "col",
                       json_extract(value, '$[1]') as "oldval",
                       json_extract(value, '$[2]') as "newval"
                FROM json_each(json_array(%(column_array)s))
                WHERE "oldval" IS NOT "newval"
            )
        );
    END;"""

    drop_template = 'DROP TRIGGER IF EXISTS %(table)s_changes_%(action)s'

    _actions = ('INSERT', 'UPDATE', 'DELETE')

    def __init__(self, db, table_name='changelog'):
        self.db = db
        self.table_name = table_name

    def current_id(self):
        """Return the largest committed changelog id, or 0 if empty."""
        ChangeLog = self.model
        value = ChangeLog.select(fn.MAX(ChangeLog.id)).scalar()
        return value if value is not None else 0

    def row_count(self):
        """Return the number of committed changelog rows."""
        return self.model.select().count()

    def pending_count(self):
        """Return the largest changelog id visible to this connection.

        Inside the writer's own transaction this includes uncommitted rows.
        A separate reader connection only sees committed rows.
        """
        return self.current_id()

    def total_changes(self):
        """Return the writer connection's cumulative ``total_changes``.

        This value never decreases: savepoint rollbacks and failed commits do
        not rewind it. Use :meth:`ChangeReceipt.reconcile` to distinguish
        committed work from discarded work.
        """
        return self.db.connection().total_changes

    def raw_changes(self, since=0, table=None):
        """Return committed changelog rows with id greater than ``since``."""
        ChangeLog = self.model
        query = (ChangeLog
                 .select(ChangeLog.id, ChangeLog.action, ChangeLog.table,
                         ChangeLog.primary_key, ChangeLog.changes)
                 .where(ChangeLog.id > since)
                 .order_by(ChangeLog.id))
        if table is not None:
            query = query.where(ChangeLog.table == table)
        return [row for row in query.tuples()]

    def net_changes(self, since=0, table=None):
        """Return net changes per business key, merged by observable state.

        The net change is computed from committed changelog rows only. For
        each ``(table, primary_key)`` the first observable old value and the
        last observable new value are kept, with intermediate values merged
        away. Operations that cancel out (insert followed by delete) are
        omitted. A key that was deleted and re-inserted within the window is
        reported as ``'RECREATE'``; an existing key changed in place is
        ``'UPDATE'``; a key created in the window is ``'INSERT'``; a key
        removed in the window is ``'DELETE'``.
        """
        return self._merge_changes(self.raw_changes(since=since, table=table))

    def _merge_changes(self, rows):
        tables = {}
        for change_id, action, table, primary_key, changes in rows:
            key = (table, primary_key)
            entry = tables.get(key)
            if entry is None:
                entry = tables[key] = {
                    'first_old': {},
                    'last_new': {},
                    'first_action': action,
                    'last_action': action,
                    'n_ops': 0,
                    'actions': []}
            entry['n_ops'] += 1
            entry['last_action'] = action
            entry['actions'].append(action)
            for column, (old, new) in (changes or {}).items():
                if column not in entry['first_old']:
                    entry['first_old'][column] = old
                entry['last_new'][column] = new

        result = []
        for (table, primary_key), entry in sorted(tables.items()):
            actions = entry['actions']
            merged = {}
            for column in set(entry['first_old']) | set(entry['last_new']):
                old = entry['first_old'].get(column)
                new = entry['last_new'].get(column)
                if old != new:
                    merged[column] = [old, new]

            if actions[0] == 'INSERT':
                if actions[-1] == 'DELETE':
                    # Created and removed within the window: no observable
                    # net change, so the key is omitted entirely.
                    continue
                # Created during the window and still present.
                action = 'INSERT'
            elif actions[-1] == 'DELETE':
                # Removed last, regardless of any earlier updates or a
                # delete/re-create cycle: the key is absent at the end.
                action = 'DELETE'
            elif actions[0] == 'DELETE':
                # Removed and re-created: keep the distinction between a
                # rebuild and an ordinary in-place update.
                action = 'RECREATE'
            elif merged:
                # Present before and after, with only an in-place change.
                action = 'UPDATE'
            else:
                # Updates cancelled out (eg changed back to the old value).
                continue
            result.append(NetChange(
                table, primary_key, action, merged, entry['n_ops']))
        return result

    def receipt(self, track_savepoints=True):
        """Return a :class:`ChangeReceipt` bookmarking the current state."""
        return ChangeReceipt(self, track_savepoints=track_savepoints)

    def _build_column_array(self, model, use_old, use_new, skip_fields=None):
        # Builds a list of SQL expressions for each field we are tracking. This
        # is used as the data source for change tracking in our trigger.
        col_array = []
        for field in model._meta.sorted_fields:
            if field.primary_key:
                continue

            if skip_fields is not None and field.name in skip_fields:
                continue

            column = field.column_name
            new = 'NULL' if not use_new else 'NEW."%s"' % column
            old = 'NULL' if not use_old else 'OLD."%s"' % column

            if isinstance(field, JSONField):
                # Ensure that values are cast to JSON so that the serialization
                # is preserved when calculating the old / new.
                if use_old: old = 'json(%s)' % old
                if use_new: new = 'json(%s)' % new

            col_array.append("json_array('%s', %s, %s)" % (column, old, new))

        return ', '.join(col_array)

    def trigger_sql(self, model, action, skip_fields=None):
        assert action in self._actions
        use_old = action != 'INSERT'
        use_new = action != 'DELETE'
        cols = self._build_column_array(model, use_old, use_new, skip_fields)
        return self.template % {
            'table': model._meta.table_name,
            'action': action,
            'new_old': 'NEW' if action != 'DELETE' else 'OLD',
            'primary_key': model._meta.primary_key.column_name,
            'column_array': cols,
            'change_table': self.table_name}

    def drop_trigger_sql(self, model, action):
        assert action in self._actions
        return self.drop_template % {
            'table': model._meta.table_name,
            'action': action}

    @property
    def model(self):
        if not hasattr(self, '_changelog_model'):
            class ChangeLog(self.base_model):
                class Meta:
                    database = self.db
                    table_name = self.table_name
            self._changelog_model = ChangeLog

        return self._changelog_model

    def install(self, model, skip_fields=None, drop=True, insert=True,
                update=True, delete=True, create_table=True):
        ChangeLog = self.model
        if create_table:
            ChangeLog.create_table()

        actions = list(zip((insert, update, delete), self._actions))
        if drop:
            for _, action in actions:
                self.db.execute_sql(self.drop_trigger_sql(model, action))

        for enabled, action in actions:
            if enabled:
                sql = self.trigger_sql(model, action, skip_fields)
                self.db.execute_sql(sql)
