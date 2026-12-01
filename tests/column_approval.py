"""
Column approval: an optional, provenance-based gate on projected columns.

The business layer is allowed to read some source columns and re-labels them
with aliases. Approval is therefore decided by the field a projected column
actually reads, not by the name it is selected under. These tests execute the
generated SQL against in-memory databases and inspect the rows the caller
receives, along with which columns a rejected query was allowed to reach.
"""
from peewee import *

from .base import BaseTestCase


class User(Model):
    id = AutoField()
    name = CharField()
    email = CharField()
    ssn = CharField()

    class Meta:
        database = SqliteDatabase(':memory:')
        table_name = 'approval_users'


class Tweet(Model):
    id = AutoField()
    user = ForeignKeyField(User, backref='tweets')
    body = CharField()
    secret = CharField()

    class Meta:
        database = User._meta.database
        table_name = 'approval_tweets'


MODELS = [User, Tweet]


class ColumnApprovalTestCase(BaseTestCase):
    def setUp(self):
        self.database = SqliteDatabase(':memory:')
        self.database.connect()
        self._orig = {}
        for model in MODELS:
            self._orig[model] = model._meta.database
            model._meta.set_database(self.database)
        self.database.create_tables(MODELS)
        super(ColumnApprovalTestCase, self).setUp()

    def tearDown(self):
        super(ColumnApprovalTestCase, self).tearDown()
        for model, db in self._orig.items():
            model._meta.set_database(db)
        self.database.close()

    def seed(self):
        for i in range(3):
            user = User.create(name='user-%d' % i,
                               email='u%d@example.com' % i,
                               ssn='ssn-%d' % i)
            Tweet.create(user=user, body='body-%d' % i, secret='secret-%d' % i)

    def query_count(self):
        return len(getattr(self, '_qh', None).queries if self._qh else [])

    # -- generation / rejection ------------------------------------------

    def test_join_only_approved_columns(self):
        self.seed()
        query = (Tweet
                 .select(Tweet.id, Tweet.body.alias('text'),
                         User.name.alias('author'))
                 .join(User, on=(Tweet.user == User.id))
                 .order_by(Tweet.id)
                 .approve_columns(Tweet.id, Tweet.body, User.name))
        rows = list(query.dicts())
        self.assertEqual(rows, [
            {'id': 1, 'text': 'body-0', 'author': 'user-0'},
            {'id': 2, 'text': 'body-1', 'author': 'user-1'},
            {'id': 3, 'text': 'body-2', 'author': 'user-2'},
        ])
        # The caller never sees the physical names, only the aliases.
        self.assertEqual(list(rows[0]), ['id', 'text', 'author'])
    def test_unapproved_source_column_rejected(self):
        query = (Tweet.select(Tweet.secret.alias('value'))
                 .approve_columns(Tweet.body))
        with self.assertRaises(ColumnNotApproved) as ctx:
            query.sql()
        self.assertEqual(ctx.exception.column_name, 'secret')
        self.assertTrue(ctx.exception.source is Tweet)

    def test_alias_does_not_launder_unapproved_column(self):
        # A caller selecting a sensitive column under an innocuous name must
        # still be rejected -- approval looks at the source field.
        query = (Tweet.select(Tweet.secret.alias('public_value'))
                 .approve_columns(Tweet.body, Tweet.id))
        with self.assertRaises(ColumnNotApproved):
            query.sql()

    def test_join_unapproved_other_side(self):
        query = (Tweet
                 .select(Tweet.body, User.ssn.alias('x'))
                 .join(User, on=(Tweet.user == User.id))
                 .approve_columns(Tweet.body, User.name))
        with self.assertRaises(ColumnNotApproved) as ctx:
            query.sql()
        self.assertTrue(ctx.exception.source is User)

    def test_rejected_query_never_executes(self):
        self.seed()
        self.reset_sql_history()
        query = (Tweet.select(Tweet.secret.alias('x'))
                 .approve_columns(Tweet.body))
        with self.assertRaises(ColumnNotApproved):
            query.execute()
        # No query was logged -- rejection happened before reaching the DB.
        self.assertEqual(len(self._qh.queries), 0)

    # -- subquery ---------------------------------------------------------

    def test_subquery_approved_columns(self):
        self.seed()
        subq = (User
                .select(User.id.alias('uid'), User.name.alias('author'))
                .where(User.email.endswith('@example.com')))
        query = (Tweet
                 .select(Tweet.body.alias('text'), subq.c.author)
                 .join(subq, on=(Tweet.user == subq.c.uid))
                 .order_by(Tweet.id)
                 .approve_columns(Tweet.body, User.id, User.name))
        rows = list(query.dicts())
        self.assertEqual(rows, [
            {'text': 'body-0', 'author': 'user-0'},
            {'text': 'body-1', 'author': 'user-1'},
            {'text': 'body-2', 'author': 'user-2'},
        ])
        self.assertEqual(sorted(rows[0]), ['author', 'text'])

    def test_subquery_rejects_hidden_column(self):
        # The outer query only names subq.c.author, but the subquery itself
        # projects User.email -- which was not approved.
        subq = User.select(User.name.alias('author'),
                           User.email.alias('contact'))
        query = (Tweet
                 .select(Tweet.body, subq.c.author)
                 .join(subq, on=(Tweet.user == subq.c.author))
                 .approve_columns(Tweet.body, User.name))
        with self.assertRaises(ColumnNotApproved) as ctx:
            query.sql()
        self.assertEqual(ctx.exception.column_name, 'email')

    def test_subquery_using_table_source(self):
        self.seed()
        subq = (User.select(User.id.alias('uid'), User.name.alias('author'))
                .where(User.name == 'user-1'))
        query = (Tweet
                 .select(Tweet.body.alias('text'), subq.c.author)
                 .join(subq, on=(Tweet.user == subq.c.uid))
                 .approve_columns(Tweet.body, User))
        self.assertEqual(list(query.dicts()),
                         [{'text': 'body-1', 'author': 'user-1'}])

    # -- calculated columns / row wrappers still work ---------------------

    def test_calculated_columns_not_gated(self):
        self.seed()
        query = (Tweet
                 .select(Tweet.body.alias('text'),
                         fn.LENGTH(Tweet.secret).alias('secret_len'),
                         (fn.LENGTH(Tweet.body) + 1).alias('n'))
                 .order_by(Tweet.id)
                 .approve_columns(Tweet.body))
        rows = list(query.dicts())
        self.assertEqual(rows[0], {'text': 'body-0', 'secret_len': '8', 'n': 7})
        self.assertEqual(sorted(rows[0]), ['n', 'secret_len', 'text'])

    def test_row_wrappers_intact(self):
        self.seed()
        base = (Tweet
                .select(Tweet.body.alias('text'), Tweet.id)
                .order_by(Tweet.id)
                .approve_columns(Tweet.body, Tweet.id))
        self.assertEqual(list(base.tuples()),
                         [('body-0', 1), ('body-1', 2), ('body-2', 3)])
        self.assertEqual(list(base.namedtuples())[0], ('body-0', 1))
        self.assertEqual(list(base.objects())[0].text, 'body-0')
        self.assertEqual(list(base.dicts())[0], {'text': 'body-0', 'id': 1})

    # -- policy forms -----------------------------------------------------

    def test_field_and_source_level_approval(self):
        self.seed()
        q_all = (Tweet.select(Tweet.body, Tweet.id)
                 .order_by(Tweet.id).approve_columns(Tweet))
        self.assertEqual([r.id for r in q_all], [1, 2, 3])
        q_fields = (Tweet.select(Tweet.body)
                    .approve_columns(Tweet.body))
        with self.assertRaises(ColumnNotApproved):
            (Tweet.select(Tweet.id)
             .approve_columns(Tweet.body).sql())

    def test_alias_level_approval(self):
        self.seed()
        user = User.alias('u')
        query = (Tweet
                 .select(Tweet.body.alias('text'), user.name.alias('author'))
                 .join(user, on=(Tweet.user == user.id))
                 .approve_columns(Tweet.body, user))
        self.assertEqual(list(query.dicts()),
                         [{'text': 'body-0', 'author': 'user-0'},
                          {'text': 'body-1', 'author': 'user-1'},
                          {'text': 'body-2', 'author': 'user-2'}])

    def test_table_level_approval(self):
        self.seed()
        tu = User._meta.table.alias('tu')
        tt = Tweet._meta.table.alias('tt')
        query = (tt
                 .select(tt.body.alias('text'), tu.name.alias('author'))
                 .join(tu, on=(tt.user_id == tu.id))
                 .approve_columns(tt.body, tu.name))
        self.assertEqual(list(query.dicts()),
                         [{'text': 'body-0', 'author': 'user-0'},
                          {'text': 'body-1', 'author': 'user-1'},
                          {'text': 'body-2', 'author': 'user-2'}])

    def test_star_requires_each_column(self):
        self.seed()
        table = Tweet._meta.table
        query = table.select(table.__star__).approve_columns(table.body)
        with self.assertRaises(ColumnNotApproved):
            query.sql()

    def test_compound_select(self):
        self.seed()
        q1 = Tweet.select(Tweet.body).where(Tweet.id == 1)
        q2 = Tweet.select(Tweet.body).where(Tweet.id == 2)
        compound = (q1 | q2).approve_columns(Tweet.body)
        self.assertEqual([r[0] for r in compound.tuples()],
                         ['body-0', 'body-1'])

    def test_no_approval_by_default(self):
        # Without approve_columns(), nothing is gated.
        self.seed()
        query = Tweet.select(Tweet.secret).order_by(Tweet.id)
        self.assertEqual([r.secret for r in query], ['secret-0', 'secret-1',
                                                     'secret-2'])

    def test_approval_survives_clone(self):
        query = Tweet.select(Tweet.body).approve_columns(Tweet.body)
        clone = query.order_by(Tweet.id)
        self.assertEqual([r.body for r in clone], [])
        # Actually seed then verify.
        self.seed()
        query = (Tweet.select(Tweet.body)
                 .approve_columns(Tweet.body)
                 .order_by(Tweet.id))
        clone = query.limit(1)
        self.assertEqual([r.body for r in clone], ['body-0'])
        with self.assertRaises(ColumnNotApproved):
            clone.select(Tweet.secret).sql()
