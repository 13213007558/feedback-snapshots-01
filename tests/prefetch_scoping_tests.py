"""
Scoped-prefetch behavior tests.

These tests pin down how a filtered prefetch() drives the actual subqueries and
the data that gets attached back onto parent instances:

* a filter on a prefetched relation must appear in that relation's own query,
  both as an IN-subquery (WHERE strategy) and as a joined key set (JOIN);
* two parents can share the same child row while each parent only sees the
  links that match the requested scope, including through a many-to-many path;
* an instance holding a previously materialized, wider-scope relation cache is
  overwritten by the prefetch population step rather than trusted as-is;
* a relation that is not part of the prefetch stays lazy and is re-queried on
  every access;
* switching to a different scope produces different subqueries and different
  attached data on the freshly fetched parents.
"""
from peewee import *
from peewee import prefetch_add_subquery

from .base import ModelTestCase
from .base import TestModel


SUBQUERY_PREFETCH_TYPES = (PREFETCH_TYPE.WHERE, PREFETCH_TYPE.JOIN)


class Project(TestModel):
    name = TextField()


class Tag(TestModel):
    label = TextField()


class ProjectTag(TestModel):
    project = ForeignKeyField(Project, backref='project_tag_set')
    tag = ForeignKeyField(Tag, backref='project_tag_set')
    purpose = TextField()


class Deliverable(TestModel):
    project = ForeignKeyField(Project, backref='deliverable_set')
    title = TextField()
    status = TextField()


class Milestone(TestModel):
    project = ForeignKeyField(Project, backref='milestone_set')
    name = TextField()


class TestScopedPrefetch(ModelTestCase):
    requires = [Project, Tag, ProjectTag, Deliverable, Milestone]

    def setUp(self):
        super(TestScopedPrefetch, self).setUp()
        self.p1 = Project.create(name='P1')
        self.p2 = Project.create(name='P2')

        self.shared = Tag.create(label='shared')
        self.only_p1 = Tag.create(label='only-p1')

        # The same tag row feeds both parents, but through links that serve
        # different purposes.
        self.link_report = ProjectTag.create(
            project=self.p1, tag=self.shared, purpose='report')
        self.link_export_p2 = ProjectTag.create(
            project=self.p2, tag=self.shared, purpose='export')
        self.link_report_second = ProjectTag.create(
            project=self.p1, tag=self.only_p1, purpose='report')
        self.link_export_p1 = ProjectTag.create(
            project=self.p1, tag=self.only_p1, purpose='export')

        self.d1 = Deliverable.create(
            project=self.p1, title='d1', status='active')
        self.d2 = Deliverable.create(
            project=self.p2, title='d2', status='archived')

        self.m1 = Milestone.create(project=self.p1, name='m1')
        self.m2 = Milestone.create(project=self.p2, name='m2')

    def project_query(self):
        return Project.select().order_by(Project.id)

    def scoped_links(self, purpose):
        return ProjectTag.select().where(ProjectTag.purpose == purpose)

    def test_prefetch_filter_renders_into_relation_subquery(self):
        for pt in SUBQUERY_PREFETCH_TYPES:
            self.reset_sql_history()
            with self.assertQueryCount(4):
                query = prefetch(
                    self.project_query(),
                    self.scoped_links('report'),
                    Tag.select(),
                    Deliverable.select().where(
                        Deliverable.status == 'active'),
                    prefetch_type=pt)
                projects = list(query)

            rendered = [record.msg[0] for record in self.history]
            link_sql = next(sql for sql in rendered
                            if 'FROM "project_tag"' in sql)
            deliverable_sql = next(sql for sql in rendered
                                   if 'FROM "deliverable"' in sql)

            # The relation filter is part of the child query itself, so the
            # database never returns out-of-scope rows for attachment.
            self.assertIn('"purpose" = ?', link_sql)
            self.assertIn('"status" = ?', deliverable_sql)
            if pt == PREFETCH_TYPE.WHERE:
                self.assertIn(' IN (SELECT', link_sql)
                self.assertIn(' IN (SELECT', deliverable_sql)
            else:
                self.assertIn(' INNER JOIN (SELECT DISTINCT', link_sql)
                self.assertIn(' INNER JOIN (SELECT DISTINCT', deliverable_sql)

            params = [record.msg[1] for record in self.history]
            self.assertIn(['report'], params)
            self.assertIn(['active'], params)
            self.assertEqual(len(projects), 2)

    def test_each_parent_only_sees_links_in_scope(self):
        for pt in SUBQUERY_PREFETCH_TYPES:
            projects = list(prefetch(
                self.project_query(),
                self.scoped_links('report'),
                Tag.select(),
                prefetch_type=pt))
            p1, p2 = projects

            report_links = sorted(
                (link.project_id, link.tag_id, link.purpose)
                for link in p1.project_tag_set)
            self.assertEqual(report_links, [
                (self.p1.id, self.shared.id, 'report'),
                (self.p1.id, self.only_p1.id, 'report')])

            # The shared tag is reachable through P1's report link, while P2
            # only holds an export link for it and sees nothing in this scope.
            self.assertEqual(
                sorted(link.tag.label for link in p1.project_tag_set),
                ['only-p1', 'shared'])
            self.assertEqual(list(p2.project_tag_set), [])

            # Empty results are attached as an empty list, not left to the
            # backref descriptor, so re-accessing costs no query.
            self.reset_sql_history()
            p1_links_again = list(p1.project_tag_set)
            self.assertEqual(
                sorted(link.id for link in p1_links_again),
                sorted(link.id for link in p1.project_tag_set))
            self.assertEqual(list(p2.project_tag_set), [])
            self.assertEqual(len(self.history), 0)

    def test_forward_fk_values_and_nested_objects_are_delivered(self):
        projects = list(prefetch(
            self.project_query(),
            self.scoped_links('report'),
            Tag.select()))
        p1 = projects[0]

        for link in p1.project_tag_set:
            # Raw fk value and resolved instance agree, and traversing to the
            # prefetched tag issues no additional query.
            self.assertIsInstance(link.tag, Tag)
            self.assertEqual(link.tag_id, link.tag.id)
        self.reset_sql_history()
        labels = [link.tag.label for link in p1.project_tag_set]
        self.assertEqual(sorted(labels), ['only-p1', 'shared'])
        self.assertEqual(len(self.history), 0)

    def test_unprefetched_relation_stays_lazy_on_every_access(self):
        projects = list(prefetch(
            self.project_query(),
            self.scoped_links('report'),
            Deliverable.select().where(Deliverable.status == 'active')))
        p1, p2 = projects

        # milestone_set is not prefetched: no instance attribute shadows the
        # backref descriptor, and each access builds and runs a fresh query.
        self.assertNotIn('milestone_set', p1.__dict__)
        self.reset_sql_history()
        first = list(p1.milestone_set)
        self.assertEqual(len(self.history), 1)
        self.assertEqual([m.name for m in first], ['m1'])

        self.reset_sql_history()
        second = list(p1.milestone_set)
        self.assertEqual(len(self.history), 1)
        self.assertEqual([m.id for m in second], [self.m1.id])

        # The lazy query ignores the prefetch scope used elsewhere and returns
        # all of the parent's milestones.
        self.reset_sql_history()
        self.assertEqual([m.name for m in p2.milestone_set], ['m2'])
        self.assertEqual(len(self.history), 1)

    def test_prefetch_overwrites_wider_scope_instance_cache(self):
        # A parent instance that already carries a fully materialized relation
        # must still be narrowed by the prefetch population step.
        parent = Project.get_by_id(self.p1.id)
        full_links = list(ProjectTag.select().where(
            ProjectTag.project == parent,
            (ProjectTag.purpose == 'report') |
            (ProjectTag.purpose == 'export')))
        self.assertEqual(
            sorted(link.purpose for link in full_links),
            ['export', 'report', 'report'])
        parent.project_tag_set = full_links
        self.assertEqual(
            sorted(link.purpose for link in parent.project_tag_set),
            ['export', 'report', 'report'])

        fixed = prefetch_add_subquery(
            self.project_query(),
            (self.scoped_links('report'),),
            PREFETCH_TYPE.WHERE)
        prefetch_query = fixed[1]
        id_map = {}
        for instance in prefetch_query.query:
            prefetch_query.store_instance(instance, id_map)
        prefetch_query.populate_instance(parent, id_map)

        # Delivery follows the current scope; the stale wider list is replaced
        # rather than preserved on the instance.
        self.assertEqual(
            sorted(link.purpose for link in parent.project_tag_set),
            ['report', 'report'])
        self.assertNotIn(self.link_export_p1, parent.project_tag_set)

    def test_prior_full_relation_read_does_not_change_delivery(self):
        # Control object: read the complete relation before any prefetch. A
        # plain read returns a query and caches nothing on the instance.
        control = Project.get(Project.name == 'P1')
        full_before = list(control.project_tag_set)
        self.assertEqual(len(full_before), 3)
        self.assertNotIn('project_tag_set', control.__dict__)

        projects = list(prefetch(
            self.project_query(),
            self.scoped_links('report'),
            prefetch_type=PREFETCH_TYPE.WHERE))
        delivered = next(p for p in projects if p.id == control.id)

        # The prefetch runs its own parent query and returns fresh instances,
        # so the earlier read cannot widen what gets delivered.
        self.assertIsNot(delivered, control)
        self.assertEqual(
            sorted(link.purpose for link in delivered.project_tag_set),
            ['report', 'report'])
        self.assertNotIn('project_tag_set', control.__dict__)
        self.assertEqual(len(list(control.project_tag_set)), 3)

    def test_switching_scope_changes_subquery_and_attached_data(self):
        first = list(prefetch(
            self.project_query(),
            self.scoped_links('report'),
            Tag.select(),
            Deliverable.select().where(Deliverable.status == 'active')))
        p1_first, p2_first = first
        self.assertEqual(
            sorted(link.purpose for link in p1_first.project_tag_set),
            ['report', 'report'])
        self.assertEqual(list(p2_first.project_tag_set), [])
        self.assertEqual(
            [d.title for d in p1_first.deliverable_set], ['d1'])
        self.assertEqual(list(p2_first.deliverable_set), [])

        self.reset_sql_history()
        second = list(prefetch(
            self.project_query(),
            self.scoped_links('export'),
            Tag.select(),
            Deliverable.select().where(Deliverable.status == 'archived')))
        params = [tuple(record.msg[1]) for record in self.history]
        self.assertIn(('export',), params)
        self.assertIn(('archived',), params)

        p1_second, p2_second = second
        # Fresh instances, fresh attachment: the report-scope data from the
        # first run does not leak into the export-scope run.
        self.assertIsNot(p1_second, p1_first)
        self.assertEqual(
            [(link.tag_id, link.purpose) for link in p1_second.project_tag_set],
            [(self.only_p1.id, 'export')])
        self.assertEqual(
            [link.tag.label for link in p1_second.project_tag_set],
            ['only-p1'])
        self.assertEqual(
            [(link.tag_id, link.purpose) for link in p2_second.project_tag_set],
            [(self.shared.id, 'export')])
        self.assertEqual(list(p1_second.deliverable_set), [])
        self.assertEqual(
            [d.title for d in p2_second.deliverable_set], ['d2'])
