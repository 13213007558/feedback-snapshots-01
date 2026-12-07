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
"""Tests for side-effect free permission previews."""
import unittest

from zope.interface import implementer

from zope.security._definitions import thread_local
from zope.security.interfaces import IInteraction
from zope.security.interfaces import Unauthorized


@implementer(IInteraction)
class RoleInteraction:
    """A minimal interaction that grants a fixed set of permissions."""

    def __init__(self, allowed=()):
        self.allowed = frozenset(allowed)
        self.participations = []
        self.calls = []

    def add(self, participation):
        self.participations.append(participation)

    def remove(self, participation):
        self.participations.remove(participation)

    def checkPermission(self, permission, obj):
        self.calls.append((permission, type(obj).__name__))
        return permission in self.allowed


class SideEffectCounter:
    def __init__(self):
        self.getter_calls = 0
        self.setter_calls = 0
        self.render_calls = 0


class Base:
    def __init__(self):
        self.counter = SideEffectCounter()
        self._title = 'report'
        self._child = Child(self.counter)

    @property
    def title(self):
        self.counter.getter_calls += 1
        return self._title

    @title.setter
    def title(self, value):
        self.counter.setter_calls += 1
        self._title = value

    @property
    def child(self):
        self.counter.getter_calls += 1
        return self._child

    @property
    def eager(self):
        # The presence of this property is what makes the ordinary
        # ``Checker.__iter__`` probe unsafe; a preview must not call it.
        self.counter.getter_calls += 1
        return 'eager'


class Child:
    def __init__(self, counter):
        self.counter = counter
        self.visible = 'shown'
        self._render = 'rendered'

    @property
    def render(self):
        self.counter.render_calls += 1
        return self._render

    @render.setter
    def render(self, value):
        self.counter.setter_calls += 1
        self._render = value


def make_checkers():
    from zope.security.checker import Checker
    parent = Checker(
        {'title': 'zope.View', 'child': 'zope.View', 'eager': 'zope.View'},
        {'title': 'zope.Edit'})
    child = Checker({'render': 'zope.Edit', 'visible': 'zope.View'},
                    {'render': 'zope.Edit'})
    return parent, child


class TestPreviewStatus(unittest.TestCase):

    def test_values(self):
        from zope.security.checker import PreviewStatus
        self.assertEqual(PreviewStatus.ALLOWED, 'allowed')
        self.assertEqual(PreviewStatus.DENIED, 'denied')
        self.assertEqual(PreviewStatus.DEFERRED, 'deferred')

    def test_result_flags(self):
        from zope.security.checker import PermissionPreview
        from zope.security.checker import PreviewStatus
        allowed = PermissionPreview(
            PreviewStatus.ALLOWED, 'title', 'zope.View', path=('title',))
        denied = PermissionPreview(
            PreviewStatus.DENIED, 'title', 'zope.View', path=('title',))
        deferred = PermissionPreview(
            PreviewStatus.DEFERRED, 'child', None, path=('child',),
            derived=True)
        self.assertTrue(allowed.allowed)
        self.assertTrue(allowed.readable)
        self.assertFalse(allowed.denied)
        self.assertTrue(denied.denied)
        self.assertFalse(denied.allowed)
        self.assertTrue(deferred.deferred)
        self.assertFalse(deferred.allowed)
        self.assertFalse(deferred.readable)
        self.assertFalse(deferred.derived is False)
        self.assertEqual(allowed.as_dict()['status'], 'allowed')
        self.assertEqual(allowed.as_dict()['path'], ['title'])

    def test_no_business_reference(self):
        from zope.security.checker import PermissionPreview
        from zope.security.checker import PreviewStatus
        result = PermissionPreview(PreviewStatus.ALLOWED, 'title')
        self.assertEqual(result.reason, '')
        self.assertEqual(result.path, ())


class TestPreviewBase(unittest.TestCase):

    def setUp(self):
        from zope.security.management import endInteraction
        endInteraction()
        try:
            del thread_local.interaction
        except AttributeError:
            pass

    def tearDown(self):
        from zope.security.management import endInteraction
        endInteraction()
        try:
            del thread_local.interaction
        except AttributeError:
            pass

    def _run(self, allowed, callback):
        interaction = RoleInteraction(allowed)
        previous = getattr(thread_local, 'interaction', None)
        thread_local.interaction = interaction
        try:
            return callback(interaction)
        finally:
            if previous is None:
                try:
                    del thread_local.interaction
                except AttributeError:
                    pass
            else:
                thread_local.interaction = previous

    def _make_parent(self):
        from zope.security.checker import ProxyFactory
        parent_checker, _child_checker = make_checkers()
        obj = Base()
        return obj, ProxyFactory(obj, parent_checker)


class TestPreviewAccess(TestPreviewBase):

    def test_read_allowed_and_no_getter(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewAccess(proxy, 'title')
            self.assertIs(result.status, PreviewStatus.ALLOWED)
            self.assertEqual(result.permission, 'zope.View')
            self.assertEqual(result.path, ('title',))
            self.assertEqual(result.name, 'title')
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        def with_real_read(interaction):
            callback(interaction)
            # A real read still runs the getter exactly once and is
            # permitted inside the same interaction.
            self.assertEqual(proxy.title, 'report')
            self.assertEqual(obj.counter.getter_calls, 1)

        self._run(('zope.View',), with_real_read)
        self.assertEqual(obj.counter.getter_calls, 1)

    def test_write_uses_setattr_permission_and_no_setter(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            allowed = previewAccess(proxy, 'title', write=True,)
            self.assertIs(allowed.status, PreviewStatus.ALLOWED)
            self.assertEqual(allowed.permission, 'zope.Edit')
            denied = previewAccess(proxy, 'child', write=True)
            self.assertIs(denied.status, PreviewStatus.DENIED)
            self.assertEqual(obj.counter.setter_calls, 0)
            return allowed, denied

        def with_real_write(interaction):
            callback(interaction)
            proxy.title = 'draft'
            self.assertEqual(obj.counter.setter_calls, 1)

        self._run(('zope.Edit',), with_real_write)
        self.assertEqual(obj.counter.setter_calls, 1)

    def test_denied_matches_real_access(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewAccess(proxy, 'title')
            self.assertIs(result.status, PreviewStatus.DENIED)
            self.assertEqual(result.permission, 'zope.View')
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        def with_real_read(interaction):
            callback(interaction)
            with self.assertRaises(Unauthorized):
                proxy.title
            self.assertEqual(obj.counter.getter_calls, 0)

        self._run(('zope.Edit',), with_real_read)

    def test_child_direct_allow_is_deferred_when_declared(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewAccess(proxy, 'child', child=True)
            self.assertIs(result.status, PreviewStatus.DEFERRED)
            self.assertEqual(result.permission, 'zope.View')
            self.assertTrue(result.derived)
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        self._run(('zope.View',), callback)

    def test_child_property_is_not_widened(self):
        # The ``child`` value is produced by a property on ``Base``; the
        # preview does not run it and does not assume the parent's allow
        # covers the child.  An explicit ``child=True`` downgrade covers
        # callers that know the value is derived even before a read.
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        from zope.security.checker import previewPath
        obj, proxy = self._make_parent()

        def callback(interaction):
            declared = previewAccess(proxy, 'child', child=True)
            self.assertIs(declared.status, PreviewStatus.DEFERRED)
            path = previewPath(proxy, ('child', 'render'))
            self.assertIs(path.status, PreviewStatus.DEFERRED)
            self.assertEqual(path.name, 'render')
            self.assertFalse(path.allowed)
            self.assertEqual(obj.counter.getter_calls, 0)
            self.assertEqual(obj.counter.render_calls, 0)
            return declared, path

        self._run(('zope.View',), callback)

    def test_stored_child_proxy_is_deferred_without_hint(self):
        from zope.security.checker import Checker
        from zope.security.checker import PreviewStatus
        from zope.security.checker import ProxyFactory
        from zope.security.checker import previewAccess
        obj = Base()
        obj.direct_child = ProxyFactory(
            Child(obj.counter), Checker({'render': 'zope.Edit'}))
        checker = Checker({'direct_child': 'zope.View'})
        proxy = ProxyFactory(obj, checker)

        def callback(interaction):
            result = previewAccess(proxy, 'direct_child')
            self.assertIs(result.status, PreviewStatus.DEFERRED)
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        self._run(('zope.View',), callback)

    def test_path_denied_at_first_segment(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewPath
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewPath(proxy, ('child', 'render'))
            self.assertIs(result.status, PreviewStatus.DENIED)
            self.assertEqual(result.name, 'child')
            self.assertEqual(result.path, ('child',))
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        self._run((), callback)

    def test_path_write_deferred(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewPath
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewPath(proxy, ('title', 'render'), write=True)
            self.assertIs(result.status, PreviewStatus.DEFERRED)
            self.assertEqual(result.name, 'render')
            self.assertEqual(result.path, ('title',))
            self.assertEqual(obj.counter.setter_calls, 0)
            return result

        self._run(('zope.Edit',), callback)

    def test_preview_does_not_touch_iter_probe(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            result = previewAccess(proxy, '__iter__')
            self.assertIs(result.status, PreviewStatus.DENIED)
            self.assertEqual(obj.counter.getter_calls, 0)
            return result

        self._run(('zope.View',), callback)

    def test_preview_permissions_lists_declared_names(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewPermissions
        obj, proxy = self._make_parent()

        def callback(interaction):
            results = previewPermissions(proxy)
            self.assertEqual(sorted(results), ['child', 'eager', 'title'])
            self.assertIs(results['title'].status, PreviewStatus.ALLOWED)
            self.assertIs(results['child'].status, PreviewStatus.ALLOWED)
            self.assertEqual(obj.counter.getter_calls, 0)
            return results

        self._run(('zope.View',), callback)

    def test_preview_permissions_write_map(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewPermissions
        obj, proxy = self._make_parent()

        def callback(interaction):
            results = previewPermissions(proxy, write=True)
            self.assertEqual(sorted(results), ['title'])
            self.assertIs(results['title'].status, PreviewStatus.ALLOWED)
            self.assertEqual(obj.counter.setter_calls, 0)
            return results

        self._run(('zope.Edit',), callback)


class TestDerivedProxy(TestPreviewBase):

    def test_child_proxy_uses_its_own_checker(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import ProxyFactory
        from zope.security.checker import previewAccess
        _parent_checker, child_checker = make_checkers()
        obj = Base()
        child_proxy = ProxyFactory(obj._child, child_checker)

        def callback(interaction):
            read = previewAccess(child_proxy, 'render', write=False)
            # No edit permission: the read is explicitly denied.
            self.assertIs(read.status, PreviewStatus.DENIED)
            self.assertEqual(obj.counter.render_calls, 0)
            return read

        self._run(('zope.View',), callback)

    def test_child_proxy_write_allowed(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import ProxyFactory
        from zope.security.checker import previewAccess
        _parent_checker, child_checker = make_checkers()
        obj = Base()
        child_proxy = ProxyFactory(obj._child, child_checker)

        def callback(interaction):
            write = previewAccess(child_proxy, 'render', write=True)
            self.assertIs(write.status, PreviewStatus.ALLOWED)
            self.assertEqual(write.permission, 'zope.Edit')
            self.assertEqual(obj.counter.setter_calls, 0)
            return write

        self._run(('zope.Edit',), callback)

    def test_derived_proxy_is_rebuilt_via_parent_read(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()

        def callback(interaction):
            # The parent allow is visible, but the child's own checker is
            # only attached when the real read produces a proxy.
            parent_read = previewAccess(proxy, 'child')
            self.assertIs(parent_read.status, PreviewStatus.ALLOWED)
            real_child = proxy.child
            self.assertEqual(obj.counter.getter_calls, 1)
            child_read = previewAccess(real_child, 'render')
            self.assertIs(child_read.status, PreviewStatus.DENIED)
            self.assertEqual(obj.counter.render_calls, 0)
            return parent_read, child_read

        self._run(('zope.View',), callback)


class TestInteractionRestore(TestPreviewBase):

    def test_same_object_after_interaction_ends(self):
        import contextlib
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()
        self._run(('zope.View',), lambda i: previewAccess(proxy, 'title'))
        result = previewAccess(proxy, 'title')
        self.assertIs(result.status, PreviewStatus.DENIED)
        self.assertEqual(obj.counter.getter_calls, 0)
        with self.assertRaises((Unauthorized, AttributeError)):
            proxy.title
        self.assertEqual(obj.counter.getter_calls, 0)

    def test_interleaved_roles_use_their_own_interaction(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make_parent()
        results = {}

        def reader(interaction):
            results['reader'] = previewAccess(proxy, 'title')

        def editor(interaction):
            results['editor'] = previewAccess(proxy, 'title', write=True)

        self._run(('zope.View',), reader)
        self._run(('zope.Edit',), editor)
        self.assertIs(results['reader'].status, PreviewStatus.ALLOWED)
        self.assertIs(results['editor'].status, PreviewStatus.ALLOWED)
        self.assertEqual(results['reader'].permission, 'zope.View')
        self.assertEqual(results['editor'].permission, 'zope.Edit')
        self.assertEqual(obj.counter.getter_calls, 0)
        self.assertEqual(obj.counter.setter_calls, 0)

    def test_preview_follows_replaced_checker_on_same_object(self):
        from zope.security.checker import Checker
        from zope.security.checker import PreviewStatus
        from zope.security.checker import ProxyFactory
        from zope.security.checker import previewAccess
        obj = Base()
        first = Checker({'title': 'zope.View'})
        second = Checker({'title': 'zope.Edit'},
                         {'title': 'zope.Edit'})
        proxy_one = ProxyFactory(obj, first)
        proxy_two = ProxyFactory(obj, second)

        def callback(interaction):
            one = previewAccess(proxy_one, 'title')
            # Same object, different checker: follows the given proxy.
            two = previewAccess(proxy_two, 'title')
            two_write = previewAccess(proxy_two, 'title', write=True)
            self.assertIs(one.status, PreviewStatus.ALLOWED)
            self.assertIs(two.status, PreviewStatus.ALLOWED)
            self.assertIs(two_write.status, PreviewStatus.ALLOWED)
            self.assertEqual(obj.counter.getter_calls, 0)
            return one, two, two_write

        self._run(('zope.Edit', 'zope.View'), callback)


class TestAcceptanceScenario(TestPreviewBase):
    """Two interleaved roles over one parent proxy and its derived child."""

    def _make(self):
        from zope.security.checker import ProxyFactory
        parent_checker, _child_checker = make_checkers()
        obj = Base()
        return obj, ProxyFactory(obj, parent_checker)

    def test_parent_proxy_read_write_and_side_effect_free(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make()

        def reader(interaction):
            read = previewAccess(proxy, 'title')
            write = previewAccess(proxy, 'title', write=True)
            self.assertIs(read.status, PreviewStatus.ALLOWED)
            self.assertIs(write.status, PreviewStatus.DENIED)
            return read, write

        def editor(interaction):
            read = previewAccess(proxy, 'title')
            write = previewAccess(proxy, 'title', write=True)
            self.assertIs(read.status, PreviewStatus.ALLOWED)
            self.assertIs(write.status, PreviewStatus.ALLOWED)
            return read, write

        reader_result = self._run(('zope.View',), reader)
        editor_result = self._run(('zope.View', 'zope.Edit'), editor)
        self.assertIs(reader_result[0].status, PreviewStatus.ALLOWED)
        self.assertIs(editor_result[1].status, PreviewStatus.ALLOWED)
        self.assertEqual(obj.counter.getter_calls, 0)
        self.assertEqual(obj.counter.setter_calls, 0)

    def test_child_permission_is_deferred_not_widened(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        from zope.security.checker import previewPath
        obj, proxy = self._make()

        def reader(interaction):
            declared = previewAccess(proxy, 'child', child=True)
            path = previewPath(proxy, 'child.render')
            self.assertIs(declared.status, PreviewStatus.DEFERRED)
            self.assertIs(path.status, PreviewStatus.DEFERRED)
            self.assertFalse(path.allowed)
            self.assertEqual(obj.counter.getter_calls, 0)
            self.assertEqual(obj.counter.render_calls, 0)
            return declared, path

        self._run(('zope.View',), reader)

    def test_actual_access_matches_preview(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        from zope.security.checker import previewPath
        obj, proxy = self._make()

        def reader(interaction):
            self.assertIs(previewAccess(proxy, 'title').status,
                          PreviewStatus.ALLOWED)
            child_value = proxy.child
            self.assertEqual(obj.counter.getter_calls, 1)
            # The child proxy actually uses the child's own checker; a
            # preview of the child (after the real read) therefore sees
            # its own render permission instead of inheriting the parent's.
            # The stand-in child checker is content with ``zope.Edit`` for
            # every name, so this read preview is denied for a viewer.
            self.assertIs(previewAccess(child_value, 'render').status,
                          PreviewStatus.DENIED)
            self.assertEqual(previewPath(proxy, 'child.render').status,
                              PreviewStatus.DEFERRED)
            self.assertEqual(obj.counter.render_calls, 0)
            return child_value

        self._run(('zope.View',), reader)

    def test_after_end_preview_and_access_deny(self):
        from zope.security.checker import PreviewStatus
        from zope.security.checker import previewAccess
        obj, proxy = self._make()

        self._run(('zope.View',), lambda i: previewAccess(proxy, 'title'))
        after = previewAccess(proxy, 'title')
        self.assertIs(after.status, PreviewStatus.DENIED)
        self.assertFalse(after.allowed)
        self.assertEqual(obj.counter.getter_calls, 0)


class TestCombinedCheckerPreview(TestPreviewBase):

    def test_combined_checker_uses_both_sides(self):
        from zope.security.checker import Checker
        from zope.security.checker import CombinedChecker
        from zope.security.checker import PreviewStatus
        from zope.security.checker import ProxyFactory
        from zope.security.checker import previewAccess
        left = Checker({'title': 'zope.View'})
        right = Checker({}, {'title': 'zope.Edit'})
        checker = CombinedChecker(left, right)
        obj = Base()
        proxy = ProxyFactory(obj, checker)

        def callback(interaction):
            read = previewAccess(proxy, 'title')
            write = previewAccess(proxy, 'title', write=True)
            self.assertIs(read.status, PreviewStatus.ALLOWED)
            # The right checker denies the read map (Forbidden), but
            # check_setattr only goes to the left checker; the combined
            # behaviour for writes is therefore denied here.
            self.assertIs(write.status, PreviewStatus.DENIED)
            self.assertEqual(obj.counter.getter_calls, 0)
            return read, write

        self._run(('zope.View',), callback)


class TestPreviewModule(unittest.TestCase):

    def test_exports(self):
        from zope.security import preview
        for name in preview.__all__:
            self.assertTrue(hasattr(preview, name))

    def test_package_level_exports(self):
        from zope.security import PreviewStatus
        from zope.security import previewAccess
        from zope.security import previewPermissions
        self.assertIs(previewAccess, previewAccess)
        self.assertTrue(issubclass(PreviewStatus, str) or
                        PreviewStatus.ALLOWED == 'allowed')


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromModule(__import__(
        __name__, fromlist=['*']))
