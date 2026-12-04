"""End-to-end regression for class-level security declarations.

The same tiny hierarchy is wired up twice:

- via ZCML in ``class_permissions.zcml``;
- via the programmatic ``protectName`` / ``protectSetAttribute`` API.

Both paths run the identical proxy-level checks, proving that read and
write approvals stay separate all the way from configuration loading to
real calls on security proxies.
"""
import os
import unittest


READ = 'securitydemo.Read'
WRITE = 'securitydemo.Write'
DENIED = 'securitydemo.Denied'

try:
    import zope.configuration  # noqa: F401
    _HAS_ZCML = True
except ImportError:  # pragma: no cover
    _HAS_ZCML = False


class RecordingSecurityPolicy:
    """Grant only listed permission ids and record every decision."""

    def __init__(self, granted):
        self.granted = set(granted)
        self.checked = []

    def checkPermission(self, permission, obj):
        from zope.security.checker import CheckerPublic

        self.checked.append(permission)
        if permission is CheckerPublic:
            return True
        return permission in self.granted


class CheckerRegressionMixin:
    """Shared proxy call checks, independent of how checkers were loaded."""

    granted = (READ,)

    def setUp(self):
        from zope.component.testing import setUp as placelessSetUp
        from zope.security import checker
        from zope.security import management

        placelessSetUp()
        checker._clear()
        self._configure()
        self._old_policy = management.setSecurityPolicy(
            lambda: RecordingSecurityPolicy(self.granted))
        management.newInteraction()
        self.policy = management.getInteraction()

    def tearDown(self):
        from zope.component.testing import tearDown as placelessTearDown
        from zope.security import checker
        from zope.security import management

        management.endInteraction()
        management.setSecurityPolicy(self._old_policy)
        checker._clear()
        placelessTearDown()

    def _configure(self):
        raise NotImplementedError

    # -- helpers --------------------------------------------------------

    def _checkers(self):
        from zope.security.checker import getCheckerForInstancesOf
        from zope.security.tests.securitydemo import ProtectedBase
        from zope.security.tests.securitydemo import ProtectedChild
        from zope.security.tests.securitydemo import SubObject

        return (getCheckerForInstancesOf(ProtectedBase),
                getCheckerForInstancesOf(ProtectedChild),
                getCheckerForInstancesOf(SubObject))

    def _proxy(self, cls):
        from zope.security.checker import ProxyFactory

        return ProxyFactory(cls())

    def _set_granted(self, granted):
        self.policy.granted = set(granted)

    # -- configuration: which condition backs every operation ----------

    def test_each_class_gets_its_own_checker(self):
        # Checkers are keyed by exact class; nothing is inherited through
        # the MRO, so the child must have its own declaration.
        base_checker, child_checker, sub_checker = self._checkers()
        self.assertIsNotNone(base_checker)
        self.assertIsNotNone(child_checker)
        self.assertIsNotNone(sub_checker)
        self.assertIsNot(base_checker, child_checker)

    def test_declared_get_and_set_permissions_differ(self):
        base_checker, child_checker, _sub = self._checkers()

        self.assertEqual(base_checker.permission_id('title'), READ)
        self.assertEqual(base_checker.setattr_permission_id('title'), WRITE)

        self.assertEqual(child_checker.permission_id('title'), READ)
        self.assertEqual(child_checker.setattr_permission_id('title'),
                         DENIED)

    def test_proxy_uses_the_exact_class_checker(self):
        from zope.security.checker import getCheckerForInstancesOf
        from zope.security.proxy import getChecker
        from zope.security.tests.securitydemo import ProtectedChild

        proxy = self._proxy(ProtectedChild)
        self.assertIs(getChecker(proxy),
                      getCheckerForInstancesOf(ProtectedChild))

    def test_proxy_wraps_even_without_running_interaction_checks(self):
        # Building the proxy must not consult the policy at all.
        from zope.security.tests.securitydemo import ProtectedChild

        self._proxy(ProtectedChild)
        self.assertEqual(self.policy.checked, [])

    # -- reading --------------------------------------------------------

    def test_allowed_read_returns_value_and_records_read_permission(self):
        from zope.security.tests.securitydemo import ProtectedChild

        proxy = self._proxy(ProtectedChild)
        self.assertEqual(proxy.title, 'initial')
        self.assertEqual(self.policy.checked, [READ])

    def test_denied_read_raises_and_leaves_real_object_untouched(self):
        from zope.security.interfaces import Unauthorized
        from zope.security.proxy import getObject
        from zope.security.tests.securitydemo import ProtectedChild

        self._set_granted(())
        proxy = self._proxy(ProtectedChild)
        with self.assertRaises(Unauthorized):
            getattr(proxy, 'title')
        self.assertEqual(getObject(proxy).title, 'initial')

    # -- writing --------------------------------------------------------

    def test_denied_write_raises_and_does_not_mutate_real_object(self):
        from zope.security.interfaces import Unauthorized
        from zope.security.proxy import getObject
        from zope.security.tests.securitydemo import ProtectedChild

        proxy = self._proxy(ProtectedChild)
        with self.assertRaises(Unauthorized):
            proxy.title = 'changed'
        self.assertEqual(getObject(proxy).title, 'initial')
        self.assertIn(DENIED, self.policy.checked)

    def test_granting_write_permission_mutates_only_real_object(self):
        from zope.security.proxy import getObject
        from zope.security.tests.securitydemo import ProtectedChild

        self._set_granted((DENIED,))
        proxy = self._proxy(ProtectedChild)
        target = getObject(proxy)
        proxy.title = 'changed'
        self.assertEqual(target.title, 'changed')
        self.assertEqual(getObject(proxy).title, 'changed')
        self.assertEqual(self.policy.checked, [DENIED])

    def test_read_approval_does_not_grant_write(self):
        # Regression for "read the config and treat read/write as one
        # permission". The read permission alone must never satisfy a
        # write check on the child.
        from zope.security.checker import canAccess
        from zope.security.checker import canWrite
        from zope.security.interfaces import Unauthorized
        from zope.security.tests.securitydemo import ProtectedChild

        self._set_granted((READ,))
        self.assertTrue(canAccess(ProtectedChild(), 'title'))
        self.assertFalse(canWrite(ProtectedChild(), 'title'))
        proxy = self._proxy(ProtectedChild)
        with self.assertRaises(Unauthorized):
            proxy.title = 'changed'

    def test_write_approval_does_not_grant_read(self):
        # The converse: holding the write id must not make the read pass.
        from zope.security.checker import canAccess
        from zope.security.checker import canWrite
        from zope.security.interfaces import Unauthorized
        from zope.security.tests.securitydemo import ProtectedChild

        self._set_granted((DENIED,))
        self.assertFalse(canAccess(ProtectedChild(), 'title'))
        self.assertTrue(canWrite(ProtectedChild(), 'title'))
        with self.assertRaises(Unauthorized):
            getattr(self._proxy(ProtectedChild), 'title')

    def test_parent_uses_its_own_write_permission(self):
        # Same attribute name, different class, different write condition:
        # the parent accepts WRITE where the child demands DENIED.
        from zope.security.proxy import getObject
        from zope.security.tests.securitydemo import ProtectedBase

        proxy = self._proxy(ProtectedBase)
        self._set_granted((WRITE,))
        proxy.title = 'parent-changed'
        self.assertEqual(getObject(proxy).title, 'parent-changed')
        self.assertEqual(self.policy.checked, [WRITE])

    def test_parent_read_without_permission_is_unauthorized(self):
        from zope.security.interfaces import Unauthorized
        from zope.security.tests.securitydemo import ProtectedBase

        self._set_granted(())
        with self.assertRaises(Unauthorized):
            getattr(self._proxy(ProtectedBase), 'title')

    # -- indirect access to a child object ------------------------------

    def test_traversal_returns_proxy_with_child_own_checker(self):
        from zope.security.checker import getCheckerForInstancesOf
        from zope.security.proxy import Proxy
        from zope.security.proxy import getChecker
        from zope.security.tests.securitydemo import ProtectedChild
        from zope.security.tests.securitydemo import SubObject

        proxy = self._proxy(ProtectedChild)
        child = proxy.child
        self.assertIsInstance(child, Proxy)
        self.assertIs(getChecker(child),
                      getCheckerForInstancesOf(SubObject))
        self.assertEqual(self.policy.checked, [READ])

    def test_guarded_call_on_traversed_child_object(self):
        from zope.security.tests.securitydemo import ProtectedChild

        child = self._proxy(ProtectedChild).child
        self.assertEqual(child.who(), 'sub-object')
        self.assertEqual(self.policy.checked, [READ, READ])

    def test_traversal_denied_blocks_reaching_child_object(self):
        from zope.security.interfaces import Unauthorized
        from zope.security.tests.securitydemo import ProtectedChild

        self._set_granted(())
        with self.assertRaises(Unauthorized):
            getattr(self._proxy(ProtectedChild), 'child')

    # -- ordinary surrounding methods -----------------------------------

    def test_public_method_needs_no_policy_decision(self):
        from zope.security.tests.securitydemo import ProtectedChild

        proxy = self._proxy(ProtectedChild)
        self.assertEqual(proxy.local(), 'local')
        self.assertEqual(self.policy.checked, [])

    def test_parent_method_still_works_on_parent_proxy(self):
        from zope.security.tests.securitydemo import ProtectedBase

        proxy = self._proxy(ProtectedBase)
        self.assertEqual(proxy.ping(), 'pong')
        self.assertEqual(self.policy.checked, [READ])

    def test_undeclared_inherited_name_is_forbidden_on_child(self):
        # The child checker never copied the parent's ``ping`` entry, so
        # exact-class lookup forbids it even though the method exists.
        from zope.security.interfaces import ForbiddenAttribute
        from zope.security.tests.securitydemo import ProtectedChild

        with self.assertRaises(ForbiddenAttribute):
            self._proxy(ProtectedChild).ping()
        self.assertEqual(self.policy.checked, [])


@unittest.skipUnless(_HAS_ZCML, 'zope.configuration is not installed')
class ZCMLCheckerTests(CheckerRegressionMixin, unittest.TestCase):
    """Drive the hierarchy through the real ZCML loading machinery."""

    def _configure(self):
        from zope.configuration.xmlconfig import XMLConfig
        from zope.configuration.xmlconfig import xmlconfig

        import zope.security

        XMLConfig('meta.zcml', zope.security)()
        here = os.path.dirname(__file__)
        xmlconfig(os.path.join(here, 'securitydemo',
                               'class_permissions.zcml'))


class ProgrammaticCheckerTests(CheckerRegressionMixin, unittest.TestCase):
    """Drive the same hierarchy through protectName/protectSetAttribute."""

    def _configure(self):
        from zope.security.interfaces import PUBLIC_PERMISSION_NAME
        from zope.security.protectclass import protectName
        from zope.security.protectclass import protectSetAttribute
        from zope.security.tests.securitydemo import ProtectedBase
        from zope.security.tests.securitydemo import ProtectedChild
        from zope.security.tests.securitydemo import SubObject

        protectName(ProtectedBase, 'title', READ)
        protectName(ProtectedBase, 'child', READ)
        protectName(ProtectedBase, 'ping', READ)
        protectSetAttribute(ProtectedBase, 'title', WRITE)

        protectName(ProtectedChild, 'title', READ)
        protectName(ProtectedChild, 'child', READ)
        protectName(ProtectedChild, 'local', PUBLIC_PERMISSION_NAME)
        protectSetAttribute(ProtectedChild, 'title', DENIED)

        protectName(SubObject, 'who', READ)


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromName(__name__)
