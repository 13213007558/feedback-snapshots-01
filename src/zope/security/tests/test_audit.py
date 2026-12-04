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
"""
Tests for :mod:`zope.security.audit`.

The tests exercise the whole stack (checker -> interaction -> policy) and
are written to pass with both the pure-Python and the C accelerated
checker/proxy.
"""
import unittest

import zope.interface
from zope.interface.verify import verifyObject

from zope.security import audit
from zope.security._definitions import thread_local
from zope.security.checker import Checker
from zope.security.checker import CheckerPublic
from zope.security.checker import ProxyFactory
from zope.security.interfaces import IInteraction
from zope.security.interfaces import Unauthorized
from zope.security.management import endInteraction
from zope.security.management import newInteraction
from zope.security.management import setSecurityPolicy
from zope.security.proxy import getChecker
from zope.security.proxy import getCheckerPy
from zope.security.proxy import getObjectPy
from zope.security.testing import Participation
from zope.security.testing import Principal


VIEW = 'zope.View'
EDIT = 'zope.Edit'


@zope.interface.implementer(IInteraction)
class RolePolicy:
    """``admin`` may do everything; ``guest`` only holds ``zope.View``."""

    def __init__(self, *participations):
        self.participations = list(participations)
        self.calls = []

    def add(self, participation):
        participation.interaction = self
        self.participations.append(participation)

    def remove(self, participation):
        self.participations.remove(participation)
        participation.interaction = None

    def checkPermission(self, permission, object):
        self.calls.append((permission, type(object).__name__))
        if permission is CheckerPublic:
            return True
        ids = [getattr(p.principal, 'id', None) for p in self.participations]
        if 'admin' in ids:
            return True
        if 'guest' in ids:
            return permission == VIEW
        return False


class Child:

    title = 'child-title'

    def render(self):
        return 'rendered!'

    def __setitem__(self, key, value):
        pass


class Parent:

    def __init__(self, child):
        self.child = child


def _build_model():
    child = Child()
    parent = Parent(child)
    parent.__Security_checker__ = Checker({'child': VIEW})
    child.__Security_checker__ = Checker(
        {'title': VIEW, 'render': EDIT, '__setitem__': EDIT})
    return parent, child


class AuditCase(unittest.TestCase):

    def setUp(self):
        self._previous_policy = setSecurityPolicy(RolePolicy)
        endInteraction()

    def tearDown(self):
        endInteraction()
        setSecurityPolicy(self._previous_policy)
        # Be sure no audit state leaks between tests.
        for attr in ('security_audit_stack', 'security_audit_context'):
            try:
                delattr(thread_local, attr)
            except AttributeError:
                pass

    def _start(self, principal_id):
        newInteraction(Participation(Principal(principal_id)))

    def test_interfaces(self):
        from zope.security.audit import ISecurityAuditSession
        from zope.security.audit import ISecurityCheckRecord
        session = audit.SecurityAuditSession('t')
        self.assertTrue(verifyObject(ISecurityAuditSession, session))
        session.record(VIEW, object(), audit.GETATTR_STAGE, 'x', True)
        self.assertTrue(
            verifyObject(ISecurityCheckRecord, session.records[0]))

    def test_describe_object_keeps_no_reference(self):
        obj = Child()
        description = audit.describeObject(obj)
        self.assertIn('Child', description)
        self.assertIn(hex(id(obj)), description)
        # The record stores only the descriptive string, never the object.
        session = audit.SecurityAuditSession()
        session.record(VIEW, obj, audit.GETATTR_STAGE, 'title', True)
        record = session.records[0]
        stored = [getattr(record, slot) for slot in record.__slots__]
        self.assertNotIn(obj, stored)

    def test_audit_is_opt_in(self):
        self._start('guest')
        parent, _ = _build_model()
        proxy = ProxyFactory(parent)
        # Without an audit session nothing is recorded and the interaction
        # is left completely untouched.
        self.assertIsNone(audit.getAuditSession())
        self.assertNotIsInstance(
            thread_local.interaction, audit.AuditedInteraction)
        self.assertIsNotNone(proxy.child)
        self.assertIsNone(audit.getAuditSession())

    def test_records_real_permission_name_stage_and_verdict(self):
        self._start('admin')
        parent, _ = _build_model()
        with audit.audit('admin') as session:
            root = audit.auditedProxy(ProxyFactory(parent))
            child_proxy = root.child
            child_proxy.title
            child_proxy.render()

        self.assertEqual(session.permissions(), [VIEW, VIEW, EDIT])
        stages = [r.stage for r in session.records]
        self.assertEqual(stages, [audit.GETATTR_STAGE] * 3)
        self.assertEqual([r.name for r in session.records],
                         ['child', 'title', 'render'])
        self.assertTrue(all(r.allowed for r in session.records))
        # Only type descriptions are retained, never the objects.
        self.assertTrue(all(isinstance(r.target, str)
                            for r in session.records))
        self.assertIn('Parent', session.records[0].target)
        self.assertIn('Child', session.records[1].target)

    def test_two_requests_share_credentials_but_differ_on_child(self):
        parent, _ = _build_model()

        def request(principal_id, label):
            self._start(principal_id)
            try:
                with audit.audit(label) as session:
                    root = audit.auditedProxy(ProxyFactory(parent))
                    child_proxy = root.child            # both may read
                    title = child_proxy.title           # both may read
                    try:
                        child_proxy.render()             # EDIT on child
                        render = 'ok'
                    except Unauthorized:
                        render = 'unauthorized'
                    return session, title, render
            finally:
                endInteraction()

        admin_session, admin_title, admin_render = request('admin', 'A')
        guest_session, guest_title, guest_render = request('guest', 'B')

        # Both requests can read the parent attribute and the child title.
        self.assertEqual(admin_title, 'child-title')
        self.assertEqual(guest_title, 'child-title')
        # Only one request can operate on the returned child object.
        self.assertEqual(admin_render, 'ok')
        self.assertEqual(guest_render, 'unauthorized')

        # The shared permission vocabulary appears in both transcripts.
        self.assertIn(EDIT, admin_session.permissions())
        self.assertIn(EDIT, guest_session.permissions())
        # Their verdicts on that identical permission diverge.
        admin_edit = [r for r in admin_session.records
                      if r.permission == EDIT][0]
        guest_edit = [r for r in guest_session.records
                      if r.permission == EDIT][0]
        self.assertTrue(admin_edit.allowed)
        self.assertFalse(guest_edit.allowed)
        self.assertEqual(admin_edit.name, guest_edit.name)
        self.assertEqual(admin_edit.stage, guest_edit.stage)
        # Sessions are independent: nothing leaked across requests.
        self.assertEqual(len(admin_session), 3)
        self.assertEqual(len(guest_session), 3)

    def test_denied_decision_is_still_recorded_then_raised(self):
        self._start('guest')
        parent, _ = _build_model()
        with audit.audit('guest') as session:
            root = audit.auditedProxy(ProxyFactory(parent))
            root.child
            with self.assertRaises(Unauthorized):
                root.child.render()
        denied = session.denied()
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0].permission, EDIT)
        self.assertEqual(denied[0].name, 'render')
        self.assertFalse(denied[0].allowed)

    def test_setattr_records_setattr_stage(self):
        self._start('admin')
        parent, child = _build_model()
        with audit.audit('write') as session:
            root = audit.auditedProxy(ProxyFactory(parent))
            child_proxy = root.child
            child_proxy['key'] = 'value'   # __setitem__ -> check_setattr path
        setitem = [r for r in session.records
                   if r.name == '__setitem__']
        self.assertTrue(setitem)
        self.assertEqual(setitem[0].permission, EDIT)

    def test_default_interaction_restored_after_exit(self):
        self._start('guest')
        original = thread_local.interaction
        with audit.audit('temp'):
            self.assertIsInstance(
                thread_local.interaction, audit.AuditedInteraction)
            # Transparent forwarding keeps the interaction contract.
            self.assertEqual(
                len(thread_local.interaction.participations), 1)
        self.assertIs(thread_local.interaction, original)
        self.assertIsNone(audit.getAuditSession())
        self.assertFalse(
            hasattr(thread_local, 'security_audit_stack'))

    def test_nested_sessions_keep_separate_credentials(self):
        self._start('admin')
        with audit.audit('outer') as outer:
            wrapper = thread_local.interaction
            with audit.audit('inner') as inner:
                self.assertIs(thread_local.interaction, wrapper)
                self.assertIs(audit.getAuditSession(), inner)
                with audit.checkContext(audit.OPERATION_STAGE, 'op'):
                    thread_local.interaction.checkPermission(
                        VIEW, object())
            self.assertIs(audit.getAuditSession(), outer)
            self.assertEqual(len(inner), 1)
            self.assertEqual(len(outer), 0)

    def test_audited_proxy_passthrough_outside_session(self):
        self._start('guest')
        parent, _ = _build_model()
        proxy = ProxyFactory(parent)
        # No active session -> returned untouched (default, possibly C, proxy)
        self.assertIs(audit.auditedProxy(proxy), proxy)

    def test_audited_proxy_unwraps_to_same_target_and_checker(self):
        self._start('guest')
        parent, _ = _build_model()
        proxy = ProxyFactory(parent)
        original_checker = getChecker(proxy)
        with audit.audit('x'):
            audited = audit.auditedProxy(proxy)
            self.assertIsInstance(audited, audit.AuditingProxy)
            # The pure-Python auditing proxy keeps the original checker and
            # wraps the very same business object.
            self.assertIs(getCheckerPy(audited), original_checker)
            self.assertIs(getObjectPy(audited), parent)

    def test_public_and_forbidden_checks_are_not_policy_decisions(self):
        from zope.security.interfaces import ForbiddenAttribute
        self._start('guest')

        class Local:
            open = 'open-value'

        obj = Local()
        # public name short-circuits; an unmapped name is forbidden.
        obj.__Security_checker__ = Checker({'open': CheckerPublic})
        with audit.audit('pub') as session:
            root = audit.auditedProxy(ProxyFactory(obj))
            self.assertEqual(root.open, 'open-value')
            with self.assertRaises(ForbiddenAttribute):
                root.missing
        # Neither reached the policy, so the transcript stays empty.
        self.assertEqual(len(session), 0)

    def test_auditing_proxy_setattr_records_setattr_stage(self):
        self._start('admin')

        class Mutable:
            value = 'initial'

        obj = Mutable()
        obj.__Security_checker__ = Checker(
            {'value': VIEW}, {'value': EDIT})
        with audit.audit('attr-write') as session:
            root = audit.auditedProxy(ProxyFactory(obj))
            root.value = 'changed'
            self.assertEqual(obj.value, 'changed')
        write = [r for r in session.records if r.name == 'value']
        self.assertEqual(len(write), 1)
        self.assertEqual(write[0].stage, audit.SETATTR_STAGE)
        self.assertEqual(write[0].permission, EDIT)
        self.assertTrue(write[0].allowed)

    def test_auditing_proxy_does_not_double_wrap(self):
        self._start('guest')
        parent, _ = _build_model()
        with audit.audit('x'):
            first = audit.auditedProxy(ProxyFactory(parent))
            second = audit.auditedProxy(first)
            self.assertIs(second, first)

    def test_audited_proxy_passes_through_basic_types(self):
        self._start('guest')
        with audit.audit('x'):
            # Integers are "rocks" with no checker; they pass through.
            self.assertEqual(audit.auditedProxy(42), 42)

    def test_interaction_wrapper_forwards_attributes_and_setattr(self):
        self._start('admin')
        with audit.audit('fwd'):
            wrapper = thread_local.interaction
            self.assertIsInstance(wrapper, audit.AuditedInteraction)
            # __getattr__ delegation reaches the real interaction.
            self.assertIsNotNone(wrapper.participations)
            self.assertIn('AuditedInteraction', repr(wrapper))
            self.assertIs(wrapper.wrapped, wrapper._wrapped)
            # Attribute assignment is delegated to the wrapped interaction.
            wrapper.marker = 'tag'
            self.assertEqual(wrapper._wrapped.marker, 'tag')

    def test_record_repr_and_session_helpers(self):
        session = audit.SecurityAuditSession('helper')
        session.record(VIEW, Child(), audit.GETATTR_STAGE, 'title', True)
        session.record(EDIT, Child(), audit.GETATTR_STAGE, 'render', False)
        self.assertEqual(session.permissions(), [VIEW, EDIT])
        self.assertEqual(len(session.denied()), 1)
        self.assertEqual(session.denied()[0].permission, EDIT)
        self.assertEqual(len(session), 2)
        self.assertEqual([r.order for r in session], [1, 2])
        self.assertIn('getattr', repr(session.records[0]))
        self.assertIn('helper', repr(session))

    def test_check_context_validation_and_nesting(self):
        with self.assertRaises(ValueError):
            with audit.checkContext('not-a-stage', 'x'):
                pass
        with audit.checkContext(audit.GETATTR_STAGE, 'outer') as outer:
            self.assertIs(audit.getCheckContext(), outer)
            self.assertIn('getattr', repr(outer))
            self.assertIn('outer', repr(outer))
            with audit.checkContext(audit.SETATTR_STAGE, 'inner') as inner:
                self.assertIs(audit.getCheckContext(), inner)
            self.assertIs(audit.getCheckContext(), outer)
        self.assertIsNone(audit.getCheckContext())

    def test_audited_proxy_unwraps_pure_python_proxy(self):
        from zope.security.proxy import ProxyPy
        self._start('guest')
        parent, _ = _build_model()
        c_proxy = ProxyFactory(parent)
        py_proxy = ProxyPy(parent, getChecker(c_proxy))
        with audit.audit('x'):
            audited = audit.auditedProxy(py_proxy)
            self.assertIsInstance(audited, audit.AuditingProxy)
            self.assertIs(getObjectPy(audited), parent)

    def test_audit_without_interaction_does_not_wrap(self):
        endInteraction()
        with audit.audit('no-interaction') as session:
            self.assertIsNone(
                getattr(thread_local, 'interaction', None))
            self.assertIs(audit.getAuditSession(), session)
        self.assertIsNone(audit.getAuditSession())

    def test_decision_without_context_uses_operation_stage_fallback(self):
        self._start('admin')
        with audit.audit('bare') as session:
            # A direct policy call with no surrounding checkContext still
            # produces evidence, using the generic operation stage.
            thread_local.interaction.checkPermission(VIEW, object())
        self.assertEqual(len(session), 1)
        record = session.records[0]
        self.assertEqual(record.stage, audit.OPERATION_STAGE)
        self.assertIsNone(record.name)

    def test_describe_object_handles_object_without_module(self):
        description = audit.describeObject(object())
        self.assertIn('object', description)
        self.assertTrue(description.startswith('builtins.object'))


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromName(__name__)
