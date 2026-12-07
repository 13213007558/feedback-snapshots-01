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
"""Tests for explicit interaction lifetimes and temporary review."""
import unittest


class TestLifetime(unittest.TestCase):

    def _makeOne(self, *args):
        from zope.security.lifetime import Lifetime
        return Lifetime(*args)

    def test_live_by_default(self):
        lifetime = self._makeOne()
        self.assertFalse(lifetime.ended)
        self.assertTrue(lifetime.is_live)
        self.assertEqual(lifetime.revision, 0)
        self.assertEqual(lifetime.participations, ())
        self.assertIsNone(lifetime.interaction)
        lifetime.raise_if_ended()

    def test_end_is_idempotent_and_observable(self):
        from zope.security.interfaces import InteractionEnded
        lifetime = self._makeOne()
        woke = []
        lifetime.add_observer(woke.append)
        self.assertTrue(lifetime.end())
        self.assertFalse(lifetime.end())
        self.assertTrue(lifetime.ended)
        self.assertEqual(lifetime.revision, 1)
        self.assertEqual(woke, [lifetime])
        self.assertRaises(InteractionEnded, lifetime.raise_if_ended)

    def test_observer_added_after_end_runs_immediately(self):
        lifetime = self._makeOne()
        lifetime.end()
        woke = []
        lifetime.add_observer(woke.append)
        self.assertEqual(woke, [lifetime])

    def test_record_participations_snapshot(self):
        lifetime = self._makeOne()
        principals = [object(), object()]
        lifetime.record_participations(principals)
        self.assertEqual(tuple(principals), lifetime.participations)
        self.assertIsNot(principals, lifetime.participations)
        lifetime.end()
        lifetime.record_participations([object()])
        self.assertEqual(tuple(principals), lifetime.participations)

    def test_interface_lifetime_methods(self):
        from zope.security.interfaces import IInteractionLifetime
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import InteractionLifetime
        lifetime = InteractionLifetime()
        self.assertTrue(IInteractionLifetime.providedBy(lifetime))
        called = []
        lifetime.at_lifetime_end(lambda: called.append(True))
        lifetime.end_lifetime()
        self.assertTrue(called)
        self.assertRaises(InteractionEnded, lifetime.ensure_live)
        # add_lifetime_observer is the named alias for add_observer.
        late = []
        lifetime.add_lifetime_observer(late.append)
        self.assertEqual([lifetime], late)

    def test_checker_raises_after_end(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import LifetimeChecker
        lifetime = self._makeOne()
        checker = LifetimeChecker(lifetime,
                                  NamesChecker(['read'], CheckerPublic))
        checker.check_getattr(object(), 'read')
        checker.check(object(), 'read')
        lifetime.end()
        self.assertRaises(InteractionEnded,
                          checker.check_getattr, object(), 'read')
        self.assertRaises(InteractionEnded,
                          checker.check, object(), 'read')
        self.assertRaises(InteractionEnded, checker.proxy, object())

    def test_checker_delegation_and_metadata(self):
        from zope.security.checker import Checker
        from zope.security.checker import CheckerPublic
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import LifetimeChecker
        lifetime = self._makeOne()
        checker = Checker({'read': CheckerPublic}, {'write': CheckerPublic})
        wrapped = LifetimeChecker(lifetime, checker)
        self.assertIs(wrapped.lifetime, lifetime)
        self.assertIs(wrapped.checker, checker)
        self.assertEqual(wrapped.get_permissions, checker.get_permissions)
        self.assertEqual(wrapped.set_permissions, checker.set_permissions)
        obj = object()
        wrapped.check_setattr(obj, 'write')
        self.assertEqual(wrapped.permission_id('read'), CheckerPublic)
        self.assertEqual(wrapped.setattr_permission_id('write'),
                         CheckerPublic)
        self.assertIsNone(wrapped.permission_id('missing'))
        lifetime.end()
        self.assertRaises(InteractionEnded,
                          wrapped.check_setattr, obj, 'write')
        self.assertRaises(InteractionEnded,
                          wrapped.permission_id, 'read')
        self.assertRaises(InteractionEnded,
                          wrapped.setattr_permission_id, 'write')

    def test_proxy_method_delegates(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import LifetimeChecker
        from zope.security.proxy import Proxy
        from zope.security.proxy import ProxyFactory
        from zope.security.proxy import getChecker
        from zope.security.proxy import getObject

        class Doc:
            child = None
        child = Doc()
        checker = NamesChecker(['child'], CheckerPublic)
        doc = Doc()
        doc.child = child
        lifetime = self._makeOne()
        wrapped = LifetimeChecker(lifetime, checker)
        # A value that is already a proxy is returned as-is.
        existing = ProxyFactory(child, checker)
        self.assertIs(wrapped.proxy(existing), existing)
        # A value with an explicit checker is wrapped.
        with_checker = Proxy(child, checker)
        self.assertIs(getObject(wrapped.proxy(with_checker)), child)
        # A plain object whose checker is selected gets wrapped.
        selected = wrapped.proxy(doc)
        self.assertIsInstance(selected, Proxy)
        self.assertIs(getObject(selected), doc)
        self.assertIsInstance(getChecker(selected), LifetimeChecker)
        # A proxy already bound to an explicit lifetime keeps that lifetime.
        other = Proxy(child, LifetimeChecker(self._makeOne(), checker))
        self.assertIs(wrapped.proxy(other), other)

    def test_bind_proxy_wraps_proxied_value(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import ProxyFactory
        from zope.security.proxy import getChecker
        from zope.security.proxy import getObject

        class Doc:
            read = 'hello'
        checker = NamesChecker(['read'], CheckerPublic)
        inner = ProxyFactory(Doc(), checker)
        lifetime = self._makeOne()
        outer = bind_proxy(inner, lifetime)
        self.assertIs(getObject(outer), getObject(inner))
        self.assertIs(getChecker(outer).checker, getChecker(inner))
        self.assertIs(getChecker(outer).lifetime, lifetime)

    def test_bind_proxy_finds_object_checker_attribute(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import bind_proxy

        class Doc:
            read = 'hello'
            __Security_checker__ = NamesChecker(['read'], CheckerPublic)
        lifetime = self._makeOne()
        proxy = bind_proxy(Doc(), lifetime)
        self.assertEqual(proxy.read, 'hello')

    def test_proxy_keeps_foreign_lifetime_checker(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import LifetimeChecker
        from zope.security.proxy import getChecker

        class Carries:
            __Security_checker__ = LifetimeChecker(
                self._makeOne(), NamesChecker(['read'], CheckerPublic))
            read = 'value'

        own = Carries.__Security_checker__
        wrapped = LifetimeChecker(self._makeOne(),
                                  NamesChecker([], CheckerPublic))
        proxy = wrapped.proxy(Carries())
        self.assertIs(getChecker(proxy).lifetime, own.lifetime)
        self.assertIs(getChecker(proxy).checker, own.checker)
        self.assertEqual(proxy.read, 'value')

    def test_bind_proxy_with_explicit_checker_on_proxy(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import ProxyFactory
        from zope.security.proxy import getChecker

        class Doc:
            read = 'hello'
        inner = ProxyFactory(Doc(), NamesChecker(['read'], CheckerPublic))
        other = NamesChecker(['read'], CheckerPublic)
        outer = bind_proxy(inner, self._makeOne(), other)
        self.assertIs(getChecker(outer).checker, other)

    def test_bind_proxy_with_explicit_checker_object(self):
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import getChecker

        class Doc:
            pass
        checker = object()
        outer = bind_proxy(Doc(), self._makeOne(), checker)
        self.assertIs(getChecker(outer).checker, checker)

    def test_bind_proxy_selects_checker(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.checker import defineChecker
        from zope.security.checker import undefineChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import getChecker

        class Doc:
            read = 'hello'
        checker = NamesChecker(['read'], CheckerPublic)
        defineChecker(Doc, checker)
        self.addCleanup(undefineChecker, Doc)
        proxy = bind_proxy(Doc(), self._makeOne())
        self.assertIs(getChecker(proxy).checker, checker)
        self.assertEqual(proxy.read, 'hello')

    def test_bind_proxy_passes_through_unproxable_object(self):
        from zope.security.checker import NoProxy
        from zope.security.checker import _checkers
        from zope.security.checker import _clear
        from zope.security.lifetime import bind_proxy

        class Obj:
            pass
        _checkers[Obj] = NoProxy
        try:
            obj = Obj()
            self.assertIs(bind_proxy(obj, self._makeOne()), obj)
        finally:
            _clear()

    def test_bind_proxy_passes_through_basic_value(self):
        from zope.security.lifetime import bind_proxy
        lifetime = self._makeOne()
        self.assertEqual(bind_proxy('basic', lifetime), 'basic')

    def test_bind_proxy_without_checker_reuses_proxy_checker(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import ProxyFactory
        from zope.security.proxy import getChecker

        class Doc:
            read = 'hello'
        checker = NamesChecker(['read'], CheckerPublic)
        inner = ProxyFactory(Doc(), checker)
        lifetime = self._makeOne()
        outer = bind_proxy(inner, lifetime)
        self.assertIs(getChecker(outer).checker, checker)

    def test_proxy_returns_existing_security_proxy(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import LifetimeChecker
        from zope.security.proxy import Proxy

        class Doc:
            pass
        checker = NamesChecker(['read'], CheckerPublic)
        wrapped = LifetimeChecker(self._makeOne(), checker)
        original = Proxy(Doc(), checker)
        self.assertIs(wrapped.proxy(original), original)

    def test_bind_proxy_rejects_ended_proxy(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import bind_proxy
        from zope.security.lifetime import LifetimeChecker
        from zope.security.proxy import Proxy

        class Doc:
            pass
        checker = NamesChecker(['read'], CheckerPublic)
        old_lifetime = self._makeOne()
        old_lifetime.end()
        old = Proxy(Doc(), LifetimeChecker(old_lifetime, checker))
        self.assertRaises(InteractionEnded, bind_proxy, old, self._makeOne())

    def test_bind_proxy_with_explicit_lifetime_checker(self):
        from zope.security.checker import Checker
        from zope.security.checker import CheckerPublic
        from zope.security.lifetime import LifetimeChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import getChecker

        class Doc:
            pass
        base = Checker({'read': CheckerPublic})
        checker = LifetimeChecker(self._makeOne(), base)
        outer = bind_proxy(Doc(), self._makeOne(), checker)
        self.assertIs(getChecker(outer).checker, base)

    def test_bind_proxy_returns_basic_value(self):
        from zope.security.lifetime import bind_proxy
        lifetime = self._makeOne()
        self.assertEqual(bind_proxy(1, lifetime), 1)

    def test_bind_proxy_keeps_unwrapped_value(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.lifetime import bind_proxy
        from zope.security.proxy import removeSecurityProxy

        class Doc:
            read = 'hello'
        lifetime = self._makeOne()
        proxy = bind_proxy(Doc(), lifetime,
                           NamesChecker(['read'], CheckerPublic))
        self.assertEqual(proxy.read, 'hello')
        self.assertEqual(removeSecurityProxy(proxy).read, 'hello')

    def test_proxy_nested_attribute_is_lifetime_bound(self):
        from zope.security.checker import CheckerPublic
        from zope.security.checker import NamesChecker
        from zope.security.checker import defineChecker
        from zope.security.checker import undefineChecker
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import bind_proxy

        class Doc:
            def __init__(self):
                self.child = Child()

        class Child:
            value = 'ok'

        defineChecker(Child, NamesChecker(['value'], CheckerPublic))
        self.addCleanup(undefineChecker, Child)
        lifetime = self._makeOne()
        checker = NamesChecker(['child'], CheckerPublic)
        proxy = bind_proxy(Doc(), lifetime, checker)
        child = proxy.child
        self.assertEqual(child.value, 'ok')
        lifetime.end()
        self.assertRaises(InteractionEnded, getattr, child, 'value')


class TestInteractionLifetime(unittest.TestCase):

    def setUp(self):
        from zope.security import management
        from zope.security import testing
        from zope.security.simplepolicies import ParanoidSecurityPolicy
        management.endInteraction()
        management.setSecurityPolicy(ParanoidSecurityPolicy)
        self.management = management
        self.testing = testing

    def tearDown(self):
        self.management.endInteraction()

    def _enter(self, principal_id):
        from zope.security.management import getInteraction
        principal = self.testing.create_interaction(principal_id)
        return principal, getInteraction()

    def test_newInteraction_has_lifetime(self):
        from zope.security.interfaces import IInteractionLifetime
        _, interaction = self._enter('alice')
        self.assertTrue(IInteractionLifetime.providedBy(interaction.lifetime))
        self.assertTrue(interaction.is_live())
        self.assertFalse(interaction.lifetime.ended)
        interaction.ensure_live()

    def test_endInteraction_ends_lifetime_and_records_principals(self):
        from zope.security.interfaces import InteractionEnded
        principal, interaction = self._enter('alice')
        self.management.endInteraction()
        self.assertTrue(interaction.lifetime.ended)
        self.assertIsNone(self.management.queryInteraction())
        self.assertEqual(interaction.lifetime.participations, (principal,))
        self.assertRaises(InteractionEnded, interaction.ensure_live)

    def test_restoreInteraction_does_not_revive_lifetime(self):
        _, interaction = self._enter('alice')
        self.management.endInteraction()
        self.management.restoreInteraction()
        self.assertIs(interaction, self.management.queryInteraction())
        self.assertTrue(interaction.lifetime.ended)


class TestTemporaryReview(unittest.TestCase):
    """Two clearly authorized in-memory interactions, hand off, then revoke."""

    def setUp(self):
        from zope.interface import implementer
        from zope.security import management
        from zope.security.interfaces import ISecurityPolicy
        management.endInteraction()

        @implementer(ISecurityPolicy)
        class ReviewPolicy:
            """Grant ``review`` only to these explicitly listed reviewers."""

            allowed = {'reviewer-a', 'reviewer-b'}

            def __init__(self, *participations):
                self.participations = list(participations)

            def checkPermission(self, permission, obj):
                return permission == 'review' and any(
                    p.principal.id in self.allowed
                    for p in self.participations)

        self.policy = ReviewPolicy
        management.setSecurityPolicy(self.policy)

    def tearDown(self):
        from zope.security import management
        management.endInteraction()

    def _makeDoc(self):
        class Doc:
            def __init__(self, label):
                self.label = label
                self.detail = label + '-detail'
        return Doc('doc')

    def _enter(self, principal_id):
        from zope.security import testing
        from zope.security.management import getInteraction
        testing.create_interaction(principal_id)
        return getInteraction()

    def test_two_interactions_handoff_revoke_and_reentry(self):
        from zope.security import management
        from zope.security.adapter import temporaryReview
        from zope.security.checker import NamesChecker
        from zope.security.checker import securityProxy
        from zope.security.interfaces import InteractionEnded
        from zope.security.proxy import removeSecurityProxy

        checker = NamesChecker(['label', 'detail'], 'review')
        doc = self._makeDoc()

        # Interaction A: the temporary review tool obtains a set of security
        # proxies, all carrying A's explicit lifetime.
        ix_a = self._enter('reviewer-a')
        review_a = temporaryReview(checker, lifetime=ix_a.lifetime)
        handed = review_a.proxy(doc)
        also_handed = review_a.proxy(doc)
        self.assertEqual('doc', handed.label)
        self.assertEqual('doc-detail', handed.detail)
        self.assertEqual('doc', also_handed.label)

        # A's scope ends: this revokes A's proxies, including the set handed
        # to the other processor.
        management.endInteraction()
        self.assertTrue(ix_a.lifetime.ended)
        for proxy in handed, also_handed:
            with self.assertRaises(InteractionEnded) as caught:
                proxy.label
            self.assertIs(caught.exception.interaction, ix_a)
            with self.assertRaises(InteractionEnded):
                proxy.detail

        # Interaction B is separately and clearly authorized.  B's own proxy
        # reads normally, but B's live authority does not revive A's handoff.
        ix_b = self._enter('reviewer-b')
        review_b = temporaryReview(checker, lifetime=ix_b.lifetime)
        proxy_b = review_b.proxy(doc)
        self.assertEqual('doc', proxy_b.label)
        self.assertEqual('doc-detail', proxy_b.detail)
        with self.assertRaises(InteractionEnded):
            handed.label
        with self.assertRaises(InteractionEnded):
            also_handed.label

        # Ending B revokes B's proxy; re-entering with B's principal does not
        # revive it, and a newly obtained proxy is required.
        management.endInteraction()
        with self.assertRaises(InteractionEnded):
            proxy_b.label
        self._enter('reviewer-b')
        with self.assertRaises(InteractionEnded):
            proxy_b.label
        replacement = securityProxy(
            doc, checker, lifetime=management.getInteraction().lifetime)
        self.assertEqual('doc', replacement.label)
        self.assertEqual('doc-detail', replacement.detail)
        with self.assertRaises(InteractionEnded):
            handed.label
        management.endInteraction()

        # Unwrapping still works after revocation.
        self.assertEqual('doc', removeSecurityProxy(proxy_b).label)
        self.assertEqual('doc', removeSecurityProxy(handed).label)

    def test_interaction_end_without_handoff_revoke(self):
        from zope.security import management
        from zope.security.adapter import temporaryReview
        from zope.security.checker import NamesChecker
        from zope.security.interfaces import InteractionEnded
        self._enter('reviewer-a')
        review = temporaryReview(
            NamesChecker(['label'], 'review'),
            lifetime=management.getInteraction().lifetime)
        proxy = review.proxy(self._makeDoc())
        self.assertEqual('doc', proxy.label)
        management.endInteraction()
        with self.assertRaises(InteractionEnded):
            proxy.label

    def test_denied_reviewer_cannot_read(self):
        from zope.security import management
        from zope.security.checker import NamesChecker
        from zope.security.checker import securityProxy
        from zope.security.interfaces import Unauthorized
        checker = NamesChecker(['label'], 'review')
        self._enter('outsider')
        proxy = securityProxy(
            self._makeDoc(), checker,
            lifetime=management.getInteraction().lifetime)
        self.assertRaises(Unauthorized, getattr, proxy, 'label')
        management.endInteraction()

    def test_ended_proxy_cannot_be_reauthorized(self):
        from zope.security import management
        from zope.security.checker import NamesChecker
        from zope.security.checker import securityProxy
        from zope.security.interfaces import InteractionEnded
        from zope.security.lifetime import bind_proxy

        checker = NamesChecker(['label'], 'review')
        self._enter('reviewer-a')
        old = securityProxy(
            self._makeDoc(), checker,
            lifetime=management.getInteraction().lifetime)
        self.assertEqual('doc', old.label)
        management.endInteraction()

        # A live, different interaction must not revive the old proxy by
        # re-wrapping it with its own lifetime.
        self._enter('reviewer-b')
        new_lifetime = management.getInteraction().lifetime
        self.assertRaises(InteractionEnded, securityProxy,
                          old, None, new_lifetime)
        self.assertRaises(InteractionEnded, bind_proxy,
                          old, new_lifetime)
        management.endInteraction()

    def test_handoff_rejects_new_proxies_after_revoke(self):
        from zope.security.adapter import temporaryReview
        from zope.security.interfaces import InteractionEnded
        handoff = temporaryReview()
        handoff.revoke()
        with self.assertRaises(InteractionEnded):
            handoff.proxy(object())

    def test_handoff_revoked_and_iterable(self):
        from zope.security.adapter import revokeReview
        from zope.security.adapter import temporaryReview
        handoff = temporaryReview()
        self.assertFalse(handoff.lifetime.ended)
        proxy = handoff(self._makeDoc())
        self.assertEqual([proxy], list(handoff))
        self.assertEqual(1, len(handoff))
        self.assertTrue(handoff.revoke())
        self.assertTrue(handoff.lifetime.ended)
        self.assertFalse(revokeReview(handoff))


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromName(__name__)
