##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
#
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE.
#
##############################################################################
"""Two fictional objects walking through two adaptation layers.

The scenario mirrors an internal plugin that adapts a domain object into
two formats.  The minimal format approves only a small set of methods.
The tests verify that:

* the approved methods of the registered adapter can really be called;
* a secondary object returned through the proxy stays under the same
  permission scope (its approved methods work, its other methods are
  denied), including when the returned object was already proxied;
* the ordinary, unscoped adaptation path keeps working.
"""
import unittest

from zope.component import getAdapter
from zope.component import getGlobalSiteManager
from zope.interface import Interface
from zope.interface import implementer

from zope.security.adapter import LocatingTrustedAdapterFactory
from zope.security.adapter import asScopeChecker
from zope.security.checker import CheckerPublic
from zope.security.checker import NamesChecker
from zope.security.checker import ScopeChecker
from zope.security.interfaces import ForbiddenAttribute
from zope.security.proxy import Proxy
from zope.security.proxy import ProxyPy
from zope.security.proxy import getChecker


class IFullExport(Interface):
    """The ordinary, unrestricted export format."""


class IRestrictedExport(Interface):
    """The minimal export format approving only a few methods."""


class IRecordView(Interface):
    """A second adaptation layer over the returned record object."""


class Record:
    """Fictional object #2: the secondary record returned by a view."""

    def __init__(self, label='alpha'):
        self.label = label

    def read_entry(self):
        return 'entry:{0}'.format(self.label)

    def destroy(self):
        return 'record-destroyed'


class Dossier:
    """Fictional object #1: the plugin's source object."""

    def __init__(self):
        self.record = Record()

    def title(self):
        return 'dossier-title'

    def open_record(self):
        return self.record

    def purge(self):
        return 'dossier-purged'


@implementer(IFullExport)
class FullExport:
    """The ordinary format adapter (no permission scope attached)."""

    def __init__(self, context):
        self.context = context

    def summary(self):
        return self.context.title()

    def record(self):
        return self.context.open_record()

    def purge(self):
        return self.context.purge()


@implementer(IRestrictedExport)
class RestrictedExport:
    """The minimal format adapter with the small approved method set."""

    def __init__(self, context):
        self.context = context

    def summary(self):
        return self.context.title()

    def record(self):
        return self.context.open_record()


@implementer(IRecordView)
class RecordView:
    """Second-layer adapter for the record reached through the first view."""

    def __init__(self, context):
        self.context = context

    def public_entry(self):
        return self.context.read_entry()


class Holder:
    """Source whose approved call returns an already proxied record."""

    def __init__(self, record):
        self._record = record

    def get_record(self):
        return self._record


class IHolderView(Interface):
    pass


@implementer(IHolderView)
class HolderView:
    def __init__(self, context):
        self.context = context

    def get_record(self):
        return self.context.get_record()


# The one small permission set approved for the whole two-layer call chain:
# the adapter methods used by the minimal format plus the single record
# method that the format is allowed to expose.
SCOPE_NAMES = ('summary', 'record', 'read_entry', 'public_entry', 'get_record')


def make_scope(names=SCOPE_NAMES):
    return ScopeChecker({name: CheckerPublic for name in names})


class ScopedAdapterWalkthroughTests(unittest.TestCase):

    def setUp(self):
        self.gsm = getGlobalSiteManager()
        self.scope = make_scope()
        self._registrations = []

    def tearDown(self):
        for factory, required, provided in self._registrations:
            self.gsm.unregisterAdapter(factory, required=required,
                                       provided=provided)

    def register(self, factory, required, provided):
        self.gsm.registerAdapter(factory, required=required, provided=provided)
        self._registrations.append((factory, required, provided))
        return factory

    def test_two_layers_keep_one_permission_scope(self):
        restricted_factory = self.register(
            LocatingTrustedAdapterFactory(RestrictedExport, self.scope),
            [Dossier], IRestrictedExport)
        record_factory = self.register(
            LocatingTrustedAdapterFactory(RecordView, self.scope),
            [Record], IRecordView)
        # The ordinary existing registration path is registered without a
        # scope and must keep its historical behaviour.
        full_factory = self.register(
            LocatingTrustedAdapterFactory(FullExport),
            [Dossier], IFullExport)

        dossier = Dossier()
        # The caller enters through a security proxy of the source object.
        dossier_proxy = Proxy(
            dossier, NamesChecker(['title', 'open_record'], CheckerPublic))

        # Layer 1: adapt the proxied first fictional object to the minimal
        # format registered with the scoped adapter capability.
        view = getAdapter(dossier_proxy, IRestrictedExport)
        self.assertIsInstance(view, (Proxy, ProxyPy))
        self.assertIs(getChecker(view), self.scope)
        self.assertIs(restricted_factory.checker, self.scope)

        # The approved adapter methods really execute and return values.
        self.assertEqual(view.summary(), 'dossier-title')

        # Methods outside the small approved set are still rejected.
        with self.assertRaises(ForbiddenAttribute):
            view.purge()

        # The approved call yields the second fictional object; the result
        # is a proxy bound to the SAME scope checker, not to a fresh
        # per-type checker.
        record = view.record()
        self.assertIsInstance(record, (Proxy, ProxyPy))
        self.assertIs(getChecker(record), self.scope)

        # The record's approved method is callable through the propagated
        # scope and returns the real value.
        self.assertEqual(record.read_entry(), 'entry:alpha')

        # The returned value remains restricted: its unapproved method is
        # denied even though the bare object defines it.
        with self.assertRaises(ForbiddenAttribute):
            record.destroy()

        # Layer 2: adapt the scope-bound second object through the same
        # permission scope.  Adaptation through the scope proxy keeps the
        # interface specification working.
        record_view = getAdapter(record, IRecordView)
        self.assertIsInstance(record_view, (Proxy, ProxyPy))
        self.assertIs(getChecker(record_view), self.scope)
        self.assertIs(record_factory.checker, self.scope)
        self.assertEqual(record_view.public_entry(), 'entry:alpha')
        with self.assertRaises(ForbiddenAttribute):
            record_view.context

        # The ordinary, unscoped adaptation path is unchanged: adapting a
        # bare context through the legacy trusted factory returns the raw
        # adapter and the full surface is available.
        full = getAdapter(dossier, IFullExport)
        self.assertIsInstance(full, FullExport)
        self.assertNotIsInstance(full, (Proxy, ProxyPy))
        self.assertEqual(full.summary(), 'dossier-title')
        self.assertEqual(full.record().read_entry(), 'entry:alpha')
        self.assertEqual(full.purge(), 'dossier-purged')

        # The legacy factory still wraps a proxied context with its usual
        # checker resolution (no scope attached).
        legacy_view = full_factory(dossier_proxy)
        self.assertIsInstance(legacy_view, (Proxy, ProxyPy))
        self.assertIsNot(getChecker(legacy_view), self.scope)

    def test_scope_rebinds_already_proxied_return_value(self):
        broad_record = Proxy(
            Record('beta'),
            NamesChecker(['read_entry', 'destroy'], CheckerPublic))
        holder = Holder(broad_record)
        holder_checker = NamesChecker(['get_record'], CheckerPublic)
        holder_proxy = Proxy(holder, holder_checker)

        factory = LocatingTrustedAdapterFactory(HolderView, self.scope)
        view = factory(holder_proxy)
        self.assertIs(getChecker(view), self.scope)

        returned = view.get_record()
        # The first legal adaptation returned another proxy; the call scope
        # must still replace its broader checker with the minimal scope.
        self.assertIs(getChecker(returned), self.scope)
        self.assertEqual(returned.read_entry(), 'entry:beta')
        with self.assertRaises(ForbiddenAttribute):
            returned.destroy()

    def test_as_scope_checker_normalization(self):
        self.assertIsNone(asScopeChecker(None))
        scope = make_scope()
        self.assertIs(asScopeChecker(scope), scope)

        from_names = asScopeChecker(['summary', 'record'])
        self.assertIsInstance(from_names, ScopeChecker)
        self.assertEqual(
            from_names.get_permissions,
            {'summary': CheckerPublic, 'record': CheckerPublic})

        from_checker = asScopeChecker(NamesChecker(['summary'], CheckerPublic))
        self.assertIsInstance(from_checker, ScopeChecker)
        self.assertEqual(from_checker.get_permissions['summary'],
                         CheckerPublic)

        from_mapping = asScopeChecker({'summary': CheckerPublic})
        self.assertIsInstance(from_mapping, ScopeChecker)
        self.assertEqual(from_mapping.get_permissions,
                         {'summary': CheckerPublic})

        with self.assertRaises(TypeError):
            asScopeChecker('summary')
        with self.assertRaises(TypeError):
            asScopeChecker(123)


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromName(__name__)


if __name__ == '__main__':
    unittest.main()
