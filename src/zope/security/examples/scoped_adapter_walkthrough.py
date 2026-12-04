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
"""Walk two fictional objects through two adaptation layers.

An internal plugin adapts a source object into two formats.  The minimal
format approves only a small set of methods.  The adapter is registered
through the existing security-aware adapter factory with an explicit
permission scope; the :class:`~zope.security.checker.ScopeChecker` makes
sure that objects returned through the proxy keep using the same permission
set.

Run with the repository environment, for example::

    .venv/bin/python src/zope/security/examples/scoped_adapter_walkthrough.py

The script prints every check and exits with a non-zero status if any
expectation fails.
"""
import sys

from zope.component import getAdapter
from zope.component import provideAdapter
from zope.interface import Interface
from zope.interface import implementer

from zope.security.adapter import LocatingTrustedAdapterFactory
from zope.security.checker import CheckerPublic
from zope.security.checker import NamesChecker
from zope.security.checker import ScopeChecker
from zope.security.interfaces import ForbiddenAttribute
from zope.security.proxy import Proxy
from zope.security.proxy import getChecker


class IFullFormat(Interface):
    """The ordinary, fully featured format."""


class IRestrictedFormat(Interface):
    """The minimal format that only approves a few methods."""


class IRecordFormat(Interface):
    """The second adaptation layer for the returned record."""


class Record:
    """Fictional object #2: a secondary record returned by a view."""

    def read_entry(self):
        return 'record-entry'

    def destroy(self):
        return 'record-destroyed'


class Dossier:
    """Fictional object #1: the plugin's source object."""

    def title(self):
        return 'dossier-title'

    def open_record(self):
        return Record()

    def purge(self):
        return 'dossier-purged'


@implementer(IFullFormat)
class FullFormat:
    def __init__(self, context):
        self.context = context

    def summary(self):
        return self.context.title()

    def record(self):
        return self.context.open_record()


@implementer(IRestrictedFormat)
class RestrictedFormat:
    def __init__(self, context):
        self.context = context

    def summary(self):
        return self.context.title()

    def record(self):
        return self.context.open_record()


@implementer(IRecordFormat)
class RecordFormat:
    def __init__(self, context):
        self.context = context

    def public_entry(self):
        return self.context.read_entry()


# The one small permission set approved for this call chain: the minimal
# format's adapter methods plus the single record method it exposes.
SCOPE = ScopeChecker({
    name: CheckerPublic
    for name in ('summary', 'record', 'read_entry', 'public_entry')
})

failures = []


def check(label, condition, detail=''):
    status = 'PASS' if condition else 'FAIL'
    print('[{}] {}'.format(status, label) + (' - ' + detail if detail else ''))
    if not condition:
        failures.append(label)


def expect_forbidden(label, callable_):
    try:
        result = callable_()
    except ForbiddenAttribute as exc:
        print('[PASS] {} -> ForbiddenAttribute: {}'.format(label, exc.args[0]))
        return True
    print('[FAIL] {} was allowed and returned {!r}'.format(label, result))
    failures.append(label)
    return False


def main():
    # Register both formats through the existing adapter machinery.  The
    # restricted registration carries the call's permission scope.
    provideAdapter(
        LocatingTrustedAdapterFactory(FullFormat),
        [Dossier], IFullFormat)
    provideAdapter(
        LocatingTrustedAdapterFactory(RestrictedFormat, SCOPE),
        [Dossier], IRestrictedFormat)
    provideAdapter(
        LocatingTrustedAdapterFactory(RecordFormat, SCOPE),
        [Record], IRecordFormat)

    dossier = Dossier()
    dossier_proxy = Proxy(
        dossier, NamesChecker(['title', 'open_record'], CheckerPublic))

    print('Layer 1: Dossier -> restricted format adapter')
    view = getAdapter(dossier_proxy, IRestrictedFormat)
    check('restricted view uses ScopeChecker',
          isinstance(getChecker(view), ScopeChecker))
    check('approved summary() is callable',
          view.summary() == 'dossier-title', view.summary())
    expect_forbidden('unapproved view.purge()', lambda: view.purge())

    print('Through the proxy: approved record() returns fictional object #2')
    record = view.record()
    check('returned record is security proxied',
          isinstance(record, Proxy))
    check('returned record keeps the same scope checker',
          getChecker(record) is SCOPE)
    check('approved record.read_entry() is callable',
          record.read_entry() == 'record-entry', record.read_entry())
    expect_forbidden('unapproved record.destroy()', lambda: record.destroy())

    print('Layer 2: scope-bound Record -> record format adapter')
    record_view = getAdapter(record, IRecordFormat)
    check('second-layer view uses the same scope checker',
          getChecker(record_view) is SCOPE)
    check('approved record_view.public_entry() is callable',
          record_view.public_entry() == 'record-entry',
          record_view.public_entry())
    expect_forbidden('unapproved record_view.context',
                     lambda: record_view.context)

    print('Control: the ordinary existing adaptation path')
    full = getAdapter(dossier, IFullFormat)
    check('bare context adapts to the raw full format',
          isinstance(full, FullFormat))
    check('full format summary() works',
          full.summary() == 'dossier-title')
    check('full format reaches the record without scope restrictions',
          full.record().read_entry() == 'record-entry')

    print()
    if failures:
        print('WALKTHROUGH FAILED: {}'.format(', '.join(failures)))
        return 1
    print('WALKTHROUGH OK: all method-call, return-value and control checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
