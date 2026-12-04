##############################################################################
#
# Copyright (c) 2004 Zope Foundation and Contributors.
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
"""Support for taking security into account in adaptation
"""

from zope.location import ILocation
from zope.location import LocationProxy

from zope.security.checker import CheckerPublic
from zope.security.checker import ProxyFactory
from zope.security.checker import ScopeChecker
from zope.security.proxy import removeSecurityProxy


def asScopeChecker(checker):
    """Normalize a registered adapter's permission scope into a
    :class:`~zope.security.checker.ScopeChecker`.

    Accepts ``None`` (meaning "use the historical checker lookup"), an
    existing :class:`~zope.security.checker.ScopeChecker`, any checker-like
    object exposing ``get_permissions``/``set_permissions`` (such as a
    :func:`~zope.security.checker.NamesChecker`), a mapping of names to
    permission IDs, or an iterable of method names that are all granted
    public access.
    """
    if checker is None or isinstance(checker, ScopeChecker):
        return checker
    if isinstance(checker, dict):
        return ScopeChecker(checker)
    get_permissions = getattr(checker, 'get_permissions', None)
    if isinstance(get_permissions, dict):
        set_permissions = getattr(checker, 'set_permissions', None)
        if not isinstance(set_permissions, dict):
            set_permissions = {}
        return ScopeChecker(dict(get_permissions), dict(set_permissions))
    if isinstance(checker, (str, bytes)):
        raise TypeError(
            'checker must be a checker, a mapping or an iterable of '
            'method names, not a single string')
    try:
        names = list(checker)
    except TypeError:
        raise TypeError(
            'checker must be a checker, a mapping or an iterable of '
            'method names')
    if not all(isinstance(name, str) for name in names):
        raise TypeError('checker name iterable must contain only strings')
    return ScopeChecker({name: CheckerPublic for name in names})


def assertLocation(adapter, parent):
    """
    Assert locatable adapters.

    This function asserts that the adapter get location-proxied if it
    doesn't provide :class:`zope.location.interfaces.ILocation`
    itself. Furthermore, the returned locatable adapter get its parent
    set if its ``__parent__`` attribute is currently None.
    """
    # handle none-locatable adapters (A)
    if not ILocation.providedBy(adapter):
        locatable = LocationProxy(adapter)
        locatable.__parent__ = parent
        return locatable

    # handle locatable, parentless adapters (B)
    if adapter.__parent__ is None:
        adapter.__parent__ = parent
        return adapter

    # handle locatable, parentful adapters (C)
    return adapter


class LocatingTrustedAdapterFactory:
    """
    Adapt an adapter factory to provide trusted and (locatable) adapters.

    Trusted adapters always adapt unproxied objects. If asked to
    adapt any proxied objects, it will unproxy them and then
    security-proxy the resulting adapter (S) unless the objects where not
    security-proxied before (N).

    Further locating trusted adapters provide a location for protected
    adapters only (S). If such a protected adapter itself does not
    provide ILocation it is wrapped within a location proxy and it
    parent will be set. If the adapter does provide
    :class:`zope.location.interfaces.ILocation` and its
    ``__parent__`` is None, we set the ``__parent__`` to the adapter's
    context.

    An optional *checker* declares the permission scope approved for this
    adapter registration (a checker, a name/permission mapping or an
    iterable of approved method names).  When the adapted context was
    reached through a security proxy, the resulting adapter is security
    proxied with a :class:`~zope.security.checker.ScopeChecker` built from
    *checker*; the same scope then keeps governing objects returned by the
    adapter's approved calls.  When *checker* is omitted, checker lookup and
    result wrapping keep the historical behaviour.
    """

    def __init__(self, factory, checker=None):
        self.factory = factory
        self.__name__ = factory.__name__
        self.__module__ = factory.__module__
        self.checker = asScopeChecker(checker)

    # protected methods
    def _customizeProtected(self, adapter, context):
        return assertLocation(adapter, context)

    def _customizeUnprotected(self, adapter, context):
        if ILocation.providedBy(adapter) and adapter.__parent__ is None:
            adapter.__parent__ = context
        return adapter

    def __call__(self, *args):
        for arg in args:
            if removeSecurityProxy(arg) is not arg:
                args = [removeSecurityProxy(x) for x in args]
                adapter = self.factory(*args)
                adapter = self._customizeProtected(adapter, args[0])
                return ProxyFactory(adapter, self.checker)

        adapter = self.factory(*args)
        adapter = self._customizeUnprotected(adapter, args[0])
        return adapter


class TrustedAdapterFactory(LocatingTrustedAdapterFactory):
    """
    Adapt an adapter factory to provide trusted adapters.

    Trusted adapters always adapt unproxied objects. If asked to
    adapt any proxied objects, it will unproxy them and then
    security-proxy the resulting adapter unless the objects where not
    security-proxied before.

    If the adapter does provide
    :class:`zope.location.interfaces.ILocation` and its ``__parent__``
    is None, we set the ``__parent__`` to the adapter's context.
    """

    # do not location-proxy the adapter
    def _customizeProtected(self, adapter, context):
        return self._customizeUnprotected(adapter, context)


class LocatingUntrustedAdapterFactory:
    """
    Adapt an adapter factory to provide locatable untrusted adapters

    Untrusted adapters always adapt proxied objects. If any permission
    other than :const:`zope.Public
    <zope.security.interfaces.PUBLIC_PERMISSION_NAME>` is required,
    untrusted adapters need a location in order that the local
    authentication mechanism can be invoked correctly.

    If the adapter does not provide
    :class:`zope.location.interfaces.ILocation`, we location proxy it
    and set the parent. If the adapter does provide ``ILocation`` and
    its ``__parent__`` is None, we set the ``__parent__`` to the
    adapter's context only.
    """

    def __init__(self, factory):
        self.factory = factory
        self.__name__ = factory.__name__
        self.__module__ = factory.__module__

    def __call__(self, *args):
        adapter = self.factory(*args)
        return assertLocation(adapter, args[0])
