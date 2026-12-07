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

from zope.security.checker import ProxyFactory
from zope.security.proxy import removeSecurityProxy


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
    """

    def __init__(self, factory):
        self.factory = factory
        self.__name__ = factory.__name__
        self.__module__ = factory.__module__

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
                return ProxyFactory(adapter)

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


class ReviewHandoff:
    """A temporary holder for security proxies with an explicit lifetime.

    This models a temporary reviewing tool that first obtains a set of
    security proxies and hands them to another processor.  The proxies are
    bound to the handoff's lifetime: while it is live they work normally;
    once :meth:`revoke` is called, every previously handed-off proxy raises
    :class:`~zope.security.interfaces.InteractionEnded`, even if a new
    interaction with the same principal is entered later.

    Handoff does not change authorization rules.  In particular
    ``system_user`` keeps whatever access the current security policy gives
    it, because the underlying checkers and policy are untouched.
    """

    def __init__(self, checker=None, lifetime=None):
        from zope.security.lifetime import Lifetime
        if lifetime is None:
            lifetime = Lifetime()
        self.checker = checker
        #: The explicit lifetime shared by every proxy issued here.
        self.lifetime = lifetime
        self._proxies = []

    def __iter__(self):
        return iter(self._proxies)

    def __len__(self):
        return len(self._proxies)

    def proxy(self, value):
        """Return *value* as a security proxy bound to this handoff."""
        from zope.security.checker import securityProxy
        self.lifetime.raise_if_ended()
        result = securityProxy(value, self.checker, lifetime=self.lifetime)
        self._proxies.append(result)
        return result

    def __call__(self, value):
        return self.proxy(value)

    def revoke(self):
        """End this handoff's lifetime.

        Returns whether this call ended it.  Proxies already handed off
        remain referenced but can only raise :class:`InteractionEnded`.
        """
        return self.lifetime.end()


def temporaryReview(checker=None, lifetime=None):
    """Return a :class:`ReviewHandoff` with an explicit lifetime.

    If *lifetime* is omitted a fresh one is created.  Passing an interaction's
    lifetime ties the handoff (and therefore revocation) to that interaction.
    """
    return ReviewHandoff(checker, lifetime)


def revokeReview(handoff):
    """End a handoff returned by :func:`temporaryReview`."""
    return handoff.revoke()
