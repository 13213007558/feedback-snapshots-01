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
"""Explicit lifetimes for interactions and security proxies.

An interaction's lifetime is a small state object shared by every security
proxy issued explicitly under that interaction.  Once the lifetime ends,
those proxies refuse all access with
:class:`zope.security.interfaces.InteractionEnded` rather than silently
acting under whatever interaction happens to be current at the time of use.

The temporary-review helper in :mod:`zope.security.adapter` also uses a
lifetime without an interaction: it hands a set of security proxies to a
second holder and later explicitly revokes the lifetime it created for them.
"""
import threading

import zope.interface

from zope.security import interfaces
from zope.security.interfaces import InteractionEnded
from zope.security.proxy import Proxy
from zope.security.proxy import getChecker
from zope.security.proxy import isinstance as proxy_isinstance


class Lifetime:
    """An explicit, observable lifetime.

    The object starts *live*.  :meth:`end` makes it permanently *ended*;
    the ending is observable through :attr:`ended`, :attr:`revision` and
    :meth:`raise_if_ended`.
    """

    __slots__ = ('_lock', '_ended', '_revision', '_interaction',
                 '_participations', '_observers')

    def __init__(self, interaction=None):
        self._lock = threading.Lock()
        self._ended = False
        self._revision = 0
        self._interaction = interaction
        self._participations = ()
        self._observers = []

    @property
    def interaction(self):
        """The interaction this lifetime belongs to, if any."""
        return self._interaction

    @property
    def ended(self):
        """Whether this lifetime has been ended."""
        return self._ended

    @property
    def revision(self):
        """A monotonically increasing token, bumped when the lifetime ends."""
        return self._revision

    @property
    def participations(self):
        """A snapshot of the principals that were live in this lifetime."""
        return self._participations

    def record_participations(self, participations):
        """Remember the principals that were authorized in this lifetime.

        Only meaningful while the lifetime is live; an ended lifetime keeps
        the participations that were recorded when it ended.
        """
        with self._lock:
            if not self._ended:
                self._participations = tuple(participations)

    def add_observer(self, wakeup):
        """Call *wakeup* at most once, when this lifetime ends.

        If the lifetime already ended, *wakeup* is called immediately.
        """
        with self._lock:
            if self._ended:
                call_now = True
            else:
                self._observers.append(wakeup)
                call_now = False
        if call_now:
            wakeup(self)

    def end(self):
        """End the lifetime.

        Returns ``True`` the first time it is called, ``False`` afterwards.
        """
        with self._lock:
            if self._ended:
                return False
            self._ended = True
            self._revision += 1
            observers, self._observers = self._observers, []
        for wakeup in observers:
            wakeup(self)
        return True

    def raise_if_ended(self):
        """Raise :class:`InteractionEnded` once this lifetime has ended."""
        if self._ended:
            raise InteractionEnded(self._interaction, self._participations)

    @property
    def is_live(self):
        """Whether the lifetime can still authorize new proxies."""
        return not self._ended


@zope.interface.implementer(interfaces.IInteractionLifetime)
class InteractionLifetime(Lifetime):
    """The lifetime of an interaction.

    This adds the :class:`~zope.security.interfaces.IInteraction`-style
    lifetime methods so that interactions can be observed and ended without
    depending on the security management module.
    """

    def ensure_live(self):
        self.raise_if_ended()

    def add_lifetime_observer(self, wakeup):
        self.add_observer(wakeup)

    def end_lifetime(self):
        return self.end()

    def at_lifetime_end(self, callback):
        self.add_observer(lambda lifetime: callback())
        return callback


class LifetimeChecker:
    """A checker bound to a lifetime and an underlying checker.

    All access is refused with :class:`InteractionEnded` after the lifetime
    ends.  While live, this checker delegates to the wrapped checker without
    changing its behaviour.
    """

    __slots__ = ('_lifetime', '_checker')

    def __init__(self, lifetime, checker):
        self._lifetime = lifetime
        self._checker = checker

    @property
    def lifetime(self):
        return self._lifetime

    @property
    def checker(self):
        return self._checker

    @property
    def get_permissions(self):
        return getattr(self._checker, 'get_permissions', {})

    @property
    def set_permissions(self):
        return getattr(self._checker, 'set_permissions', {})

    def _ensure_live(self):
        self._lifetime.raise_if_ended()

    def check_getattr(self, object, name):
        self._ensure_live()
        return self._checker.check_getattr(object, name)

    def check_setattr(self, object, name):
        self._ensure_live()
        return self._checker.check_setattr(object, name)

    def check(self, object, operation):
        self._ensure_live()
        return self._checker.check(object, operation)

    def permission_id(self, name):
        self._ensure_live()
        return self._checker.permission_id(name)

    def setattr_permission_id(self, name):
        self._ensure_live()
        return self._checker.setattr_permission_id(name)

    def proxy(self, value):
        """Proxy *value*, keeping it bound to this lifetime."""
        self._ensure_live()
        if isinstance(value, Proxy):
            existing = getChecker(value)
            if isinstance(existing, LifetimeChecker):
                existing.lifetime.raise_if_ended()
            return value
        checker = getattr(value, '__Security_checker__', None)
        if checker is None:
            from zope.security.checker import selectChecker
            checker = selectChecker(value)
            if checker is None:
                return value
        if isinstance(checker, LifetimeChecker):
            # An explicitly lifetime-bound checker keeps its own window;
            # do not silently re-authorize it under this lifetime.
            return Proxy(value, checker)
        return Proxy(value, LifetimeChecker(self._lifetime, checker))


def bind_proxy(value, lifetime, checker=None):
    """Return a security proxy for *value* bound to *lifetime*.

    If *value* is a basic object with no checker, it is returned unchanged;
    callers may still pass it along, it just cannot outlive anything.
    """
    from zope.security.checker import selectChecker
    from zope.security.proxy import getObject

    if isinstance(value, Proxy):
        existing = getChecker(value)
        if isinstance(existing, LifetimeChecker):
            existing.lifetime.raise_if_ended()
        if checker is None:
            checker = existing
        value = getObject(value)
    if checker is None:
        checker = getattr(value, '__Security_checker__', None)
        if checker is None:
            checker = selectChecker(value)
            if checker is None:
                return value
    if isinstance(checker, LifetimeChecker):
        checker = checker.checker
    return Proxy(value, LifetimeChecker(lifetime, checker))


__all__ = ['Lifetime', 'InteractionLifetime', 'LifetimeChecker',
           'bind_proxy']
