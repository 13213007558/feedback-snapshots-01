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
Optional decision credentials for security checks.

This module lets an operator collect an evidence trail explaining *why*
a particular attribute access succeeded while an operation on the object
that access returned was denied.  It is strictly opt-in: when no audit
session is active the security machinery keeps its normal behaviour and
pays essentially no extra cost.

Design constraints
==================

The recorder deliberately stores only decision metadata.  It never keeps
a reference to the checked business object or to any security proxy;
those stay in the call that triggered the check.  Each record therefore
captures, at most:

* the permission name the checker asked the policy to evaluate,
* the *stage* the check happened in (``getattr`` versus ``setattr``),
* the attribute or operation name that was being accessed,
* a lightweight description of the object's type, never the object,
* the policy's boolean decision, and
* the audit session the decision belongs to.

How it hooks in
===============

Both the pure-Python checker and the accelerated C checker end a
permission check by calling
``thread_local.interaction.checkPermission(permission, object)``.  While
an audit session runs, the current interaction is wrapped transparently
so that this single, shared chokepoint is observed without subclassing
either checker (the C checker uses exact type checks, which makes
subclassing fragile).  The stage and the attribute name are carried in a
thread-local :class:`checkContext` that the checker-facing helpers open
for the duration of one check.

Because the interaction wrapper is a transparent proxy, every other
attribute (``participations``, ``add``, ``remove`` ...) and the policy's
own decision are forwarded unchanged, and removing the wrapper on exit
restores the exact default interaction.
"""
import contextlib

from zope.interface import Attribute
from zope.interface import Interface
from zope.interface import implementer

from zope.security._definitions import thread_local
from zope.security.proxy import ProxyPy
from zope.security.proxy import getChecker
from zope.security.proxy import getCheckerPy
from zope.security.proxy import getObject
from zope.security.proxy import getObjectPy


__all__ = [
    'ISecurityCheckRecord',
    'ISecurityAuditSession',
    'SecurityCheckRecord',
    'SecurityAuditSession',
    'AuditedInteraction',
    'AuditingProxy',
    'audit',
    'auditedProxy',
    'checkContext',
    'getAuditSession',
    'getCheckContext',
    'describeObject',
    'GETATTR_STAGE',
    'SETATTR_STAGE',
    'OPERATION_STAGE',
]


# Stages, mirrored as constants so callers never have to spell the raw
# strings and tests can assert on a stable vocabulary.
GETATTR_STAGE = 'getattr'
SETATTR_STAGE = 'setattr'
OPERATION_STAGE = 'operation'

_STAGES = frozenset((GETATTR_STAGE, SETATTR_STAGE, OPERATION_STAGE))


def describeObject(obj):
    """Return a short, side-effect free description of *obj*'s type.

    The object itself is never retained; only its dotted type name and
    its :func:`id` are captured so two otherwise identical types can be
    told apart in a transcript.
    """
    cls = type(obj)
    module = getattr(cls, '__module__', '') or ''
    name = getattr(cls, '__name__', str(cls))
    type_name = '{}.{}'.format(module, name) if module else name
    return '{} at 0x{:x}'.format(type_name, id(obj))


class ISecurityCheckRecord(Interface):
    """One permission decision observed during a security check."""

    session = Attribute("The ISecurityAuditSession this record belongs to.")
    stage = Attribute("Where the check happened (getattr/setattr/operation).")
    name = Attribute("The attribute or operation name being accessed.")
    permission = Attribute("The permission name given to the policy.")
    target = Attribute("A textual description of the checked object's type.")
    allowed = Attribute("The policy's boolean decision.")
    order = Attribute(
        "Monotonic position of this decision within the session.")


class ISecurityAuditSession(Interface):
    """An opt-in collector of :class:`ISecurityCheckRecord` evidence."""

    records = Attribute("The ordered list of recorded decisions.")
    label = Attribute("A human readable label for the session.")

    def record(permission, object, stage, name, allowed):
        """Capture one decision without retaining *object*."""


@implementer(ISecurityCheckRecord)
class SecurityCheckRecord:
    """
    Immutable evidence for a single ``checkPermission`` decision.

    The constructor takes the checked object only long enough to derive a
    textual type description; the reference is dropped immediately.
    """

    __slots__ = ('session', 'stage', 'name', 'permission', 'target',
                 'allowed', 'order')

    def __init__(self, session, stage, name, permission, target, allowed,
                 order):
        self.session = session
        self.stage = stage
        self.name = name
        self.permission = permission
        self.target = target
        self.allowed = allowed
        self.order = order

    def __repr__(self):
        sign = '+' if self.allowed else '-'
        return ('SecurityCheckRecord(#{order} {stage} {name!r} '
                '{sign} {permission!r} on {target})').format(
                    order=self.order, stage=self.stage, name=self.name,
                    sign=sign, permission=self.permission, target=self.target)


@implementer(ISecurityAuditSession)
class SecurityAuditSession:
    """
    A thread local, opt-in collector of permission decisions.

    Sessions nest.  Nested sessions each keep their own records while the
    innermost session is the one that receives live decisions, which lets
    two interleaved requests share the same interaction machinery without
    their credentials bleeding into each other.
    """

    def __init__(self, label=''):
        self.label = label
        self.records = []
        self._counter = 0

    def record(self, permission, object, stage, name, allowed):
        target = describeObject(object)
        self._counter += 1
        entry = SecurityCheckRecord(
            self, stage, name, permission, target, bool(allowed),
            self._counter)
        self.records.append(entry)
        return entry

    def permissions(self):
        """Return the permission names, in the order they were checked."""
        return [entry.permission for entry in self.records]

    def denied(self):
        """Return just the records whose decision was negative."""
        return [entry for entry in self.records if not entry.allowed]

    def __len__(self):
        return len(self.records)

    def __iter__(self):
        return iter(self.records)

    def __repr__(self):
        return 'SecurityAuditSession(label={!r}, records={})'.format(
            self.label, len(self.records))


class _CheckContext:
    """Carries the stage and attribute name of the check in progress."""

    __slots__ = ('stage', 'name')

    def __init__(self, stage, name):
        if stage not in _STAGES:
            raise ValueError('Unknown audit stage: %r' % (stage,))
        self.stage = stage
        self.name = name

    def __repr__(self):
        return 'checkContext(stage={!r}, name={!r})'.format(
            self.stage, self.name)


# Public alias of the small, essentially dataclass-like context object.
checkContext = _CheckContext


def _context_stack():
    return getattr(thread_local, 'security_audit_context', None)


def getCheckContext():
    """Return the current :class:`checkContext`, or ``None``."""
    stack = _context_stack()
    if not stack:
        return None
    return stack[-1]


def _session_stack():
    return getattr(thread_local, 'security_audit_stack', None)


def getAuditSession():
    """Return the active audit session, or ``None`` if auditing is off."""
    stack = _session_stack()
    if not stack:
        return None
    return stack[-1]


@contextlib.contextmanager
def checkContext(stage, name):
    """Mark the stage/name of one check, for the wrapped block only.

    The interaction wrapper reads this when a ``checkPermission`` call
    arrives.  Contexts nest and are restored on exit.
    """
    context = _CheckContext(stage, name)
    stack = getattr(thread_local, 'security_audit_context', None)
    if stack is None:
        stack = []
        thread_local.security_audit_context = stack
    stack.append(context)
    try:
        yield context
    finally:
        stack.pop()
        if not stack:
            try:
                del thread_local.security_audit_context
            except AttributeError:  # pragma: no cover defensive
                pass  # pragma: no cover


class AuditingProxy(ProxyPy):
    """
    A pure-Python security proxy that annotates every real operation with
    the audit context in which it happens.

    It is used only while an audit session is active.  Each attribute read
    opens a :data:`GETATTR_STAGE` context and each attribute assignment a
    :data:`SETATTR_STAGE` context carrying the attribute name, so the
    permission decision observed by :class:`AuditedInteraction` is recorded
    with its true stage and name rather than the generic ``operation``
    fallback.  All enforcement is still performed by the object's own
    checker; this class adds bookkeeping, never new permissions.

    Returned values are re-wrapped through :func:`auditedProxy` so that a
    chain of ``parent.child.method()`` accesses keeps producing evidence.
    """

    def __getattribute__(self, name):
        if name in ('_wrapped', '_checker'):
            return ProxyPy.__getattribute__(self, name)
        with checkContext(GETATTR_STAGE, name):
            value = ProxyPy.__getattribute__(self, name)
        return auditedProxy(value)

    def __setattr__(self, name, value):
        if name in ('_wrapped', '_checker'):
            return ProxyPy.__setattr__(self, name, value)
        with checkContext(SETATTR_STAGE, name):
            return ProxyPy.__setattr__(self, name, value)

    def __setitem__(self, key, value):
        # Item assignment is a write operation checked through
        # ``check_setattr``; give the decision its true stage and name.
        with checkContext(SETATTR_STAGE, '__setitem__'):
            return ProxyPy.__setitem__(self, key, value)


def _unwrap(proxy):
    """Return the target of a C or Python security proxy."""
    if isinstance(proxy, ProxyPy):
        return getObjectPy(proxy)   # pure-Python proxy
    return getObject(proxy)         # accelerated C proxy


def _checker_of(proxy):
    """Return the checker of a security proxy, or ``None`` for a plain
    object."""
    if isinstance(proxy, ProxyPy):
        return getCheckerPy(proxy)
    try:
        return getChecker(proxy)
    except TypeError:
        return None


def auditedProxy(obj):
    """Return an :class:`AuditingProxy` for *obj* while auditing is active.

    Outside an audit session *obj* is returned untouched, so normal
    requests keep using the default (often C accelerated) proxies.  An
    existing auditing proxy is returned as-is to avoid double wrapping.
    Basic, non-proxied types are passed through just like the regular
    :func:`~zope.security.checker.ProxyFactory`.
    """
    if getAuditSession() is None:
        return obj
    if isinstance(obj, AuditingProxy):
        return obj

    checker = _checker_of(obj)
    if checker is None:
        # No checker (a "rock"/basic type or an un-proxied object): there
        # is no security decision to observe, mirror ProxyFactory.
        return obj

    target = _unwrap(obj)
    return AuditingProxy(target, checker)


class AuditedInteraction:
    """
    Transparent wrapper around an interaction that records permission
    decisions and otherwise delegates everything.

    Only :meth:`checkPermission` is intercepted; every other attribute is
    forwarded to the wrapped interaction, including its participations and
    management methods.  The original interaction is available as
    :attr:`wrapped` and is restored verbatim when auditing ends.
    """

    __slots__ = ('_wrapped',)

    def __init__(self, interaction):
        self._wrapped = interaction

    @property
    def wrapped(self):
        """The original, un-wrapped interaction."""
        return self._wrapped

    def checkPermission(self, permission, object):
        interaction = self._wrapped
        allowed = interaction.checkPermission(permission, object)

        session = getAuditSession()
        if session is not None:
            context = getCheckContext()
            stage = context.stage if context is not None else OPERATION_STAGE
            name = context.name if context is not None else None
            session.record(permission, object, stage, name, allowed)
        return allowed

    def __getattr__(self, name):
        return getattr(self._wrapped, name)

    def __setattr__(self, name, value):
        if name == '_wrapped':
            super().__setattr__(name, value)
        else:
            setattr(self._wrapped, name, value)

    def __repr__(self):
        return 'AuditedInteraction({!r})'.format(self._wrapped)


def _wrap_current_interaction():
    interaction = getattr(thread_local, 'interaction', None)
    if interaction is None or isinstance(interaction, AuditedInteraction):
        return None
    wrapper = AuditedInteraction(interaction)
    thread_local.interaction = wrapper
    return interaction


def _unwrap_current_interaction(original):
    if original is None:
        return
    current = getattr(thread_local, 'interaction', None)
    if isinstance(current, AuditedInteraction) and \
            current._wrapped is original:
        thread_local.interaction = original


@contextlib.contextmanager
def audit(label=''):
    """Enable decision credentials for the body of the ``with`` block.

    On entry the current interaction (if any) is wrapped transparently;
    on exit it is restored exactly, turning auditing back off.  Nested
    audits reuse the existing wrapper and simply push another session, so
    interleaved requests each get their own credentials while sharing the
    same wrapped interaction.  No business data or proxies are retained.
    """
    sessions = getattr(thread_local, 'security_audit_stack', None)
    if sessions is None:
        sessions = []
        thread_local.security_audit_stack = sessions

    original = _wrap_current_interaction()
    session = SecurityAuditSession(label)
    sessions.append(session)
    try:
        yield session
    finally:
        sessions.pop()
        _unwrap_current_interaction(original)
        if not sessions:
            for attr in ('security_audit_stack', 'security_audit_context'):
                try:
                    delattr(thread_local, attr)
                except AttributeError:
                    pass


try:
    from zope.testing.cleanup import addCleanUp
except ImportError:  # pragma: no cover
    pass
else:
    def _clear_audit_state():
        for attr in (
                'security_audit_stack',
                'security_audit_context',
        ):
            try:
                delattr(thread_local, attr)
            except AttributeError:
                pass
        # Restore a possibly still-wrapped interaction to its original.
        interaction = getattr(thread_local, 'interaction', None)
        if isinstance(interaction, AuditedInteraction):
            thread_local.interaction = interaction._wrapped

    addCleanUp(_clear_audit_state)
