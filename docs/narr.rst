===========================
 Overview and Introduction
===========================

.. currentmodule:: zope.security.interfaces

The Security framework provides a generic mechanism to implement security
policies on Python objects.  This introduction provides a tutorial of the
framework explaining concepts, design, and going through sample usage from the
perspective of a Python programmer using the framework outside of Zope.

Definitions
===========

Principal
---------

A generalization of a concept of a :class:`user <IPrincipal>`. Further
specializations include :class:`groups of users <IGroup>` and
principals that :class:`know what groups they belong to
<IGroupAwarePrincipal>`. All of these principals may interact with the system.

Permission
----------

A kind of access, i.e. permission to READ vs. permission to WRITE.
Fundamentally the whole security framework is organized around
checking permissions on objects. Permissions are represented (and
checked) as strings, with the exception of :data:`a constant
<zope.security.checker.CheckerPublic>` that has the special meaning of
"public", i.e., no checking needs to be done.

There are :class:`permission objects <IPermission>` that can be
registered as zope.component utilities for validation, introspection,
and producing :func:`lists of available permissions
<zope.security.permission.PermissionVocabulary>` to help users assign
them to objects.

Purpose
=======

The security framework's primary purpose is to guard and check access to
Python objects.  It does this by providing mechanisms for explicit and
implicit security checks on attribute access for objects.  Attribute names are
mapped onto permission names when checking access and the implementation of
the security check is defined by the security policy, which receives the
object, the permission name, and an interaction.

Interactions are objects that represent the use of the system by one or more
principals.  An interaction contains a list of participations, which
represents the way a single principal participates in the interaction.  An
HTTP request is one example of a participation.

Its important to keep in mind that the policy provided is just a default, and
it can be substituted with one which doesn't care about principals or
interactions at all.

Framework Components
====================

Low Level Components
--------------------

These components provide the infrastructure for guarding attribute access and
providing hooks into the higher level security framework.

Checkers
~~~~~~~~

A :class:`checker <IChecker>` is associated
with an object kind, and provides the hooks that map attribute checks
onto permissions deferring to the security manager (which in turn
defers to the policy) to perform the check.

Additionally, checkers provide for creating proxies of objects associated with
the checker.

There are several implementation variants of checkers, such as checkers that
grant access based on attribute names.

Proxies
~~~~~~~

:class:`Wrappers around Python objects <zope.security.proxy.Proxy>`
that implicitly guard access to their wrapped contents by delegating
to their associated checker. Proxies are also viral in nature, in that
values returned by proxies are also proxied.

High Level Components
=====================

Security Management
-------------------

Provides accessors for :class:`setting up interactions
<IInteractionManagement>` and the :class:`global security policy
<ISecurityManagement>`.

:class:`Interaction <zope.security.interfaces.IInteraction>`
------------------------------------------------------------

An :class:`interaction <IInteraction>` represents zero or more
principals manipulating or viewing (interacting with) the system.

Interactions also provide :func:`a single method
<IInteraction.checkPermission>` that accepts the object and the
permission of the access being checked and is used to implement the
application logic for the security framework.

Participation
-------------

Stores information about a single principal :class:`participating
<zope.security.interfaces.IParticipation>` in the :class:`interaction
<zope.security.interfaces.IInteraction>`.

Security Policy
---------------

A :class:`security policy <ISecurityPolicy>` is used to create the
interaction that will ultimately be responsible for security checking.

Optional Decision Credentials
=============================

Suppose a support ticket asks why an attribute access succeeded while the
returned object could not be operated on.  :mod:`zope.security.audit`
provides optional, opt-in decision credentials to answer that question
from the real interaction, without changing the security behaviour.

The mechanics are intentionally narrow:

* A permission check only reaches the policy when the checker maps the
  accessed name to a real permission.  Public names and names available
  by default short-circuit and produce no record.
* Both the pure-Python and the accelerated C checkers finish such a check
  by calling ``interaction.checkPermission(permission, object)``.  While
  an :class:`~zope.security.audit.audit` session runs, the current
  interaction is wrapped transparently so this single, shared chokepoint
  is observed.
* Each :class:`~zope.security.audit.SecurityCheckRecord` stores the
  permission name, the *stage* (``getattr`` versus ``setattr``), the
  attribute or operation name, the policy's boolean verdict and a textual
  description of the target's type.  The business object and its security
  proxy stay in the originating call and are never retained by the audit
  layer.

A typical comparison runs two interleaved requests against a parent that
exposes a child.  Both principals may hold the read permission on the
parent, while only one holds the permission required to operate on the
returned child::

    from zope.security import audit
    from zope.security.checker import Checker, ProxyFactory
    from zope.security.management import newInteraction, endInteraction
    from zope.security.testing import Principal, Participation

    # parent.child needs zope.View; child.render needs zope.Edit.
    newInteraction(Participation(Principal(principal_id)))
    try:
        with audit.audit(label) as session:
            root = audit.auditedProxy(ProxyFactory(parent))
            child = root.child          # read of the parent attribute
            child.render()              # operation on the returned child
    finally:
        endInteraction()

The two sessions share the same permission vocabulary and the same
wrapped interaction, but keep independent records.  The transcript shows
the shared ``zope.View`` decision granted in both requests and the
diverging verdict on ``zope.Edit``: allowed for the privileged request,
:class:`~zope.security.interfaces.Unauthorized` for the other.  Leaving
the ``with`` block unwraps the interaction, restoring the exact default
interaction and turning auditing back off.

