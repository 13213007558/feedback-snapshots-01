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
Side-effect free permission previews.

A management panel often needs to explain which attributes of a security
proxied object a user may read or modify *before* anything is read.  The
helpers re-exported here ask the proxy's actual checker and the current
interaction for a decision, without calling a business getter, walking a
business traversal or changing the object.

The result is a :class:`~zope.security.checker.PermissionPreview` with one
of three states:

``allowed``
    The checked name itself is directly permitted.

``denied``
    The checker (and the current interaction) explicitly denies the name,
    including accesses attempted after the interaction ended.

``deferred``
    The decision needs a value that has not been obtained yet, typically a
    child object whose own checker is chosen only when it is read.  A
    deferred result is never treated as an allow.

.. versionadded:: 8.6
"""
from zope.security.checker import PermissionPreview
from zope.security.checker import PreviewStatus
from zope.security.checker import previewAccess
from zope.security.checker import previewAttribute
from zope.security.checker import previewAttributes
from zope.security.checker import previewPath
from zope.security.checker import previewPermissions


__all__ = [
    'PermissionPreview',
    'PreviewStatus',
    'previewAccess',
    'previewAttribute',
    'previewAttributes',
    'previewPath',
    'previewPermissions',
]
