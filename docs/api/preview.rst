=============================
 zope.security.preview
=============================

.. currentmodule:: zope.security.preview

.. automodule:: zope.security.preview

Usage
=====

The helpers are re-exported from :mod:`zope.security.preview` and are also
available as :func:`zope.security.previewAccess`,
:func:`zope.security.previewPermissions` and
:class:`zope.security.PreviewStatus`.

The preview asks the proxy's actual checker and the current interaction for
a decision, without calling an attribute getter, walking a business
traversal or modifying the object::

   >>> from zope.security.checker import Checker
   >>> from zope.security.checker import ProxyFactory
   >>> from zope.security.preview import PreviewStatus
   >>> from zope.security.preview import previewAccess
   >>> from zope.security.preview import previewPath

   >>> class Document:
   ...     def __init__(self):
   ...         self.views = 0
   ...     @property
   ...     def title(self):
   ...         self.views += 1
   ...         return 'Report'
   ...     child = None

   >>> checker = Checker({'title': 'zope.View', 'child': 'zope.View'},
   ...                   {'title': 'zope.Edit'})
   >>> document = Document()
   >>> proxy = ProxyFactory(document, checker)
   >>> previewAccess(proxy, 'title').status
   <PreviewStatus.ALLOWED: 'allowed'>
   >>> document.views
   0

A name the checker forbids is reported as denied, whether or not an
interaction is currently active::

   >>> previewAccess(proxy, 'missing').status
   <PreviewStatus.DENIED: 'denied'>

A path whose later segment needs a child object that has not been read is
reported as deferred; its parent's allow is not widened to the child::

   >>> previewPath(proxy, ('child', 'title')).status
   <PreviewStatus.DEFERRED: 'deferred'>

The permission id the checker consulted is retained on every result::

   >>> previewAccess(proxy, 'title').permission
   'zope.View'

Batch helpers
=============

:func:`previewPermissions` reports every name declared in the checker (or a
requested subset) as an ordered mapping, and :func:`previewAttributes`
reports a list of names.  Neither reads business values.
