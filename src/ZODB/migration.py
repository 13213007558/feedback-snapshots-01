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
# FOR A PARTICULAR PURPOSE
#
##############################################################################
"""Managed type migration for importing old object archives.

When classes are moved between modules (for example, classes in an old
ZODB archive now live in a different package), the records in the archive
still carry the original ``module.class`` names.  A :class:`TypeMapper`
holds the explicit mapping from those legacy names to the classes that
should be used in the target database.

The mapper is used in two cooperating ways while an export stream is
imported:

* :meth:`TypeMapper.find_global` replaces the pickle's global lookup so an
  explicitly mapped legacy class is rewritten to its target class.  Types
  without an explicit mapping fall through to the connection's normal
  class factory, preserving the existing behaviour.

* :meth:`TypeMapper.record_unmappable` is used during a validation pass
  (which never writes anything) to discover every type that can neither be
  mapped nor resolved.  The collected result lets the import fail as a
  single unit instead of leaving a half-written object chain.
"""

import importlib

from ZODB import broken


def _dotted(module, name):
    return "%s.%s" % (module, name)


def resolve_dotted(dotted_name):
    """Resolve a dotted ``"package.module.attr"`` name to an object.

    The attribute part may itself be dotted.  Raises
    :class:`ImportError` or :class:`AttributeError` if it cannot be found.
    """
    module_name, _, attr_path = dotted_name.rpartition('.')
    if not module_name:
        raise ImportError("Not a dotted name: %r" % dotted_name)
    module = importlib.import_module(module_name)
    obj = module
    for part in attr_path.split('.'):
        obj = getattr(obj, part)
    return obj


class TypeMapper:
    """Map legacy class names to target classes during an import.

    :param type_mapping: Mapping of legacy dotted names (``"old.module.Old"``)
        to either target classes or dotted names of target classes
        (``"new.module.New"``).  ``None`` or an empty mapping means no
        migration is configured and resolution behaves exactly like the
        default class factory.
    :param default_factory: The connection's normal class factory, called as
        ``factory(connection, module, name)`` for names that have no explicit
        mapping.
    """

    def __init__(self, type_mapping=None, default_factory=None):
        self._raw_mapping = dict(type_mapping or {})
        self._mapping = {}
        self._resolve_targets()
        self.default_factory = default_factory

    def _resolve_targets(self):
        for legacy, target in self._raw_mapping.items():
            if isinstance(target, str):
                target = resolve_dotted(target)
            self._mapping[legacy] = target

    @property
    def mapping(self):
        """Read-only view of the resolved legacy-name -> target class map."""
        return dict(self._mapping)

    def mapped_name(self, module, name):
        """Return the target class for a legacy name, or ``None``."""
        return self._mapping.get(_dotted(module, name))

    def _default(self, connection, module, name):
        if self.default_factory is not None:
            return self.default_factory(connection, module, name)
        return broken.find_global(module, name)

    def find_global(self, connection, module, name):
        """Resolve a pickle global, applying the explicit mapping first.

        Unmapped names go through the default class factory, which returns a
        broken class for types that cannot be resolved.
        """
        target = self.mapped_name(module, name)
        if target is not None:
            return target
        return self._default(connection, module, name)

    def is_broken(self, klass):
        """Tell whether *klass* is a broken placeholder."""
        return isinstance(klass, type) and issubclass(klass, broken.Broken)

    def validate(self, connection, module, name):
        """Resolve a global and report legacy names that cannot be mapped.

        Returns a ``(klass, unmappable_name)`` tuple.  ``unmappable_name`` is
        ``None`` when the type can be used, otherwise it is the dotted legacy
        name that has neither an explicit mapping nor a resolvable class.
        """
        target = self.mapped_name(module, name)
        if target is not None:
            return target, None
        klass = self._default(connection, module, name)
        if self.is_broken(klass):
            return klass, _dotted(module, name)
        return klass, None
