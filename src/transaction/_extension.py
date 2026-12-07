############################################################################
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
############################################################################
"""Field ownership for transaction extension metadata.

The extension dictionary (``Transaction.extension`` and the legacy
``Transaction._extension`` alias) is written by both the application and
the data managers joined to a transaction, and a data manager acting as
an archiver may persist those markers together with the commit.  This
module adds an explicit ownership layer on top of the plain dictionary:

* A field name can be *declared* by exactly one party, identified by an
  owner string (for example ``"application"`` or a data manager name).
  Once declared, a declaration by a different party raises
  `~transaction.interfaces.ExtensionFieldConflict`: a name already
  claimed by one party cannot be taken over by another.
* A declaration carries an archival classification.  Only fields declared
  with ``archivable=True`` are returned by
  :meth:`transaction.interfaces.ITransaction.approvedExtensionMarkers`
  and :meth:`transaction.interfaces.ITransaction.archivableExtension`,
  i.e. only those markers are handed to an archiver.  Fields marked
  ``archivable=False`` stay local to the current application/transaction.
* `OwnedExtensionDict` is a ``dict`` subclass that routes every legacy
  dictionary write entry (``extension[name] = value``, ``update``,
  ``setdefault``, deletion and bulk ``_extension = {...}`` replacement)
  through the same ownership adjudication.  An unattributed legacy write
  to an already declared name is rejected with
  `~transaction.interfaces.ExtensionOwnershipError`, so a pre-commit hook
  cannot bypass the ownership rules by mutating the dictionary directly.
  Entries that existed before any declaration are recorded as legacy
  (unclaimed) markers and default to non-archivable until a party
  explicitly adopts them through a declaration.

The module is intentionally independent of `transaction._transaction`
so that the registry can be reused and tested on its own.
"""

from collections.abc import Mapping
from typing import Any
from typing import NamedTuple
from typing import Optional

from transaction.interfaces import ExtensionFieldConflict
from transaction.interfaces import ExtensionOwnershipError


class ExtensionField:
    """Ownership and archival classification of one extension name.

    Instances are created by `ExtensionOwnershipRegistry.declare` and
    attached to the registry.  They are value objects: the current value
    of the field lives in the transaction's extension dictionary.
    """

    __slots__ = ("name", "owner", "archivable", "source")

    def __init__(self, name, owner, archivable=False, source="declared"):
        self.name = name
        #: Identifier of the party that claimed the name.
        self.owner = owner
        #: Whether the field is approved to be handed to an archiver.
        self.archivable = bool(archivable)
        #: How the claim came into being (``"declared"`` or
        #: ``"declared+legacy"`` when an old dictionary entry was adopted).
        self.source = source

    def marker(self, value):
        """Return an `ExtensionMarker` carrying the current *value*."""
        return ExtensionMarker(
            name=self.name,
            value=value,
            owner=self.owner,
            archivable=self.archivable,
            source=self.source,
        )

    def __repr__(self):
        return (
            "ExtensionField(name={!r}, owner={!r}, archivable={!r}, "
            "source={!r})".format(
                self.name, self.owner, self.archivable, self.source
            )
        )

    def __eq__(self, other):
        if not isinstance(other, ExtensionField):
            return NotImplemented
        return (
            self.name == other.name
            and self.owner == other.owner
            and self.archivable == other.archivable
            and self.source == other.source
        )


class ExtensionMarker(NamedTuple):
    """A queryable extension marker: a name, its current value and
    its ownership/archival decision."""

    name: str
    value: Any
    owner: Optional[str]
    archivable: bool
    source: str


class ExtensionOwnershipRegistry:
    """Tracks declared field owners and legacy (unclaimed) entries.

    The registry is owned by a `~transaction._transaction.Transaction`
    and shared by its `OwnedExtensionDict` so that every write path is
    adjudicated against the same ownership state.
    """

    def __init__(self):
        # Declared names -> ExtensionField.
        self._fields = {}
        # Names seen through legacy dictionary writes before declaration.
        self._legacy_names = set()

    def declare(self, name, owner, archivable=False):
        """Claim *name* for *owner*.

        Re-declaring the same name by the same owner is idempotent and
        updates the archival classification.  A different owner is a
        takeover attempt and raises
        `~transaction.interfaces.ExtensionFieldConflict`.
        """
        existing = self._fields.get(name)
        if existing is not None:
            if existing.owner != owner:
                raise ExtensionFieldConflict(
                    "Extension field {!r} is already declared by party "
                    "{!r}; party {!r} cannot take it over.".format(
                        name, existing.owner, owner
                    )
                )
            existing.archivable = bool(archivable)
            return existing

        source = (
            "declared+legacy" if name in self._legacy_names else "declared"
        )
        record = ExtensionField(
            name, owner, archivable=archivable, source=source
        )
        self._fields[name] = record
        self._legacy_names.discard(name)
        return record

    def note_legacy_write(self, name):
        """Record *name* as an unclaimed legacy dictionary entry."""
        if name not in self._fields:
            self._legacy_names.add(name)

    def check_legacy_write(self, name):
        """Adjudicate an unattributed write through the old dict entry.

        Legacy writes to names that have not been declared remain allowed
        (backward compatibility) and mark the name as legacy.  A legacy
        write to a declared name is rejected: the raw dictionary entry
        cannot attribute the writer and must not be able to overwrite a
        field owned by another party.
        """
        record = self._fields.get(name)
        if record is not None:
            raise ExtensionOwnershipError(
                "Extension field {!r} is owned by party {!r} and cannot "
                "be written through the legacy dictionary entry; use "
                "setExtendedInfo(name, value, owner={!r}) or an "
                "owner-scoped extension view.".format(
                    name, record.owner, record.owner
                )
            )
        self.note_legacy_write(name)

    def check_attributed_write(self, name, owner):
        """Adjudicate a write attributed to *owner*.

        The name must have been declared by exactly *owner*.  Returns the
        matching `ExtensionField`.
        """
        record = self._fields.get(name)
        if record is None:
            raise ExtensionOwnershipError(
                "Extension field {!r} has not been declared by any party; "
                "call declareExtensionField({!r}, {!r}, ...) before "
                "writing it as party {!r}.".format(name, name, owner, owner)
            )
        if record.owner != owner:
            raise ExtensionOwnershipError(
                "Extension field {!r} is owned by party {!r}; party {!r} "
                "cannot write it.".format(name, record.owner, owner)
            )
        return record

    def check_legacy_delete(self, name):
        """Adjudicate deletion through the old dict entry."""
        record = self._fields.get(name)
        if record is not None:
            raise ExtensionOwnershipError(
                "Extension field {!r} is owned by party {!r} and cannot "
                "be removed through the legacy dictionary entry.".format(
                    name, record.owner
                )
            )

    def get(self, name):
        """Return the `ExtensionField` for a declared name, or ``None``."""
        return self._fields.get(name)

    def classify(self, name):
        """Return ``(owner, archivable, source)`` for any dictionary key."""
        record = self._fields.get(name)
        if record is not None:
            return record.owner, record.archivable, record.source
        if name in self._legacy_names:
            return None, False, "legacy-dict"
        # A key present in the mapping but unknown to the registry is
        # treated as an unclaimed legacy entry (defensive fallback).
        return None, False, "legacy-dict"

    def names(self):
        """Return the declared field names in declaration order."""
        return list(self._fields)

    def records(self):
        """Return all declared `ExtensionField` records."""
        return list(self._fields.values())

    def is_archivable(self, name):
        record = self._fields.get(name)
        return record is not None and record.archivable


class OwnedExtensionDict(dict):
    """Dictionary storing transaction extension markers.

    This is a plain ``dict`` subclass so existing consumers (including
    storages that pickle or JSON-serialize ``transaction.extension``)
    keep working, while every mutating entry point is routed through an
    `ExtensionOwnershipRegistry`.
    """

    def __init__(self, registry, *args, **kwargs):
        self._ownership_registry = registry
        super().__init__()
        if args or kwargs:
            self.update(*args, **kwargs)

    def _registry(self):
        # Pickle/copy restore dictionary items through __setitem__ before
        # the instance __dict__ (and thus the registry reference) is
        # restored.  A lazily created registry keeps those writes adjudicated
        # and is replaced by the restored registry afterwards.
        registry = self.__dict__.get("_ownership_registry")
        if registry is None:
            registry = ExtensionOwnershipRegistry()
            self.__dict__["_ownership_registry"] = registry
        return registry

    def __setitem__(self, name, value):
        self._registry().check_legacy_write(name)
        super().__setitem__(name, value)

    def __delitem__(self, name):
        self._registry().check_legacy_delete(name)
        super().__delitem__(name)

    def update(self, *args, **kwargs):
        # dict.update() inserts through the C API and would bypass the
        # overridden __setitem__; route every pair explicitly so bulk
        # legacy updates participate in the ownership decision.
        if len(args) > 1:
            raise TypeError(
                "update expected at most 1 positional argument, got {}".format(
                    len(args)
                )
            )
        if args:
            other = args[0]
            if hasattr(other, "keys"):
                for name in other.keys():
                    self[name] = other[name]
            else:
                for name, value in other:
                    self[name] = value
        for name, value in kwargs.items():
            self[name] = value

    def setdefault(self, name, default=None):
        try:
            return self[name]
        except KeyError:
            self[name] = default
            return default

    def set_owned(self, name, value, owner):
        """Set *name* after verifying *owner* owns the declared field."""
        self._registry().check_attributed_write(name, owner)
        dict.__setitem__(self, name, value)
        return value

    def delete_owned(self, name, owner):
        """Delete *name* after verifying *owner* owns the declared field."""
        self._registry().check_attributed_write(name, owner)
        dict.__delitem__(self, name)

    def __copy__(self):
        # Copy the raw items through the C dict API so reconstruction does
        # not re-adjudicate the entries against the same registry.
        clone = OwnedExtensionDict(self._ownership_registry)
        dict.update(clone, self)
        return clone

    def __deepcopy__(self, memo):
        import copy

        clone = OwnedExtensionDict(
            copy.deepcopy(self._ownership_registry, memo)
        )
        for name, value in self.items():
            dict.__setitem__(clone, name, copy.deepcopy(value, memo))
        return clone


class OwnerExtensionView(Mapping):
    """Owner-scoped mapping view over a transaction's extension dict.

    Writes through the view are attributed to *owner* and therefore
    enforce the ownership declaration instead of using the unattributed
    legacy dictionary entry.
    """

    def __init__(self, transaction, owner):
        self._transaction = transaction
        self.owner = owner

    def __getitem__(self, name):
        return self._transaction.extension[name]

    def __setitem__(self, name, value):
        self._transaction.setExtendedInfo(name, value, owner=self.owner)

    def __delitem__(self, name):
        self._transaction._deleteExtendedInfo(name, owner=self.owner)

    def __iter__(self):
        return iter(self._transaction.extension)

    def __len__(self):
        return len(self._transaction.extension)

    def __repr__(self):
        return "OwnerExtensionView(owner={!r})".format(self.owner)
