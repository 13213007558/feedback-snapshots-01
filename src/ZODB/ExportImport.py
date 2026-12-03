##############################################################################
#
# Copyright (c) 2001, 2002 Zope Foundation and Contributors.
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
"""Support for database export and import."""

import logging
import os
import pickle
from io import BytesIO
from tempfile import TemporaryFile

from ZODB._compat import PersistentPickler
from ZODB._compat import Unpickler
from ZODB._compat import _protocol
from ZODB.blob import Blob
from ZODB.interfaces import IBlobStorage
from ZODB.POSException import ExportError
from ZODB.serialize import get_refs
from ZODB.utils import cp
from ZODB.utils import mktemp
from ZODB.utils import oid_repr
from ZODB.utils import p64
from ZODB.utils import u64


logger = logging.getLogger('ZODB.ExportImport')


class ExportScope:
    """A declared purpose and reachability policy for an export.

    An export scope limits which objects are written to an export file
    and records references that reach outside that limit.  Passing no
    scope keeps the historical behavior: every object reachable from
    the exported root is included.

    :param purpose: A short, human readable description of why the
        export is made.  It is carried in the :class:`ExportReport`.

    :param include: Optional callable ``include(oid, obj, depth)``
        returning whether ``obj`` may be written.  ``obj`` is a ghost
        for ``oid`` and may be the root object at ``depth`` 0.

    :param follow: Optional callable ``follow(oid, obj, depth)``
        returning whether references from ``obj`` should be traversed.
        By default references are followed for every included object.

    :param exclude: Optional iterable of oids that must not be
        exported.  It is applied before ``include``.

    ``include``, ``follow`` and ``exclude`` are all optional and may be
    combined.  A reference to an object that is reachable but not
    included is reported as a restricted reference instead of being
    silently dropped.
    """

    def __init__(self, purpose=None, include=None, follow=None,
                 exclude=None):
        self.purpose = purpose
        self.include = include
        self.follow = follow
        self.exclude = frozenset(exclude or ())

    def allows(self, oid, obj, depth):
        if oid in self.exclude:
            return False
        if self.include is None:
            return True
        return self.include(oid, obj, depth)

    def follows(self, oid, obj, depth):
        if self.follow is None:
            return True
        return self.follow(oid, obj, depth)


class ExportReport:
    """What an export actually wrote.

    ``root_oid`` is the oid that was exported.  ``purpose`` is the
    declared purpose of the :class:`ExportScope` (or ``None`` for an
    unrestricted export).  ``included_oids`` is the list of objects
    written to the file.  ``restricted`` is a list of
    :class:`ExcludedReference` entries describing references from
    exported objects to objects that were left out of the export.
    """

    def __init__(self, root_oid, purpose=None):
        self.root_oid = root_oid
        self.purpose = purpose
        self.included_oids = []
        self.restricted = []

    @property
    def restricted_references(self):
        return list(self.restricted)

    def __repr__(self):
        return ('<ExportReport root=%r purpose=%r included=%d restricted=%d>'
                % (self.root_oid, self.purpose, len(self.included_oids),
                   len(self.restricted)))


class ExcludedReference:
    """A reference from an exported object to an object left out.

    ``oid`` is the exporting object.  ``target_oid`` is the object that
    was not exported.  ``class_name`` names the target class when the
    export could determine it.  ``reason`` is ``'restricted'`` when the
    target exists but the scope disallowed it, ``'missing'`` when the
    target could not be loaded, and ``'depth limited'`` when traversal
    stopped before the target.
    """

    def __init__(self, oid, target_oid, class_name=None, reason='restricted'):
        self.oid = oid
        self.target_oid = target_oid
        self.class_name = class_name
        self.reason = reason

    def __eq__(self, other):
        if not isinstance(other, ExcludedReference):
            return NotImplemented
        return (self.oid, self.target_oid, self.class_name, self.reason) == (
            other.oid, other.target_oid, other.class_name, other.reason)

    def __hash__(self):
        return hash((self.oid, self.target_oid, self.class_name, self.reason))

    def __repr__(self):
        return ('<ExcludedReference oid=%s target=%s class=%r reason=%r>'
                % (oid_repr(self.oid), oid_repr(self.target_oid),
                   self.class_name, self.reason))


class ImportReport:
    """What an import actually did and what it could not resolve.

    ``root_oid`` is the newly assigned oid of the exported root (or
    ``None`` for an empty export).  ``imported_oids`` maps original oids
    from the export file to the oids assigned on import.  ``unresolved``
    lists :class:`UnresolvedReference` entries for references from
    imported objects to objects that are not present in the target
    database.
    """

    def __init__(self, root_oid=None):
        self.root_oid = root_oid
        self.imported_oids = {}
        self.unresolved = []

    @property
    def unresolved_references(self):
        return list(self.unresolved)

    def __repr__(self):
        return ('<ImportReport root=%r imported=%d unresolved=%d>'
                % (self.root_oid, len(self.imported_oids),
                   len(self.unresolved)))


class UnresolvedReference:
    """A reference in an imported object that cannot be resolved.

    ``oid`` is the oid assigned to the importing object.  ``target_oid``
    is the oid the reference pointed at in the export file.
    ``class_name`` names the target class when known.  ``reason`` is
    ``'missing'`` when no object with that oid exists in the target
    database, and ``'restricted'`` when the export deliberately omitted
    the target.
    """

    def __init__(self, oid, target_oid, class_name=None, reason='missing'):
        self.oid = oid
        self.target_oid = target_oid
        self.class_name = class_name
        self.reason = reason

    def __eq__(self, other):
        if not isinstance(other, UnresolvedReference):
            return NotImplemented
        return (self.oid, self.target_oid, self.class_name, self.reason) == (
            other.oid, other.target_oid, other.class_name, other.reason)

    def __hash__(self):
        return hash((self.oid, self.target_oid, self.class_name, self.reason))

    def __repr__(self):
        return ('<UnresolvedReference oid=%s target=%s class=%r reason=%r>'
                % (oid_repr(self.oid), oid_repr(self.target_oid),
                   self.class_name, self.reason))


class ExportImport:

    def exportFile(self, oid, f=None, bufsize=64 * 1024, scope=None,
                   report=None):
        """Export the subgraph rooted at ``oid`` to a ``ZEXP`` file.

        ``scope`` is an optional :class:`ExportScope`.  When given, only
        objects it allows are written and it must include the root.
        References from written objects to objects that were not written
        are collected in the report as restricted references.

        ``report`` is an optional :class:`ExportReport` to fill in while
        the file is written.  ``exportFile`` always returns the file
        object; pass a report to inspect what was included and which
        references were restricted.
        """
        root_oid = oid
        describe = scope is not None or report is not None
        if scope is None:
            scope = ExportScope(report and report.purpose)
        if report is None:
            report = ExportReport(root_oid, scope.purpose)
        elif report.purpose is None:
            report.purpose = scope.purpose

        if f is None:
            f = TemporaryFile(prefix="EXP")
            close_on_error = True
        elif isinstance(f, str):
            f = open(f, 'w+b')
            close_on_error = True
        else:
            close_on_error = False
        f.write(b'ZEXP')

        load = self._storage.load
        supports_blobs = IBlobStorage.providedBy(self._storage)
        queue = [(root_oid, 0)]
        visited = set()
        unavailable = set()
        denied = set()
        # original oid -> (pickle, serial, ghost, depth)
        data = {}
        # (referring oid, target oid) -> target class name
        sightings = {}
        while queue:
            oid, depth = queue.pop(0)
            if oid in visited:
                continue
            visited.add(oid)
            try:
                p, serial = load(oid)
            except:  # noqa: E722 do not use bare 'except'
                logger.debug("broken reference for oid %s", repr(oid),
                             exc_info=True)
                unavailable.add(oid)
                continue

            obj = self._reader.getGhost(p)
            if not scope.allows(oid, obj, depth):
                denied.add(oid)
                continue

            data[oid] = (p, serial, obj, depth)
            if not scope.follows(oid, obj, depth):
                continue
            for ref, klass in get_refs(p):
                sightings.setdefault((oid, ref), _class_name(klass))
                if ref not in visited:
                    queue.append((ref, depth + 1))

        if root_oid not in data:
            if close_on_error:
                f.close()
            raise ExportError("The export scope excludes the root object")

        for oid, (p, serial, obj, depth) in data.items():
            report.included_oids.append(oid)
            f.writelines([oid, p64(len(p)), p])
            if supports_blobs and isinstance(obj, Blob):
                blobfilename = self._storage.loadBlob(oid, serial)
                f.write(blob_begin_marker)
                f.write(p64(os.stat(blobfilename).st_size))
                blobdata = open(blobfilename, "rb")
                cp(blobdata, f, bufsize=bufsize)
                blobdata.close()

        f.write(export_end_marker)

        included = set(data)
        reported = set()
        target_classes = {}
        for oid, (p, serial, obj, depth) in data.items():
            for ref, klass in get_refs(p):
                if ref in included:
                    continue
                key = (oid, ref)
                if key in reported:
                    continue
                reported.add(key)
                class_name = sightings.get(key) or _class_name(klass)
                if class_name is None and ref not in target_classes:
                    try:
                        target_classes[ref] = type(
                            self._reader.getGhost(load(ref)[0]))
                    except:  # noqa: E722 do not use bare 'except'
                        target_classes[ref] = None
                if class_name is None:
                    class_name = _class_name(target_classes.get(ref))
                if ref in unavailable:
                    reason = 'missing'
                elif ref in denied:
                    reason = 'restricted'
                else:
                    reason = 'depth limited'
                report.restricted.append(
                    ExcludedReference(oid, ref, class_name, reason))

        if describe:
            _write_manifest(f, report)
        return f

    def importFile(self, f, clue='', customImporters=None, report=None):
        """Import a ``ZEXP`` file into the current transaction.

        Returns the root object that was imported.  ``report`` is an
        optional :class:`ImportReport` to fill in; it receives the oids
        assigned during import and the references that could not be
        resolved in the target database.
        """
        # This is tricky, because we need to work in a transaction!

        if isinstance(f, str):
            with open(f, 'rb') as fp:
                return self.importFile(fp, clue=clue,
                                       customImporters=customImporters,
                                       report=report)

        magic = f.read(4)
        if magic != b'ZEXP':
            if customImporters and magic in customImporters:
                f.seek(0)
                return customImporters[magic](self, f, clue)
            raise ExportError("Invalid export header")

        t = self.transaction_manager.get()
        if clue:
            t.note(clue)

        return_oid_list = []
        self._import = f, return_oid_list, report
        self._register()
        t.savepoint(optimistic=True)
        # Return the root imported object.
        if report is not None:
            report.root_oid = return_oid_list[0] if return_oid_list else None
        if return_oid_list:
            return self.get(return_oid_list[0])
        return None

    def _importDuringCommit(self, transaction, f, return_oid_list,
                            report=None):
        """Import data during two-phase commit.

        Invoked by the transaction manager mid commit.
        Appends one item, the OID of the first object created,
        to return_oid_list.
        """
        oids = {}
        # Original root oid, and references seen per exported record.
        root_ooid = None
        imported = report.imported_oids if report is not None else None
        # imported oid -> [(target original oid, class name)]
        record_refs = {}
        # original oids of records actually present in the export file
        records = set()
        current_refs = None

        # IMPORTANT: This code should be consistent with the code in
        # serialize.py. It is currently out of date and doesn't handle
        # weak references.

        def persistent_load(ooid):
            """Remap a persistent id to a new ID and create a ghost for it."""

            klass = None
            if isinstance(ooid, tuple):
                ooid, klass = ooid

            if not isinstance(ooid, bytes):
                assert isinstance(ooid, str)
                # this happens when all bytes in the oid are < 0x80
                ooid = ooid.encode('ascii')

            if current_refs is not None:
                current_refs.append((ooid, _class_name(klass)))

            if ooid in oids:
                oid = oids[ooid]
            else:
                if klass is None:
                    oid = self._storage.new_oid()
                else:
                    oid = self._storage.new_oid(), klass
                oids[ooid] = oid

            return Ghost(oid)

        while 1:
            header = f.read(16)
            if header == export_end_marker:
                break
            if len(header) != 16:
                raise ExportError("Truncated export file")

            # Extract header information
            ooid = header[:8]
            length = u64(header[8:16])
            data = f.read(length)

            if len(data) != length:
                raise ExportError("Truncated export file")

            if oids:
                oid = oids[ooid]
                if isinstance(oid, tuple):
                    oid = oid[0]
            else:
                oids[ooid] = oid = self._storage.new_oid()
                return_oid_list.append(oid)
                root_ooid = ooid

            if (b'blob' in data and
                    isinstance(self._reader.getGhost(data), Blob)):
                # Blob support

                # Make sure we have a (redundant, overly) blob marker.
                if f.read(len(blob_begin_marker)) != blob_begin_marker:
                    raise ValueError("No data for blob object")

                # Copy the blob data to a temporary file
                # and remember the name
                blob_len = u64(f.read(8))
                blob_filename = mktemp(self._storage.temporaryDirectory())
                blob_file = open(blob_filename, "wb")
                cp(f, blob_file, blob_len)
                blob_file.close()
            else:
                blob_filename = None

            pfile = BytesIO(data)
            unpickler = Unpickler(pfile)
            unpickler.persistent_load = persistent_load
            if report is not None:
                current_refs = []

            newp = BytesIO()
            pickler = PersistentPickler(persistent_id, newp, _protocol)

            pickler.dump(unpickler.load())
            pickler.dump(unpickler.load())
            data = newp.getvalue()

            if report is not None:
                record_refs[oid] = current_refs
                current_refs = None
                imported[ooid] = oid
            records.add(ooid)

            if blob_filename is not None:
                self._storage.storeBlob(oid, None, data, blob_filename,
                                        '', transaction)
            else:
                self._storage.store(oid, None, data, '', transaction)

        if report is not None:
            report.root_oid = imported.get(root_ooid) if root_ooid else None
            manifest = _read_manifest(f, f.tell())
            restricted_reasons = {}
            if manifest is not None:
                for entry in manifest.get('restricted', ()):
                    restricted_reasons[
                        (entry['oid'], entry['target_oid'])] = entry['reason']
            # The manifest uses the original oids from the export file,
            # while record_refs is keyed by the oids assigned on import.
            source_oid = {oid: ooid for ooid, oid in imported.items()}
            # A reference is unresolved when its target oid was not one
            # of the records written to the export file (either because
            # the export scope excluded it or because it is missing).
            # Every record that is present was remapped to a fresh oid
            # on import, so a reference outside that set cannot be
            # satisfied in the target database.
            for oid, refs in record_refs.items():
                for target_ooid, class_name in refs:
                    if target_ooid in records:
                        continue
                    source = source_oid.get(oid)
                    reason = restricted_reasons.get(
                        (source, target_ooid), 'missing')
                    report.unresolved.append(
                        UnresolvedReference(oid, target_ooid, class_name,
                                            reason))


export_end_marker = b'\377' * 16
blob_begin_marker = b'\000BLOBSTART'
manifest_marker = b'\000MANIFEST'


def _write_manifest(f, report):
    """Append a self-description after the end marker.

    Older importers stop reading at the end marker and ignore this
    trailing data.  Current importers read it to tell references that
    were deliberately left out of the export from references that are
    actually missing.
    """
    restricted = [
        {
            'oid': entry.oid,
            'target_oid': entry.target_oid,
            'class_name': entry.class_name,
            'reason': entry.reason,
        }
        for entry in report.restricted
    ]
    manifest = {
        'purpose': report.purpose,
        'included_oids': list(report.included_oids),
        'restricted': restricted,
    }
    payload = pickle.dumps(manifest, _protocol)
    f.write(manifest_marker)
    f.write(p64(len(payload)))
    f.write(payload)


def _read_manifest(f, known_offset):
    """Return the export manifest, or None if the file has none."""
    f.seek(known_offset)
    marker = f.read(len(manifest_marker))
    if marker != manifest_marker:
        f.seek(known_offset)
        return None
    length = u64(f.read(8))
    payload = f.read(length)
    if len(payload) != length:
        return None
    return pickle.loads(payload)


def _class_name(klass):
    """Return a dotted class name for klass pickled reference metadata."""
    if klass is None:
        return None
    if isinstance(klass, tuple):
        module, name = klass
        if isinstance(module, tuple):
            module, name = module
        return "%s.%s" % (module, name)
    module = getattr(klass, '__module__', None)
    name = getattr(klass, '__name__', None)
    if module and name:
        return "%s.%s" % (module, name)
    return str(klass)


class Ghost:
    __slots__ = ("oid",)

    def __init__(self, oid):
        self.oid = oid


def persistent_id(obj):
    if isinstance(obj, Ghost):
        return obj.oid
