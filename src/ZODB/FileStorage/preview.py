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
"""Read-only preview of a FileStorage pack.

A pack removes object revisions and blob files.  Before such a
destructive maintenance step is approved, compliance staff need to
know which versions and external blob files remain inside the
approval window and which ones the pack would discard.

The preview is computed by the same scanning code that the real
packer uses.  It does not create a ``.pack`` file, rename anything,
or touch the blob directory.  It records the storage head (last
transaction id and file size) it observed.  A later real pack
requested through the preview runs against the current storage head;
any difference is reported in :class:`PackResult` rather than being
applied silently.
"""

import os
import time

from persistent.TimeStamp import TimeStamp

from ZODB.blob import is_blob_record
from ZODB.FileStorage.format import CorruptedDataError
from ZODB.FileStorage.format import FileStorageFormatter
from ZODB.utils import z64


__all__ = [
    'BlobInfo',
    'PackPreview',
    'PackPreviewError',
    'PackPreviewMismatch',
    'PackResult',
    'PreviewClosedError',
    'VersionInfo',
]


class PackPreviewError(Exception):
    """Base class for pack preview errors."""


class PreviewClosedError(PackPreviewError):
    """The preview was created by a storage that has since closed."""


class PackPreviewMismatch(PackPreviewError):
    """The real pack cannot be performed against the previewed storage."""

    def __init__(self, reason, message, preview=None):
        super().__init__(message)
        self.reason = reason
        self.preview = preview


class VersionInfo:
    """One object version that is part of the approval window.

    ``oid`` and ``tid`` identify the version.  ``size`` is the length
    of the stored record.  ``blob`` says whether the record is a blob
    reference.  Whether the version can actually be loaded is checked
    after a pack, not while planning it.
    """

    __slots__ = ('oid', 'tid', 'size', 'blob')

    def __init__(self, oid, tid, size, blob):
        self.oid = oid
        self.tid = tid
        self.size = size
        self.blob = blob

    def __eq__(self, other):
        if not isinstance(other, VersionInfo):
            return NotImplemented
        return (self.oid, self.tid, self.size, self.blob) == (
            other.oid, other.tid, other.size, other.blob)

    def __hash__(self):
        return hash((self.oid, self.tid))

    def __repr__(self):
        return ('VersionInfo(oid={}, tid={}, size={}, '
                'blob={})').format(
                    self.oid.hex(), self.tid.hex(), self.size, self.blob)


class BlobInfo:
    """One external blob file that is part of the approval window.

    ``path`` is the live location of the committed blob file at the
    time the item was observed.  ``exists`` records whether that file
    was present then.  A pack removes files it no longer needs.
    """

    __slots__ = ('oid', 'tid', 'path', 'exists')

    def __init__(self, oid, tid, path, exists):
        self.oid = oid
        self.tid = tid
        self.path = path
        self.exists = exists

    def __eq__(self, other):
        if not isinstance(other, BlobInfo):
            return NotImplemented
        return (self.oid, self.tid, self.path) == (
            other.oid, other.tid, other.path)

    def __hash__(self):
        return hash((self.oid, self.tid))

    def __repr__(self):
        return 'BlobInfo(oid={}, tid={}, exists={}, path={!r})'.format(
            self.oid.hex(), self.tid.hex(), self.exists, self.path)


class PackResult:
    """Outcome of a real pack requested through a :class:`PackPreview`.

    ``changed`` lists every difference between the previewed plan and
    the pack that actually ran.  Possible values are:

    ``"head-changed"``
        The storage head was not the one the preview observed.
    ``"candidates-added"``
        Versions were committed after the preview that are visible in
        the approval window of the real pack.
    ``"blobs-added"``
        Blob files were added after the preview.
    ``"removal-changed"``
        The set of versions the pack removes is not the previewed set.
    ``"redundant-pack"``
        The packer found nothing to do and no pack was performed.
    ``"retained-version-lost"`` / ``"retained-blob-lost"``
        A version or file that the preview expected to keep is not
        loadable/absent after the pack.  This only happens on a
        genuine bug or external interference.

    ``removed_versions`` and ``kept_versions`` are verified after the
    pack by trying to load each version; ``removed_blobs`` and
    ``kept_blobs`` are verified by checking the live path.  This ties
    the report to what can actually be opened.  ``added_versions`` and
    ``added_blobs`` are candidates that appeared after the preview and
    were part of the real pack's window.  ``applied`` is False when
    the packer decided that no pack was needed.
    """

    def __init__(self, preview, changed, applied, packed_size,
                 removed_versions, kept_versions, removed_blobs,
                 kept_blobs, added_versions, added_blobs):
        self.preview = preview
        self.changed = tuple(changed)
        self.applied = applied
        self.packed_size = packed_size
        self.removed_versions = tuple(removed_versions)
        self.kept_versions = tuple(kept_versions)
        self.removed_blobs = tuple(removed_blobs)
        self.kept_blobs = tuple(kept_blobs)
        self.added_versions = tuple(added_versions)
        self.added_blobs = tuple(added_blobs)

    def __repr__(self):
        return (
            '<PackResult changed={} applied={} packed={} '
            'removed_versions={} kept_versions={} removed_blobs={} '
            'kept_blobs={}>'.format(
                self.changed, self.applied, self.packed_size,
                len(self.removed_versions), len(self.kept_versions),
                len(self.removed_blobs), len(self.kept_blobs)))

    @property
    def drifted(self):
        """True when the actual pack differed from the preview."""
        return bool(self.changed)


class PackPreview:
    """A read-only snapshot of a pack's approval window.

    Instances are returned by :meth:`FileStorage.preview_pack
    <ZODB.FileStorage.FileStorage.FileStorage.preview_pack>` and
    should not be constructed directly.

    ``versions`` and ``blobs`` are the candidates that the pack would
    keep: current versions as of ``pack_time`` and every version
    committed later.  ``removed_versions`` and ``removed_blobs`` are
    the candidates the pack would discard.  ``BlobInfo.exists`` says
    whether the external file was present when the plan was built;
    version loadability is verified after a real pack.
    """

    def __init__(self, storage, pack_time, stop, gc, referencesf,
                 head_tid, file_size, versions, removed_versions,
                 blobs, removed_blobs, redundant, blob_helper,
                 perform_pack):
        self._storage = storage
        self._referencesf = referencesf
        self._blob_helper = blob_helper
        self._perform_pack = perform_pack
        self.pack_time = pack_time
        self.stop = stop
        # ``gc`` is passed back to the real pack unchanged.
        self.gc = gc
        self.head_tid = head_tid
        self.file_size = file_size
        self.redundant = redundant
        self.versions = tuple(versions)
        self.removed_versions = tuple(removed_versions)
        self.blobs = tuple(blobs)
        self.removed_blobs = tuple(removed_blobs)
        self._applied = False

    def __repr__(self):
        return (
            '<PackPreview time={!r} head={} versions={} blobs={} '
            'removed_versions={} removed_blobs={}>'.format(
                self.pack_time,
                self.head_tid.hex() if self.head_tid else None,
                len(self.versions), len(self.blobs),
                len(self.removed_versions), len(self.removed_blobs)))

    @property
    def versions_ids(self):
        """Return ``{(oid, tid)}`` for the retained candidates."""
        return {(item.oid, item.tid) for item in self.versions}

    @property
    def removed_versions_ids(self):
        """Return ``{(oid, tid)}`` for the removal candidates."""
        return {(item.oid, item.tid) for item in self.removed_versions}

    def head(self):
        """Return the storage's current ``(last_transaction, size)``."""
        self._check_open()
        return _head_of(self._storage)

    def drifted(self):
        """Return ``"head-changed"`` if the head moved, else ``None``."""
        self._check_open()
        if _head_of(self._storage) != (self.head_tid, self.file_size):
            return 'head-changed'
        return None

    def history_for(self, oid, tid):
        """Load the record for one candidate version (read-only).

        Raises ``POSKeyError`` if the version no longer exists.  This
        lets a reviewer compare the previewed candidate with the data
        that is actually still loadable.
        """
        self._check_open()
        return self._storage.loadSerial(oid, tid)

    def open_blob_for(self, oid, tid):
        """Open the live blob file for one candidate (read-only)."""
        self._check_open()
        item = self._blob_item(oid, tid)
        if item is None or not os.path.exists(item.path):
            from ZODB.POSException import POSKeyError
            raise POSKeyError(oid, tid)
        return open(item.path, 'rb')

    def blob_path_for(self, oid, tid):
        """Return the live path for a blob candidate, or ``None``."""
        item = self._blob_item(oid, tid)
        return None if item is None else item.path

    def rescan(self):
        """Recompute the plan at the same pack time, read-only.

        The new preview reflects the storage's current head.  Compare
        it with the original to see exactly which candidates changed.
        """
        self._check_open()
        return _build(
            self._storage, self.pack_time, self.gc, self._referencesf,
            blob_helper=self._blob_helper,
            perform_pack=self._perform_pack)

    def apply(self):
        """Run the real pack and return a :class:`PackResult`.

        The real pack is performed at the previewed pack time against
        the current storage head, never against a cached copy of the
        preview's plan.  All differences are reported in
        :attr:`PackResult.changed`; the ``removed_*`` and ``kept_*``
        fields are taken from the packed file afterwards, so they
        describe what can actually be opened.
        """
        self._check_open()
        if self._applied:
            raise PackPreviewMismatch(
                'already-applied',
                'this preview has already been applied', self)

        changed = []
        if self.redundant:
            changed.append('redundant-pack')
        if _head_of(self._storage) != (self.head_tid, self.file_size):
            changed.append('head-changed')

        current = self.rescan()
        added_versions = _new_items(current.versions, self.versions)
        added_blobs = _new_items(current.blobs, self.blobs)
        if added_versions:
            changed.append('candidates-added')
        if added_blobs:
            changed.append('blobs-added')
        if (current.removed_versions_ids != self.removed_versions_ids or
                _candidate_ids(current.removed_blobs) !=
                _candidate_ids(self.removed_blobs)):
            changed.append('removal-changed')
        if current.redundant and 'redundant-pack' not in changed:
            changed.append('redundant-pack')

        before = _head_of(self._storage)
        self._perform_pack(current)
        after = _head_of(self._storage)
        packed_size = after[1]
        applied = (after[0] != before[0] or after[1] != before[1])
        if not applied and 'redundant-pack' not in changed:
            changed.append('redundant-pack')

        if not applied:
            # The packer found nothing to do.  Observing the file would
            # report every existing record as newly added, so the plan
            # from before the pack is the only meaningful description.
            self._applied = True
            return PackResult(
                self, changed, applied, packed_size,
                (), (), (), (), (), ())

        # Observe what is actually left in the packed file.  This is
        # the authority for the report: a commit that landed between
        # our rescan and the packer still shows up in it.
        remaining = _build(
            self._storage, self.pack_time, self.gc, self._referencesf,
            blob_helper=self._blob_helper,
            perform_pack=self._perform_pack, listing=True)

        late_versions = _new_items(remaining.versions, self.versions)
        late_blobs = _new_items(remaining.blobs, self.blobs)
        if late_versions and 'candidates-added' not in changed:
            changed.append('candidates-added')
        if late_blobs and 'blobs-added' not in changed:
            changed.append('blobs-added')

        candidates = list(self.removed_versions)
        candidates += [
            item for item in current.removed_versions
            if (item.oid, item.tid) not in self.removed_versions_ids]
        candidates += late_versions
        removed_versions = _gone_versions(
            self._storage, candidates)
        kept_versions, lost_versions = _loadable_versions(
            self._storage, remaining.versions)
        if lost_versions:
            changed.append('retained-version-lost')

        blob_candidates = list(self.removed_blobs)
        blob_candidates += [
            item for item in current.removed_blobs
            if (item.oid, item.tid) not in _candidate_ids(self.removed_blobs)]
        blob_candidates += late_blobs
        removed_blobs = _gone_blobs(blob_candidates)
        kept_blobs, lost_blobs = _existing_blobs(remaining.blobs)
        if lost_blobs:
            changed.append('retained-blob-lost')

        if (set(_candidate_ids(removed_versions)) !=
                self.removed_versions_ids or
                set(_candidate_ids(removed_blobs)) !=
                _candidate_ids(self.removed_blobs)):
            if 'removal-changed' not in changed:
                changed.append('removal-changed')

        self._applied = True
        return PackResult(
            self, changed, applied, packed_size,
            removed_versions, kept_versions,
            removed_blobs, kept_blobs,
            [item for item in added_versions + late_versions
             if (item.oid, item.tid) not in _candidate_ids(removed_versions)],
            [item for item in added_blobs + late_blobs
             if (item.oid, item.tid) not in _candidate_ids(removed_blobs)],
        )

    def _blob_item(self, oid, tid):
        for item in self.blobs + self.removed_blobs:
            if item.oid == oid and item.tid == tid:
                return item
        if self._blob_helper is None:
            return None
        return BlobInfo(oid, tid, self._blob_helper.getBlobFilename(oid, tid),
                        False)

    def _check_open(self):
        if getattr(self._storage, '_preview_closed', False):
            raise PreviewClosedError('the previewed storage is closed')


def _new_items(items, old):
    seen = {(item.oid, item.tid) for item in old}
    return [item for item in items if (item.oid, item.tid) not in seen]


def _candidate_ids(items):
    """Return ``{(oid, tid)}`` for a sequence of candidate items."""
    return {(item.oid, item.tid) for item in items}


def _gone_versions(storage, items):
    """Return versions from ``items`` that can no longer be loaded."""
    gone = []
    for item in items:
        if _same(item, gone):
            continue
        try:
            storage.loadSerial(item.oid, item.tid)
        except KeyError:  # POSKeyError
            gone.append(item)
    return gone


def _loadable_versions(storage, items):
    """Return loadable versions and whether any expected version was lost."""
    ok = []
    lost = []
    for item in items:
        try:
            storage.loadSerial(item.oid, item.tid)
        except KeyError:
            lost.append(item)
        else:
            ok.append(item)
    return ok, bool(lost)


def _gone_blobs(items):
    """Return blob files from ``items`` that no longer exist."""
    gone = []
    for item in items:
        if _same(item, gone):
            continue
        if not os.path.exists(item.path):
            gone.append(item)
    return gone


def _existing_blobs(items):
    """Return existing blobs and whether any expected blob is missing."""
    ok = []
    lost = []
    for item in items:
        if os.path.exists(item.path):
            ok.append(item)
        else:
            lost.append(item)
    return ok, bool(lost)


def _same(item, items):
    return any((item.oid, item.tid) == (other.oid, other.tid)
               for other in items)


def _head_of(storage):
    return (storage.lastTransaction(), storage.getSize())


def pack_preview(storage, t, referencesf=None, gc=None, blob_helper=None,
                 perform_pack=None):
    """Build a read-only preview of :meth:`FileStorage.pack`.

    See :meth:`FileStorage.preview_pack
    <ZODB.FileStorage.FileStorage.FileStorage.preview_pack>`.
    """
    if referencesf is None:
        from ZODB.serialize import referencesf as default_referencesf
        referencesf = default_referencesf
    if gc is None:
        gc = storage._pack_gc
    return _build(storage, t, gc, referencesf, blob_helper, perform_pack)


def _build(storage, t, gc, referencesf, blob_helper, perform_pack,
           listing=False):
    """Return a preview; ``listing`` omits plan computation."""
    from ZODB.FileStorage.fspack import GC
    from ZODB.FileStorage.FileStorage import RedundantPackWarning

    stop = TimeStamp(*time.gmtime(t)[:5] + (t % 60,)).raw()
    if stop == b'\0' * 8:
        raise ValueError('invalid pack time')
    with storage._lock:
        head_tid = storage.lastTransaction()
        file_size = storage.getSize()

    scanner = _Scanner(storage, stop, gc, referencesf, blob_helper)
    try:
        if listing:
            scanner.list_remaining()
        else:
            scanner.scan()
    except RedundantPackWarning:
        scanner.redundant = True
    finally:
        scanner.close()

    if perform_pack is None:
        def perform_pack(_preview):
            return storage.pack(t, referencesf, gc=gc)
    return PackPreview(
        storage, t, stop, gc, referencesf, head_tid, file_size,
        scanner.versions, scanner.removed_versions,
        scanner.blobs, scanner.removed_blobs, scanner.redundant,
        blob_helper, perform_pack)


def _always_retained(oid, pos):
    return True


class _Scanner(FileStorageFormatter):
    """Scan a FileStorage the way the real packer does, read-only."""

    def __init__(self, storage, stop, gc, referencesf, blob_helper):
        self._storage = storage
        self._name = storage._file_name
        self._file = open(storage._file_name, 'rb')
        self._stop = stop
        self._gc = bool(gc)
        self._referencesf = referencesf
        self._blob_helper = blob_helper
        self.versions = []
        self.removed_versions = []
        self.blobs = []
        self.removed_blobs = []
        self.redundant = False

    def close(self):
        self._file.close()

    def scan(self):
        from ZODB.FileStorage.fspack import GC
        file = self._file
        file.seek(0, 2)
        eof = file.tell()
        gc = GC(file, eof, self._stop, self._gc, self._referencesf)
        if eof > 4:
            gc.buildPackIndex()
        else:
            gc.packpos = 4
        if self._gc:
            gc.findReachableAtPacktime([z64])
            gc.findReachableFromFuture()
        else:
            gc.reachable = gc.oid2curpos
        self.packpos = gc.packpos
        self._scan_records(gc, file, eof)

    def list_remaining(self):
        """List every record currently in the file (no pack plan).

        Used after a real pack to verify which versions and blob files
        are still loadable, including records written concurrently.
        Everything left in a packed file is retained by definition.
        """
        file = self._file
        file.seek(0, 2)
        eof = file.tell()
        self._scan_forward(4, eof)

    def _scan_records(self, gc, file, eof):
        self._scan_forward(4, self.packpos, gc.isReachable)
        self._scan_forward(self.packpos, eof, _always_retained)

    def _scan_forward(self, pos, eof, retained=_always_retained):
        while pos < eof:
            try:
                th = self._read_txn_header(pos)
            except CorruptedDataError:
                break
            if not th.tlen:
                break
            end = pos + th.tlen
            if end > eof:
                break
            pos += th.headerlen()
            while pos < end:
                dh = self._read_data_header(pos)
                data = self._read_data(dh)
                self._add(dh, data, retained(dh.oid, pos))
                pos += dh.recordlen()
            pos += 8

    def _add(self, dh, data, retained):
        blob = bool(data) and is_blob_record(data)
        item = VersionInfo(dh.oid, dh.tid, len(data or b''), blob)
        if retained:
            self.versions.append(item)
        else:
            self.removed_versions.append(item)
        if not blob or self._blob_helper is None:
            return
        path = self._blob_helper.getBlobFilename(dh.oid, dh.tid)
        info = BlobInfo(dh.oid, dh.tid, path, os.path.exists(path))
        if retained:
            self.blobs.append(info)
        else:
            self.removed_blobs.append(info)

    def _read_data(self, dh):
        if dh.plen:
            return self._file.read(dh.plen)
        if not dh.back:
            return None
        return self._loadBackTxn(dh.oid, dh.back, 0)[0]
