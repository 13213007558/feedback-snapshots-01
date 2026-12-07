"""Optional permission baseline checks for :class:`ZODB.blob.BlobStorage`.

ZODB itself no longer enforces file system permissions (the old
``FilesystemHelper.checkSecure`` is a deprecated no-op).  This module offers an
opt-in policy layer on top of a blob directory instead:

* a deployment/initialization check of the whole chosen layout (new ``bushy``
  layout or an inherited ``lawn`` archive), and
* a check on the two directories that actually receive new bytes, performed on
  the first real use and again on every write so that a permission change at
  run time is rejected with a recognizable error.

Reads never go through the policy, so a previously committed archive stays
retrievable through the regular blob read entry points even while a write is
being refused.
"""
import os
import stat

from ZODB.blob import BlobStorage
from ZODB.blob import FilesystemHelper
from ZODB.blob import LAYOUT_MARKER


DEFAULT_DIR_MODE = 0o700
DEFAULT_FILE_MODE = 0o600


class BlobPermissionError(PermissionError):
    """A blob directory does not satisfy the selected permission baseline.

    Subclasses :class:`PermissionError` (hence also :class:`OSError`) so
    callers can recognize it generically, while the dedicated type lets them
    tell a policy refusal apart from an operating-system ``EACCES``.
    """


def _format_mode(mode):
    return format(stat.S_IMODE(mode), "04o")


def evaluate_path(path, dir_mode=DEFAULT_DIR_MODE,
                  file_mode=DEFAULT_FILE_MODE, check_owner=False):
    """Return a list of policy violations for a single file system entry.

    An empty list means the entry complies with the baseline.  Symlinks are
    always rejected because blob data is expected to live in real directories.

    The default baseline is mode based, matching the historical ZODB rule that
    no group/other access bits may be set.  On POSIX systems *check_owner*
    additionally requires the entry owner to be the effective user; the group
    is deliberately not compared because restricted mode bits already deny
    group access and inherited temporary directories commonly keep another
    group.
    """
    violations = []
    if os.path.islink(path):
        violations.append("is a symbolic link")
        return violations

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        violations.append("does not exist")
        return violations

    if check_owner and hasattr(os, "geteuid"):
        euid = os.geteuid()
        if st.st_uid != euid:
            violations.append(
                "owner uid %d does not match effective uid %d"
                % (st.st_uid, euid))

    actual = stat.S_IMODE(st.st_mode)
    if stat.S_ISDIR(st.st_mode):
        baseline = dir_mode
        kind = "directory"
        if actual & (stat.S_IRWXG | stat.S_IRWXO):
            violations.append(
                "grants group/other access (mode %s)"
                % _format_mode(st.st_mode))
    else:
        baseline = file_mode
        kind = "file"
        if actual & (stat.S_IWGRP | stat.S_IWOTH):
            violations.append(
                "is group/world writable (mode %s)"
                % _format_mode(st.st_mode))

    if actual != baseline:
        violations.append(
            "%s mode %s differs from baseline %s"
            % (kind, _format_mode(st.st_mode), _format_mode(baseline)))
    return violations


def check_path(path, dir_mode=DEFAULT_DIR_MODE, file_mode=DEFAULT_FILE_MODE,
               check_owner=False):
    """Raise :class:`BlobPermissionError` if *path* violates the baseline."""
    violations = evaluate_path(
        path, dir_mode=dir_mode, file_mode=file_mode,
        check_owner=check_owner)
    if violations:
        raise BlobPermissionError(
            "Blob path %s is not compliant: %s"
            % (path, "; ".join(violations)))


def iter_layout_paths(fshelper):
    """Yield base dir, staging dir, marker and every OID directory."""
    yield fshelper.base_dir.rstrip(os.path.sep)
    yield fshelper.temp_dir
    marker = os.path.join(fshelper.base_dir, LAYOUT_MARKER)
    if os.path.exists(marker):
        yield marker
    for _oid, oid_path in fshelper.listOIDs():
        yield oid_path


def check_layout(fshelper, dir_mode=DEFAULT_DIR_MODE,
                 file_mode=DEFAULT_FILE_MODE, check_owner=False):
    """Check every directory that participates in the selected layout.

    Used both for a freshly created layout and for taking over an existing
    archive.  Raises :class:`BlobPermissionError` on the first violation and
    returns the number of checked entries otherwise.
    """
    checked = 0
    for path in iter_layout_paths(fshelper):
        check_path(
            path, dir_mode=dir_mode, file_mode=file_mode,
            check_owner=check_owner)
        checked += 1
    return checked


def harden_path(path, mode, check_owner=False):
    """Put a storage-created directory or file on the permission baseline."""
    os.chmod(path, mode)
    if check_owner and hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(path, os.geteuid(), os.getegid())


def remediate_blob_layout(blob_dir, layout="automatic",
                          dir_mode=DEFAULT_DIR_MODE,
                          file_mode=DEFAULT_FILE_MODE):
    """Normalize an inherited archive onto the baseline in place.

    This is the explicit, operator-driven counterpart to the read-only
    checks: the storage never silently rewrites permissions of an archive it
    takes over.  Returns the number of entries that were adjusted.
    """
    helper = FilesystemHelper(blob_dir, layout)
    adjusted = 0
    for path in iter_layout_paths(helper):
        st = os.lstat(path)
        if stat.S_ISDIR(st.st_mode):
            if stat.S_IMODE(st.st_mode) != dir_mode:
                os.chmod(path, dir_mode)
                adjusted += 1
        elif stat.S_IMODE(st.st_mode) != file_mode:
            os.chmod(path, file_mode)
            adjusted += 1
    return adjusted


class SecureBlobStorage(BlobStorage):
    """Blob storage enforcing a permission baseline on every write path.

    ``dir_mode`` / ``file_mode`` select the baseline, ``enforce`` lets the
    storage tighten permissions itself on the directories and marker it
    creates.  Existing archives are only checked, never modified; use
    :func:`remediate_blob_layout` to bring them into compliance.
    """

    def __init__(self, base_directory, storage, layout="automatic",
                 dir_mode=DEFAULT_DIR_MODE, file_mode=DEFAULT_FILE_MODE,
                 check_owner=False, enforce=True):
        self._blob_dir_mode = dir_mode
        self._blob_file_mode = file_mode
        self._blob_check_owner = check_owner
        self._blob_enforce = enforce
        super().__init__(base_directory, storage, layout)

        if enforce:
            harden_path(
                self.fshelper.base_dir.rstrip(os.path.sep), dir_mode,
                check_owner)
            harden_path(self.fshelper.temp_dir, dir_mode, check_owner)
            marker = os.path.join(
                self.fshelper.base_dir, LAYOUT_MARKER)
            if os.path.exists(marker):
                harden_path(marker, file_mode, check_owner)

        check_layout(
            self.fshelper, dir_mode=dir_mode, file_mode=file_mode,
            check_owner=check_owner)

    def check_write_paths(self, oid):
        """Public entry point for the staging/final directory baseline.

        Invoked automatically on every ``storeBlob``; exposed so deployment
        tooling can pre-flight the write paths for a specific OID.
        """
        return self._check_write_paths(oid)

    def _check_write_paths(self, oid):
        """Check staging and final directory immediately before a new write.

        The staging directory is the location handed out while a blob is
        being written; the per-OID directory is where the commit rename lands
        the final file.  A per-OID directory created by this storage is put on
        the baseline as it is created.  An existing directory is only checked,
        so a permission change made at run time is refused with a recognizable
        error instead of being silently repaired on every write.
        """
        check_path(
            self.fshelper.temp_dir, dir_mode=self._blob_dir_mode,
            file_mode=self._blob_file_mode,
            check_owner=self._blob_check_owner)

        oid_path = self.fshelper.getPathForOID(oid)
        if not os.path.lexists(oid_path):
            self.fshelper.getPathForOID(oid, create=True)
            if self._blob_enforce:
                harden_path(
                    oid_path, self._blob_dir_mode, self._blob_check_owner)
        check_path(
            oid_path, dir_mode=self._blob_dir_mode,
            file_mode=self._blob_file_mode,
            check_owner=self._blob_check_owner)
        return oid_path

    def temporaryDirectory(self):
        # Opening a blob for writing asks for this directory first, so a
        # run-time permission change is refused before any temp file is made.
        check_path(
            self.fshelper.temp_dir, dir_mode=self._blob_dir_mode,
            file_mode=self._blob_file_mode,
            check_owner=self._blob_check_owner)
        return super().temporaryDirectory()

    def storeBlob(self, oid, oldserial, data, blobfilename, version,
                  transaction):
        # Final-directory guard: the commit rename into the per-OID layout
        # directory is blocked up front with a recognizable error.
        self._check_write_paths(oid)
        return super().storeBlob(
            oid, oldserial, data, blobfilename, version, transaction)
