"""DLP-safe external archiving with a registered extended-attribute allowlist.

The external archive may only carry *registered* extended attributes.  The
rule is enforced at the point where members are produced, for both entry
points used by the archive service:

1. ``export_from_package`` copies entries out of an input package.  The
   extended attributes live on the source ``archive_entry`` C struct, so the
   non-registered ones are removed from that struct *before*
   ``write_header``; merely maintaining a Python-side list is not enough,
   because ``add_entries`` hands the raw entry to libarchive.
2. ``export_from_files`` creates brand-new members from internal files on
   disk.  Their xattrs are read from the operating system, filtered through
   the allowlist, and attached to a freshly built entry.

The original package and the original files are never modified: readers of
the originals still see the complete attribute set.

:func:`reconcile_delivery` (and the ``python -m libarchive.dlp verify``
command) reopens a delivered package and reconciles it against the permit
list and the originals.  The report keeps two failure modes strictly apart:

* ``policy_rejected`` -- the export was refused before writing because a
  source carries an unregistered attribute (fail-closed ``reject`` mode);
* ``format_xattr_unsupported`` -- an archive was produced, but the output
  format cannot represent xattrs, so even the approved attributes are lost
  on reopen (the capability probe confirms this beforehand).
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import stat
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from . import ffi
from .entry import ArchiveEntry, FileType
from .read import file_reader, memory_reader
from .write import custom_writer, file_writer

# ---------------------------------------------------------------------------
# Outcome / disposition vocabulary (stable machine-readable codes)
# ---------------------------------------------------------------------------

POLICY_STRIP = 'strip'
POLICY_REJECT = 'reject'
POLICY_MODES = (POLICY_STRIP, POLICY_REJECT)

STATUS_COMPLIANT = 'compliant'
STATUS_REJECTED = 'policy_rejected'
STATUS_FORMAT_LOSS = 'format_xattr_unsupported'
STATUS_LEAK = 'forbidden_xattr_leak'
STATUS_ERROR = 'error'

DISP_ALLOWED_DELIVERED = 'allowed_delivered'
DISP_ALLOWED_FORMAT_LOSS = 'allowed_lost_to_format'
DISP_ALLOWED_MISSING = 'allowed_missing'
DISP_VALUE_MISMATCH = 'attribute_value_mismatch'
DISP_FORBIDDEN_FILTERED = 'forbidden_filtered'
DISP_FORBIDDEN_REJECTED = 'forbidden_rejected'
DISP_FORBIDDEN_LEAKED = 'forbidden_leaked'
DISP_MEMBER_MISSING = 'member_missing'
DISP_CONTENT_MISMATCH = 'content_mismatch'
DISP_UNEXPECTED_MEMBER = 'unexpected_member'

EXIT_OK = 0
EXIT_REJECTED = 2
EXIT_FORMAT_LOSS = 3
EXIT_LEAK = 4
EXIT_ERROR = 5

PROBE_XATTR_NAME = 'libarchive-dlp.capability-probe'
PROBE_XATTR_VALUE = b'xattr-capability-roundtrip'


class XattrPolicyError(Exception):
    """Base class for DLP policy failures."""


class ExternalExportRejected(XattrPolicyError):
    """Raised in ``reject`` mode when a source carries unregistered xattrs.

    The attached :class:`ExportReport` describes the refusal; no output
    archive is written.
    """

    def __init__(self, report: 'ExportReport'):
        self.report = report
        super().__init__(report.message())


# ---------------------------------------------------------------------------
# Permit list (the registered extended attributes)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RegisteredAttribute:
    """One extended attribute registered for external delivery."""

    name: str
    classification: str = 'public'
    purpose: str = ''

    def to_dict(self) -> dict[str, str]:
        return {
            'name': self.name,
            'classification': self.classification,
            'purpose': self.purpose,
        }


class XattrAllowlist:
    """The permit list of extended attributes that may leave the boundary."""

    def __init__(self, attributes: Iterable[str | RegisteredAttribute] = ()):
        self._attributes: dict[str, RegisteredAttribute] = {}
        for attribute in attributes:
            self.add(attribute)

    def add(self, attribute: str | RegisteredAttribute) -> None:
        if isinstance(attribute, str):
            attribute = RegisteredAttribute(name=attribute)
        if not attribute.name:
            raise ValueError('registered xattr names must be non-empty')
        self._attributes[attribute.name] = attribute

    def allows(self, name: str) -> bool:
        return name in self._attributes

    def names(self) -> frozenset[str]:
        return frozenset(self._attributes)

    def registered(self, name: str) -> RegisteredAttribute | None:
        return self._attributes.get(name)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._attributes

    def __len__(self) -> int:
        return len(self._attributes)

    def to_list(self) -> list[dict[str, str]]:
        return [item.to_dict() for item in self._attributes.values()]

    @classmethod
    def from_file(cls, path: str | os.PathLike[str]) -> 'XattrAllowlist':
        """Load a permit list from JSON.

        Accepted shapes::

            {"attributes": [{"name": "dlp.public", "classification":
             "public", "purpose": "..."}, ...]}
            {"allowed_xattrs": ["dlp.public", ...]}
            ["dlp.public", ...]
        """
        with open(path, 'r', encoding='utf-8') as handle:
            data = json.load(handle)
        return cls.from_data(data)

    @classmethod
    def from_data(cls, data: Any) -> 'XattrAllowlist':
        if isinstance(data, cls):
            return data
        if isinstance(data, (list, tuple, set)):
            return cls(data)
        if isinstance(data, Mapping):
            if 'attributes' in data:
                items = []
                for item in data['attributes']:
                    if isinstance(item, str):
                        items.append(RegisteredAttribute(name=item))
                    else:
                        items.append(RegisteredAttribute(
                            name=item['name'],
                            classification=item.get('classification', 'public'),
                            purpose=item.get('purpose', ''),
                        ))
                return cls(items)
            for key in ('allowed_xattrs', 'allowed', 'registered_xattrs'):
                if key in data:
                    return cls(data[key])
        raise ValueError(
            'cannot parse xattr allowlist: expected an "attributes" list, '
            'an "allowed_xattrs" list, or a plain list of names'
        )


# ---------------------------------------------------------------------------
# Operating-system extended-attribute helpers (for internal files)
# ---------------------------------------------------------------------------

def _load_libc_xattr() -> ctypes.CDLL | None:
    if hasattr(os, 'listxattr'):
        return None
    try:
        libc = ctypes.CDLL(
            ctypes.util.find_library('c') or 'libc.so.6', use_errno=True
        )
    except OSError:  # pragma: no cover - platform without libc
        return None
    if sys.platform == 'darwin':
        libc.listxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        libc.listxattr.restype = ctypes.c_ssize_t
        libc.getxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.c_int]
        libc.getxattr.restype = ctypes.c_ssize_t
        libc.setxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t, ctypes.c_int]
        libc.setxattr.restype = ctypes.c_int
        libc.removexattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
        libc.removexattr.restype = ctypes.c_int
    else:  # Linux and other POSIX systems
        libc.listxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
        libc.listxattr.restype = ctypes.c_ssize_t
        libc.getxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t]
        libc.getxattr.restype = ctypes.c_ssize_t
        libc.setxattr.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
            ctypes.c_size_t]
        libc.setxattr.restype = ctypes.c_int
        libc.removexattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        libc.removexattr.restype = ctypes.c_int
    return libc


_LIBC_XATTR = _load_libc_xattr()


def _xattr_os_error(where: str, path: str) -> OSError:
    err = ctypes.get_errno()
    return OSError(err, os.strerror(err) or where, path)


def fs_list_xattrs(path: str | os.PathLike[str]) -> list[str]:
    """List the xattr names of a file on the local filesystem."""
    path = os.fspath(path)
    if hasattr(os, 'listxattr'):
        return list(os.listxattr(path))
    libc = _LIBC_XATTR
    if libc is None:  # pragma: no cover
        raise NotImplementedError('this platform does not expose xattrs')
    path_b = path.encode('utf-8')
    if sys.platform == 'darwin':
        length = libc.listxattr(path_b, None, 0, 0)
    else:
        length = libc.listxattr(path_b, None, 0)
    if length < 0:
        raise _xattr_os_error('listxattr', path)
    if length == 0:
        return []
    buffer = ctypes.create_string_buffer(length)
    buffer_p = ctypes.cast(buffer, ctypes.c_void_p)
    if sys.platform == 'darwin':
        count = libc.listxattr(path_b, buffer_p, length, 0)
    else:
        count = libc.listxattr(path_b, buffer_p, length)
    if count < 0:
        raise _xattr_os_error('listxattr', path)
    return [
        name.decode('utf-8', 'surrogateescape')
        for name in buffer.raw[:count].split(b'\0') if name
    ]


def fs_get_xattr(path: str | os.PathLike[str], name: str) -> bytes:
    """Read one xattr value from the local filesystem."""
    path = os.fspath(path)
    if hasattr(os, 'getxattr'):
        return os.getxattr(path, name)
    libc = _LIBC_XATTR
    if libc is None:  # pragma: no cover
        raise NotImplementedError('this platform does not expose xattrs')
    path_b = path.encode('utf-8')
    name_b = name.encode('utf-8', 'surrogateescape')
    # A NULL/size-0 length query is rejected with EINVAL by some sandboxed
    # libc configurations, so read into a buffer and grow on ERANGE.
    size = 4096
    while True:
        buffer = ctypes.create_string_buffer(size)
        value_p = ctypes.cast(buffer, ctypes.c_void_p)
        if sys.platform == 'darwin':
            count = libc.getxattr(path_b, name_b, value_p, size, 0)
        else:
            count = libc.getxattr(path_b, name_b, value_p, size)
        if count >= 0:
            return buffer.raw[:count]
        error = ctypes.get_errno()
        if error == errno.ERANGE and size < 1 << 20:
            size *= 2
            continue
        raise OSError(error, os.strerror(error) or 'getxattr', name)


def fs_set_xattr(
    path: str | os.PathLike[str], name: str, value: bytes | str
) -> None:
    """Set one xattr on the local filesystem (used to prepare samples)."""
    path = os.fspath(path)
    if isinstance(value, str):
        value = value.encode('utf-8')
    if hasattr(os, 'setxattr'):
        os.setxattr(path, name, value)
        return
    libc = _LIBC_XATTR
    if libc is None:  # pragma: no cover
        raise NotImplementedError('this platform does not expose xattrs')
    buffer = ctypes.create_string_buffer(bytes(value))
    path_b = path.encode('utf-8')
    name_b = name.encode('utf-8', 'surrogateescape')
    value_p = ctypes.cast(buffer, ctypes.c_void_p)
    if sys.platform == 'darwin':
        rc = libc.setxattr(path_b, name_b, value_p, len(value), 0)
    else:
        rc = libc.setxattr(path_b, name_b, value_p, len(value))
    if rc < 0:
        raise _xattr_os_error('setxattr', path)


def fs_xattrs(path: str | os.PathLike[str]) -> dict[str, bytes]:
    """Read all xattrs of a local file as ``name -> raw value``."""
    return {name: fs_get_xattr(path, name) for name in fs_list_xattrs(path)}


# ---------------------------------------------------------------------------
# Format capability confirmation
# ---------------------------------------------------------------------------

@dataclass
class FormatCapability:
    """Whether an output format can actually carry xattrs."""

    format: str
    xattr_supported: bool
    probe_roundtrip: bool
    observed_value: str | None = None
    reader_format: str | None = None
    detail: str = ''

    def to_dict(self) -> dict[str, Any]:
        return {
            'format': self.format,
            'xattr_supported': self.xattr_supported,
            'probe_roundtrip': self.probe_roundtrip,
            'observed_value': self.observed_value,
            'reader_format': self.reader_format,
            'detail': self.detail,
        }


def _sink_chunks(chunks: list[bytes]):
    def write_func(data: bytes) -> int:
        chunks.append(bytes(data))
        return len(data)
    return write_func


def probe_format_xattr_capability(
    format_name: str,
    filter_name: str | None = None,
    options: str = '',
) -> FormatCapability:
    """Confirm a format's xattr ability with a write-and-reopen probe.

    A tiny archive containing one entry with a probe xattr is written to
    memory and reopened.  The verdict is based on the value actually coming
    back, not on a static format table: this is the "confirm the underlying
    format capability first" step.
    """
    try:
        chunks: list[bytes] = []
        with custom_writer(
            _sink_chunks(chunks), format_name,
            filter_name=filter_name, options=options or '',
        ) as writer:
            writer.add_file_from_memory(
                'xattr-capability-probe.txt',
                len(PROBE_XATTR_VALUE),
                PROBE_XATTR_VALUE,
                xattrs={PROBE_XATTR_NAME: PROBE_XATTR_VALUE},
            )
        archive_data = b''.join(chunks)
        observed: dict[str, bytes] = {}
        reader_format = None
        with memory_reader(archive_data) as reader:
            for entry in reader:
                observed = entry.xattrs
            # The format is only selected after the first header is read.
            reader_format = _format_name_text(reader.format_name)
        value = observed.get(PROBE_XATTR_NAME)
        roundtrip = value == PROBE_XATTR_VALUE
        if roundtrip:
            detail = (
                f'xattr {PROBE_XATTR_NAME!r} round-tripped through '
                f'{reader_format!r}'
            )
        else:
            names = ', '.join(sorted(observed)) or '<none>'
            detail = (
                f'{reader_format!r} dropped xattrs on write/read '
                f'(returned: {names})'
            )
        return FormatCapability(
            format=format_name,
            xattr_supported=roundtrip,
            probe_roundtrip=roundtrip,
            observed_value=_value_text(value) if value is not None else None,
            reader_format=reader_format,
            detail=detail,
        )
    except Exception as exc:  # capability probe must never abort a run
        return FormatCapability(
            format=format_name,
            xattr_supported=False,
            probe_roundtrip=False,
            detail=f'format probe failed: {type(exc).__name__}: {exc}',
        )


_FORMAT_NAME_HINTS = (
    ('pax interchange', 'pax'),
    ('ustar', 'ustar'),
    ('GNU tar', 'gnutar'),
    ('non-POSIX', 'v7tar'),
    ('ZIP', 'zip'),
    ('cpio', 'cpio_newc'),
    ('mtree', 'mtree'),
    ('ar', 'ar_bsd'),
)


def infer_format_name(reader_format_name: str | None) -> str | None:
    """Map libarchive's human format name back to a writer format name."""
    if not reader_format_name:
        return None
    lowered = reader_format_name.lower()
    for needle, writer_name in _FORMAT_NAME_HINTS:
        if needle.lower() in lowered:
            return writer_name
    return None


# ---------------------------------------------------------------------------
# Source inventory (the "original" side of the reconciliation)
# ---------------------------------------------------------------------------

@dataclass
class SourceMember:
    """One small member taken from a source, with its complete attributes."""

    origin: str            # 'input-package' or 'internal-file'
    source_ref: str        # path of the original package / file
    member: str            # arc name used (or expected) in the output
    xattrs: dict[str, bytes] = field(default_factory=dict)
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            'origin': self.origin,
            'source_ref': self.source_ref,
            'member': self.member,
            'xattrs': {name: _value_text(value)
                       for name, value in self.xattrs.items()},
            'sha256': self.sha256,
        }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hash_entry_content(entry: ArchiveEntry) -> str:
    digest = hashlib.sha256()
    for block in entry.get_blocks():
        digest.update(block)
    return digest.hexdigest()


def scan_package(
    package_path: str | os.PathLike[str],
    *,
    member_prefix: str = '',
) -> list[SourceMember]:
    """Inventory every member of an input package with its full xattr set.

    The package is opened read-only and is never modified.
    """
    package_path = os.fspath(package_path)
    members: list[SourceMember] = []
    with file_reader(package_path) as reader:
        for entry in reader:
            member_name = (entry.pathname or '').lstrip('/')
            if member_prefix:
                member_name = f'{member_prefix.rstrip("/")}/{member_name}'
            xattrs = dict(entry.xattrs)
            content_hash = _hash_entry_content(entry) if entry.isreg else None
            members.append(SourceMember(
                origin='input-package',
                source_ref=package_path,
                member=member_name,
                xattrs=xattrs,
                sha256=content_hash,
            ))
    return members


def scan_internal_file(
    file_path: str | os.PathLike[str],
    arcname: str | None = None,
) -> SourceMember:
    """Inventory one internal file on disk with its complete xattr set."""
    file_path = os.fspath(file_path)
    arcname = arcname or os.path.basename(file_path)
    with open(file_path, 'rb') as handle:
        content_hash = _sha256_bytes(handle.read())
    return SourceMember(
        origin='internal-file',
        source_ref=file_path,
        member=arcname.lstrip('/'),
        xattrs=fs_xattrs(file_path),
        sha256=content_hash,
    )


def parse_file_spec(spec: str | Mapping[str, Any]) -> tuple[str, str | None]:
    """Parse an internal-file spec: ``path`` or ``path=arcname`` / dict."""
    if isinstance(spec, Mapping):
        path = spec['path']
        arcname = spec.get('arcname') or spec.get('name')
        return os.fspath(path), (os.fspath(arcname) if arcname else None)
    spec = os.fspath(spec)
    if '=' in spec:
        path, arcname = spec.split('=', 1)
        return path, arcname
    return spec, None


# ---------------------------------------------------------------------------
# Findings and reports
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    member: str
    attribute: str | None
    disposition: str
    registered: bool = False
    origin: str = ''
    source_value: str | None = None
    delivered_value: str | None = None
    detail: str = ''

    def to_dict(self) -> dict[str, Any]:
        return {
            'member': self.member,
            'attribute': self.attribute,
            'disposition': self.disposition,
            'registered': self.registered,
            'origin': self.origin,
            'source_value': self.source_value,
            'delivered_value': self.delivered_value,
            'detail': self.detail,
        }


@dataclass
class ExportReport:
    """Result of an export run or of a delivery reconciliation."""

    status: str
    allowlist: list[dict[str, str]]
    findings: list[Finding] = field(default_factory=list)
    output: str | None = None
    format: str | None = None
    mode: str | None = None
    capability: dict[str, Any] | None = None
    sources: list[dict[str, Any]] = field(default_factory=list)
    delivered_members: list[dict[str, Any]] = field(default_factory=list)
    rejection: dict[str, Any] | None = None

    def message(self) -> str:
        if self.status == STATUS_REJECTED:
            names = sorted({
                f.attribute for f in self.findings
                if f.disposition == DISP_FORBIDDEN_REJECTED and f.attribute
            })
            return (
                f'external export rejected by policy: unregistered xattr(s) '
                f'{names} on source member(s); no archive was written'
            )
        if self.status == STATUS_LEAK:
            names = sorted({
                f.attribute for f in self.findings
                if f.disposition == DISP_FORBIDDEN_LEAKED and f.attribute
            })
            return f'delivered package contains forbidden xattr(s): {names}'
        if self.status == STATUS_FORMAT_LOSS:
            return (
                f'format {self.format!r} cannot represent xattrs; '
                f'registered attributes were lost from the delivered package'
            )
        if self.status == STATUS_COMPLIANT:
            return 'delivered package matches the permit list and the originals'
        return f'export reconciliation finished with status {self.status}'

    def to_dict(self) -> dict[str, Any]:
        return {
            'status': self.status,
            'message': self.message(),
            'output': self.output,
            'format': self.format,
            'mode': self.mode,
            'capability': self.capability,
            'allowlist': self.allowlist,
            'sources': self.sources,
            'delivered_members': self.delivered_members,
            'findings': [item.to_dict() for item in self.findings],
            'rejection': self.rejection,
        }

    def write_json(self, path: str | os.PathLike[str]) -> None:
        path = os.fspath(path)
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with open(path, 'w', encoding='utf-8') as handle:
            json.dump(self.to_dict(), handle, ensure_ascii=False, indent=2)
            handle.write('\n')


def _value_text(value: bytes | None) -> str | None:
    if value is None:
        return None
    try:
        return value.decode('utf-8')
    except UnicodeDecodeError:
        return 'base64:' + base64.b64encode(value).decode('ascii')


def _format_name_text(name: str | bytes | None) -> str | None:
    if name is None:
        return None
    if isinstance(name, bytes):
        return name.decode('utf-8', 'replace')
    return name


def read_delivered_members(
    package_path: str | os.PathLike[str],
) -> tuple[dict[str, dict[str, bytes]], dict[str, str | None], str | None]:
    """Return ``(xattrs_by_member, sha256_by_member, reader_format)``."""
    package_path = os.fspath(package_path)
    xattrs_by_member: dict[str, dict[str, bytes]] = {}
    hashes_by_member: dict[str, str | None] = {}
    reader_format = None
    with file_reader(package_path) as reader:
        for entry in reader:
            name = (entry.pathname or '').lstrip('/')
            xattrs_by_member[name] = dict(entry.xattrs)
            hashes_by_member[name] = (
                _hash_entry_content(entry) if entry.isreg else None
            )
        # The format is only selected after the first header is read.
        reader_format = _format_name_text(reader.format_name)
    return xattrs_by_member, hashes_by_member, reader_format


def reconcile_delivery(
    package_path: str | os.PathLike[str],
    allowlist: XattrAllowlist,
    expected: Sequence[SourceMember],
    *,
    format_name: str | None = None,
    capability: FormatCapability | None = None,
) -> ExportReport:
    """Reopen a delivered package and reconcile it with list and originals.

    The comparison covers every expected member's payload fingerprint and
    every xattr: registered values must be delivered unchanged, while
    unregistered attributes must be absent.  The returned report's status
    distinguishes policy filtering, format-induced loss and leakage.
    """
    package_path = os.fspath(package_path)
    xattrs_by_member, hashes_by_member, reader_format = (
        read_delivered_members(package_path)
    )
    if capability is None:
        writer_format = format_name or infer_format_name(reader_format)
        capability = (
            probe_format_xattr_capability(writer_format)
            if writer_format else None
        )

    findings: list[Finding] = []
    delivered_summary = []
    for member, xattrs in sorted(xattrs_by_member.items()):
        delivered_summary.append({
            'member': member,
            'xattrs': {name: _value_text(value)
                       for name, value in sorted(xattrs.items())},
            'sha256': hashes_by_member.get(member),
        })

    expected_members = {item.member: item for item in expected}

    for source in expected:
        delivered_xattrs = xattrs_by_member.get(source.member)
        if delivered_xattrs is None:
            findings.append(Finding(
                member=source.member, attribute=None,
                disposition=DISP_MEMBER_MISSING,
                origin=source.origin,
                detail='expected member is absent from the reopened package',
            ))
            continue

        source_hash = source.sha256
        delivered_hash = hashes_by_member.get(source.member)
        if source_hash is not None and delivered_hash is not None \
                and source_hash != delivered_hash:
            findings.append(Finding(
                member=source.member, attribute=None,
                disposition=DISP_CONTENT_MISMATCH,
                origin=source.origin,
                detail=(f'content sha256 differs: source={source_hash} '
                        f'delivered={delivered_hash}'),
            ))

        names = set(source.xattrs) | set(delivered_xattrs)
        for name in sorted(names):
            registered = allowlist.allows(name)
            in_source = name in source.xattrs
            in_delivered = name in delivered_xattrs
            source_value = source.xattrs.get(name)
            delivered_value = delivered_xattrs.get(name)

            if registered and in_source:
                if in_delivered and delivered_value == source_value:
                    disposition = DISP_ALLOWED_DELIVERED
                    detail = 'registered attribute delivered with matching value'
                elif in_delivered:
                    disposition = DISP_VALUE_MISMATCH
                    detail = 'registered attribute value changed in transit'
                elif capability is not None and not capability.xattr_supported:
                    disposition = DISP_ALLOWED_FORMAT_LOSS
                    detail = (
                        f'output format {capability.format!r} cannot '
                        f'represent xattrs; capability probe: '
                        f'{capability.detail}'
                    )
                else:
                    disposition = DISP_ALLOWED_MISSING
                    detail = 'registered attribute missing from reopened package'
                findings.append(Finding(
                    member=source.member, attribute=name,
                    disposition=disposition, registered=True,
                    origin=source.origin,
                    source_value=_value_text(source_value),
                    delivered_value=_value_text(delivered_value),
                    detail=detail,
                ))
            elif not registered:
                if in_delivered:
                    findings.append(Finding(
                        member=source.member, attribute=name,
                        disposition=DISP_FORBIDDEN_LEAKED,
                        registered=False, origin=source.origin,
                        source_value=_value_text(source_value),
                        delivered_value=_value_text(delivered_value),
                        detail='unregistered attribute reached the package',
                    ))
                elif in_source:
                    findings.append(Finding(
                        member=source.member, attribute=name,
                        disposition=DISP_FORBIDDEN_FILTERED,
                        registered=False, origin=source.origin,
                        source_value=_value_text(source_value),
                        detail='unregistered attribute removed before delivery',
                    ))

    for member in sorted(set(xattrs_by_member) - set(expected_members)):
        findings.append(Finding(
            member=member, attribute=None,
            disposition=DISP_UNEXPECTED_MEMBER,
            detail='member present in package but not in the source inventory',
        ))
        for name, value in xattrs_by_member[member].items():
            if not allowlist.allows(name):
                findings.append(Finding(
                    member=member, attribute=name,
                    disposition=DISP_FORBIDDEN_LEAKED,
                    registered=False,
                    delivered_value=_value_text(value),
                    detail='unregistered xattr on an unexpected member',
                ))

    status = _status_from_findings(findings)
    return ExportReport(
        status=status,
        allowlist=allowlist.to_list(),
        findings=findings,
        output=os.fspath(package_path),
        format=format_name or infer_format_name(reader_format),
        capability=capability.to_dict() if capability else None,
        sources=[item.to_dict() for item in expected],
        delivered_members=delivered_summary,
    )


def _status_from_findings(findings: Sequence[Finding]) -> str:
    dispositions = {item.disposition for item in findings}
    if DISP_FORBIDDEN_LEAKED in dispositions:
        return STATUS_LEAK
    if DISP_VALUE_MISMATCH in dispositions:
        return STATUS_ERROR
    if DISP_ALLOWED_FORMAT_LOSS in dispositions:
        return STATUS_FORMAT_LOSS
    if any(d in dispositions for d in (
            DISP_ALLOWED_MISSING, DISP_MEMBER_MISSING,
            DISP_CONTENT_MISMATCH, DISP_UNEXPECTED_MEMBER)):
        return STATUS_ERROR
    return STATUS_COMPLIANT


# ---------------------------------------------------------------------------
# The two guarded export entry points
# ---------------------------------------------------------------------------

def _collect_expected(
    input_package: str | os.PathLike[str] | None,
    internal_files: Sequence[str | Mapping[str, Any]],
) -> list[SourceMember]:
    expected: list[SourceMember] = []
    if input_package is not None:
        expected.extend(scan_package(input_package))
    for spec in internal_files or ():
        path, arcname = parse_file_spec(spec)
        expected.append(scan_internal_file(path, arcname))
    return expected


def _rejection_report(
    allowlist: XattrAllowlist,
    expected: Sequence[SourceMember],
    findings: list[Finding],
    *,
    output: str | None,
    format_name: str,
    mode: str,
    capability: FormatCapability | None,
) -> ExportReport:
    return ExportReport(
        status=STATUS_REJECTED,
        allowlist=allowlist.to_list(),
        findings=findings,
        output=output,
        format=format_name,
        mode=mode,
        capability=capability.to_dict() if capability else None,
        sources=[item.to_dict() for item in expected],
        rejection={
            'policy': 'unregistered_xattr',
            'mode': mode,
            'action': 'export_refused_before_write',
            'offending_attributes': sorted({
                f.attribute for f in findings if f.attribute}),
        },
    )


def export_external_archive(
    output_path: str | os.PathLike[str],
    allowlist: XattrAllowlist,
    *,
    format: str = 'pax',
    filter_name: str | None = None,
    options: str = '',
    input_package: str | os.PathLike[str] | None = None,
    internal_files: Sequence[str | Mapping[str, Any]] = (),
    mode: str = POLICY_STRIP,
    probe_capability: bool = True,
) -> ExportReport:
    """Build the external package through both guarded entry points.

    Args:
        output_path: destination archive path.
        allowlist: the registered attributes allowed to leave.
        format: libarchive writer format (``'pax'`` preserves xattrs;
            ``'ustar'`` cannot represent them).
        input_package: source package for the copy-entry path (E1).
        internal_files: source files for the new-member path (E2); each item
            is a path, ``'path=arcname'`` string, or ``{'path', 'arcname'}``.
        mode: ``'strip'`` removes unregistered xattrs and exports;
            ``'reject'`` refuses the whole job when any is present.
        probe_capability: run the write/reopen format probe first.

    Returns:
        An :class:`ExportReport` with the reconciliation result.

    Raises:
        ExternalExportRejected: in ``reject`` mode when a source carries an
            unregistered xattr; the exception carries the report.
    """
    if mode not in POLICY_MODES:
        raise ValueError(f'unknown policy mode {mode!r}; '
                         f'expected one of {POLICY_MODES}')
    if input_package is None and not internal_files:
        raise ValueError('at least one of input_package or internal_files '
                         'is required')

    output_path = os.fspath(output_path)
    capability = (
        probe_format_xattr_capability(format, filter_name, options)
        if probe_capability else None
    )
    expected = _collect_expected(input_package, internal_files)

    violations = [
        Finding(
            member=source.member, attribute=name,
            disposition=DISP_FORBIDDEN_REJECTED, registered=False,
            origin=source.origin, source_value=_value_text(value),
            detail='not on the registered permit list',
        )
        for source in expected
        for name, value in source.xattrs.items()
        if not allowlist.allows(name)
    ]

    if mode == POLICY_REJECT and violations:
        report = _rejection_report(
            allowlist, expected, violations, output=output_path,
            format_name=format, mode=mode, capability=capability,
        )
        raise ExternalExportRejected(report)

    output_parent = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(output_parent, exist_ok=True)

    with file_writer(
        output_path, format, filter_name=filter_name, options=options,
    ) as writer:
        # E1: copy entries from the input package.  Filter the xattr list of
        # the live C entry BEFORE write_header so no unregistered field can
        # ride along in the underlying header.
        if input_package is not None:
            with file_reader(os.fspath(input_package)) as reader:
                for entry in reader:
                    kept = {
                        name: value for name, value in entry.xattrs.items()
                        if allowlist.allows(name)
                    }
                    entry.xattrs = kept
                    writer.add_entries([entry])

        # E2: create new members from internal files on disk.  Attributes are
        # read by the OS helper and only registered ones are attached to the
        # freshly constructed entry.
        for spec in internal_files or ():
            file_path, arcname = parse_file_spec(spec)
            arcname = arcname or os.path.basename(file_path)
            with open(file_path, 'rb') as handle:
                data = handle.read()
            stat_result = os.stat(file_path)
            kept = {
                name: value
                for name, value in fs_xattrs(file_path).items()
                if allowlist.allows(name)
            }
            writer.add_file_from_memory(
                arcname.lstrip('/'), len(data), data,
                filetype=FileType.REGULAR_FILE,
                permission=stat.S_IMODE(stat_result.st_mode) & 0o7777 or 0o644,
                mtime=stat_result.st_mtime,
                xattrs=kept,
            )

    report = reconcile_delivery(
        output_path, allowlist, expected,
        format_name=format, capability=capability,
    )
    report.mode = mode
    return report


def export_from_config(config_path: str | os.PathLike[str]) -> ExportReport:
    """Run one export from a JSON local configuration file.

    Relative paths in the config are resolved against the config file's
    directory.  The config may set ``report`` to write the JSON report.
    """
    config_path = os.path.abspath(os.fspath(config_path))
    base_dir = os.path.dirname(config_path)
    with open(config_path, 'r', encoding='utf-8') as handle:
        config = json.load(handle)

    def resolve(value: str | None) -> str | None:
        if value is None:
            return None
        return value if os.path.isabs(value) else os.path.join(base_dir, value)

    allowlist = XattrAllowlist.from_file(resolve(config['allowlist']))
    internal_files = []
    for item in config.get('internal_files', ()):
        if isinstance(item, Mapping):
            internal_files.append({
                'path': resolve(item['path']),
                'arcname': item.get('arcname'),
            })
        else:
            path, arcname = parse_file_spec(item)
            internal_files.append(
                f'{resolve(path)}={arcname}' if arcname else resolve(path)
            )

    report_path = resolve(config.get('report'))
    try:
        report = export_external_archive(
            resolve(config['output']),
            allowlist,
            format=config.get('format', 'pax'),
            filter_name=config.get('filter') or None,
            options=config.get('options', '') or '',
            input_package=resolve(config.get('input_package')),
            internal_files=internal_files,
            mode=config.get('mode', POLICY_STRIP),
        )
    except ExternalExportRejected as rejected:
        report = rejected.report
        if report_path:
            report.write_json(report_path)
        raise
    if report_path:
        report.write_json(report_path)
    return report


# ---------------------------------------------------------------------------
# Canonical end-to-end scenario (the business acceptance demonstration)
# ---------------------------------------------------------------------------

CANONICAL_PUBLIC_ATTR = 'dlp.public'
CANONICAL_PUBLIC_VALUE = b'approved-public-attribute-value'
CANONICAL_INTERNAL_ATTR = 'dlp.internal'
CANONICAL_INTERNAL_VALUE = b'INTERNAL-secret-value-not-for-export'
CANONICAL_PACKAGE_MEMBER = 'package-source/copied-note.txt'
CANONICAL_DISK_MEMBER = 'disk-source/internal-note.txt'


def build_canonical_workdir(workdir: str | os.PathLike[str] | None = None,
                            ) -> Path:
    """Create the small controlled sample tree used by the scenario."""
    if workdir is None:
        workdir = tempfile.mkdtemp(prefix='libarchive-dlp-demo-')
    root = Path(workdir)
    sources = root / 'sources'
    deliver = root / 'deliver'
    sources.mkdir(parents=True, exist_ok=True)
    deliver.mkdir(parents=True, exist_ok=True)

    # Source B: an internal file on disk with one public and one internal
    # xattr.
    disk_file = sources / 'internal-note.txt'
    disk_file.write_bytes(b'internal-file body\n')
    fs_set_xattr(disk_file, CANONICAL_PUBLIC_ATTR, CANONICAL_PUBLIC_VALUE)
    fs_set_xattr(disk_file, CANONICAL_INTERNAL_ATTR, CANONICAL_INTERNAL_VALUE)

    # Source A: an input package whose member carries the same pair.  Built
    # as a real pax package so the copy entry point reads xattrs back through
    # the archive_entry API.
    input_package = sources / 'input-package.pax.tar'
    with file_writer(os.fspath(input_package), 'pax') as writer:
        writer.add_file_from_memory(
            CANONICAL_PACKAGE_MEMBER,
            len(b'package-entry body\n'), b'package-entry body\n',
            permission=0o644,
            xattrs={
                CANONICAL_PUBLIC_ATTR: CANONICAL_PUBLIC_VALUE,
                CANONICAL_INTERNAL_ATTR: CANONICAL_INTERNAL_VALUE,
            },
        )

    allowlist_path = root / 'xattr-allowlist.json'
    allowlist_path.write_text(json.dumps({
        'version': 1,
        'description': '登记过、允许随对外归档交付的扩展属性',
        'attributes': [
            {
                'name': CANONICAL_PUBLIC_ATTR,
                'classification': 'public',
                'purpose': '对外可披露的公开标签（已登记）',
            },
        ],
    }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    def config(name: str, fmt: str, mode: str, output: str) -> Path:
        path = root / name
        path.write_text(json.dumps({
            'format': fmt,
            'mode': mode,
            'allowlist': os.path.relpath(allowlist_path, root),
            'input_package': os.path.relpath(input_package, root),
            'internal_files': [
                {
                    'path': os.path.relpath(disk_file, root),
                    'arcname': CANONICAL_DISK_MEMBER,
                },
            ],
            'output': output,
            'report': output + '.report.json',
        }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        return path

    config('export-pax.json', 'pax', POLICY_STRIP,
           os.path.join('deliver', 'external-pax.tar'))
    config('export-ustar-local.json', 'ustar', POLICY_STRIP,
           os.path.join('deliver', 'external-ustar.tar'))
    config('export-reject.json', 'pax', POLICY_REJECT,
           os.path.join('deliver', 'rejected-pax.tar'))
    return root


def _naive_unfiltered_copy(input_package: Path, output: Path) -> None:
    """The unsafe contrast: copy the raw entry without xattr filtering."""
    with file_reader(os.fspath(input_package)) as reader, \
            file_writer(os.fspath(output), 'pax') as writer:
        for entry in reader:
            writer.add_entries([entry])


def run_demo(workdir: str | os.PathLike[str] | None = None,
             ) -> dict[str, Any]:
    """Run the full acceptance scenario and return the JSON-serializable summary."""
    root = build_canonical_workdir(workdir)
    allowlist = XattrAllowlist.from_file(root / 'xattr-allowlist.json')

    pax_report = export_from_config(root / 'export-pax.json')
    ustar_report = export_from_config(root / 'export-ustar-local.json')

    rejection: ExportReport | None = None
    rejection_error: ExternalExportRejected | None = None
    try:
        export_from_config(root / 'export-reject.json')
    except ExternalExportRejected as exc:
        rejection_error = exc
        rejection = exc.report
    rejected_output = root / 'deliver' / 'rejected-pax.tar'

    naive_output = root / 'deliver' / 'naive-leak.tar'
    _naive_unfiltered_copy(
        root / 'sources' / 'input-package.pax.tar', naive_output)
    naive_expected = _collect_expected(
        root / 'sources' / 'input-package.pax.tar', [])
    naive_report = reconcile_delivery(
        naive_output, allowlist, naive_expected, format_name='pax')
    naive_report.output = os.fspath(naive_output)

    # Prove the originals still expose the complete attribute set.
    original_package_inventory = scan_package(
        root / 'sources' / 'input-package.pax.tar')
    original_disk_xattrs = fs_xattrs(root / 'sources' / 'internal-note.txt')
    original_intact = (
        original_package_inventory[0].xattrs.get(CANONICAL_PUBLIC_ATTR)
        == CANONICAL_PUBLIC_VALUE
        and original_package_inventory[0].xattrs.get(CANONICAL_INTERNAL_ATTR)
        == CANONICAL_INTERNAL_VALUE
        and original_disk_xattrs.get(CANONICAL_PUBLIC_ATTR)
        == CANONICAL_PUBLIC_VALUE
        and original_disk_xattrs.get(CANONICAL_INTERNAL_ATTR)
        == CANONICAL_INTERNAL_VALUE
    )
    rejection_output_absent = not rejected_output.exists()

    def run_summary(report: ExportReport | None) -> dict[str, Any]:
        if report is None:
            return {}
        return {
            'status': report.status,
            'message': report.message(),
            'output': report.output,
            'format': report.format,
            'capability': report.capability,
            'findings': [item.to_dict() for item in report.findings],
        }

    checks = {
        'pax_route_compliant': pax_report.status == STATUS_COMPLIANT,
        'pax_delivers_public_on_both_members': all(
            f.disposition == DISP_ALLOWED_DELIVERED
            for f in pax_report.findings
            if f.attribute == CANONICAL_PUBLIC_ATTR),
        'pax_removes_internal_on_both_members': all(
            f.disposition == DISP_FORBIDDEN_FILTERED
            for f in pax_report.findings
            if f.attribute == CANONICAL_INTERNAL_ATTR),
        'ustar_route_reports_format_loss':
            ustar_report.status == STATUS_FORMAT_LOSS,
        'ustar_loses_registered_public_attr': any(
            f.disposition == DISP_ALLOWED_FORMAT_LOSS
            for f in ustar_report.findings),
        'reject_route_refused': rejection is not None
            and rejection.status == STATUS_REJECTED,
        'reject_writes_no_package': rejection_output_absent,
        'naive_copy_caught_as_leak': naive_report.status == STATUS_LEAK,
        'originals_still_have_all_attributes': original_intact,
    }
    all_ok = all(checks.values())

    summary = {
        'question_id': 'FB-20261204-WORK-57165',
        'title': '归档抽样时的扩展属性披露',
        'workdir': str(root),
        'allowlist': allowlist.to_list(),
        'canonical_attributes': {
            'public_registered': CANONICAL_PUBLIC_ATTR,
            'internal_unregistered': CANONICAL_INTERNAL_ATTR,
        },
        'capabilities': {
            'pax': pax_report.capability,
            'ustar': ustar_report.capability,
        },
        'runs': {
            'pax_capable_output': run_summary(pax_report),
            'ustar_local_config_output': run_summary(ustar_report),
            'policy_rejection': run_summary(rejection),
            'naive_unfiltered_contrast': run_summary(naive_report),
        },
        'originals': {
            'input_package_member': original_package_inventory[0].to_dict(),
            'internal_file_xattrs': {
                name: _value_text(value)
                for name, value in original_disk_xattrs.items()},
            'intact': original_intact,
        },
        'contrast': {
            'policy_rejection': (
                '拒绝外发：reject 策略在写出前发现未登记的 '
                f'{CANONICAL_INTERNAL_ATTR}，整单拒绝、不生成外发包，'
                '报告状态 policy_rejected（CLI 退出码 2）'),
            'format_loss': (
                '底层无法保存：ustar 本地配置照常生成包且成员内容完整，'
                '但格式不支持 xattr，连已登记的 '
                f'{CANONICAL_PUBLIC_ATTR} 也在重开后缺失，'
                '报告状态 format_xattr_unsupported（CLI 退出码 3）'),
            'leak_gate': (
                '对账入口重开成品包，发现未登记属性随底层条目头带出时，'
                '状态 forbidden_xattr_leak（CLI 退出码 4），业务可据此拒发'),
        },
        'checks': checks,
        'all_ok': all_ok,
    }
    report_path = root / 'demo-report.json'
    report_path.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
        encoding='utf-8')
    return summary


# ---------------------------------------------------------------------------
# Command line entry point: python -m libarchive.dlp ...
# ---------------------------------------------------------------------------

def _print_human_report(report: ExportReport) -> None:
    print(f"status: {report.status}")
    print(f"message: {report.message()}")
    if report.output:
        print(f"package: {report.output}")
    if report.capability:
        cap = report.capability
        print(
            f"format capability: {cap.get('format')} "
            f"xattr_supported={cap.get('xattr_supported')} "
            f"({cap.get('detail')})"
        )
    for finding in report.findings:
        print(
            f"  - [{finding.disposition}] {finding.member} "
            f"{finding.attribute or '<member>'}: {finding.detail}"
        )


def _cmd_capabilities(args: argparse.Namespace) -> int:
    formats = args.formats or sorted(ffi.WRITE_FORMATS)
    caps = [probe_format_xattr_capability(fmt) for fmt in formats]
    if args.json:
        print(json.dumps([cap.to_dict() for cap in caps],
                         ensure_ascii=False, indent=2))
    else:
        print(f"{'format':16s} {'xattrs':8s} roundtrip  detail")
        for cap in caps:
            print(f"{cap.format:16s} {str(cap.xattr_supported):8s} "
                  f"{str(cap.probe_roundtrip):10s} {cap.detail}")
    return EXIT_OK


def _cmd_export(args: argparse.Namespace) -> int:
    try:
        report = export_from_config(args.config)
    except ExternalExportRejected as rejected:
        report = rejected.report
        if args.json:
            print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        else:
            _print_human_report(report)
        return EXIT_REJECTED
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_human_report(report)
    return {
        STATUS_COMPLIANT: EXIT_OK,
        STATUS_FORMAT_LOSS: EXIT_FORMAT_LOSS,
        STATUS_LEAK: EXIT_LEAK,
    }.get(report.status, EXIT_ERROR)


def _cmd_verify(args: argparse.Namespace) -> int:
    allowlist = XattrAllowlist.from_file(args.allowlist)
    expected = _collect_expected(
        args.original_package,
        [spec for spec in (args.internal_file or [])],
    )
    report = reconcile_delivery(
        args.package, allowlist, expected, format_name=args.format)
    if args.report:
        report.write_json(args.report)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        _print_human_report(report)
        print(f"reconciliation: {report.status}")
    return {
        STATUS_COMPLIANT: EXIT_OK,
        STATUS_FORMAT_LOSS: EXIT_FORMAT_LOSS,
        STATUS_LEAK: EXIT_LEAK,
        STATUS_REJECTED: EXIT_REJECTED,
    }.get(report.status, EXIT_ERROR)


def _cmd_demo(args: argparse.Namespace) -> int:
    summary = run_demo(args.workdir or None)
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        root = summary['workdir']
        print('== 扩展属性对外归档 DLP 场景 ==')
        print(f'workdir: {root}')
        print('许可清单登记:',
              [item['name'] for item in summary['allowlist']])
        for key, label in (
            ('pax_capable_output', '一路可保留 xattr 的输出 (pax)'),
            ('ustar_local_config_output', '一路无法表示 xattr 的本地配置 (ustar)'),
            ('policy_rejection', '拒绝外发 (reject 策略)'),
            ('naive_unfiltered_contrast', '未过滤直拷对照 (对账应抓泄漏)'),
        ):
            run = summary['runs'][key]
            print(f"\n-- {label}: {run.get('status')}")
            print(f"   {run.get('message', '')}")
        print('\n原件完整性:',
              '完整保留全部属性' if summary['originals']['intact']
              else '被改动!')
        print('\n核对项:')
        for name, ok in summary['checks'].items():
            print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        print(f"\n报告文件: {Path(root) / 'demo-report.json'}")
        print('结论:', '全部符合预期' if summary['all_ok']
              else '存在不符合预期的结果')
    return EXIT_OK if summary['all_ok'] else EXIT_ERROR


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='python -m libarchive.dlp',
        description='DLP-safe external archiving with registered xattrs; '
                    'reopen-and-reconcile verification entry.')
    sub = parser.add_subparsers(dest='command', required=True)

    cap = sub.add_parser('capabilities',
                         help='probe which output formats can save xattrs')
    cap.add_argument('formats', nargs='*',
                    help='writer format names (default: all available)')
    cap.add_argument('--json', action='store_true')
    cap.set_defaults(func=_cmd_capabilities)

    exp = sub.add_parser('export',
                        help='run one export from a JSON local config')
    exp.add_argument('config', help='path to the export config JSON')
    exp.add_argument('--json', action='store_true')
    exp.set_defaults(func=_cmd_export)

    ver = sub.add_parser('verify',
                         help='reopen a package and reconcile it against '
                              'the allowlist and the originals')
    ver.add_argument('package', help='delivered archive to audit')
    ver.add_argument('--allowlist', required=True,
                     help='registered-attribute permit list JSON')
    ver.add_argument('--original-package',
                     help='original input package (copy-entry source)')
    ver.add_argument('--internal-file', action='append', default=[],
                     help='original internal file, optionally PATH=ARCNAME; '
                          'repeatable')
    ver.add_argument('--format',
                     help='writer format of the package (default: inferred)')
    ver.add_argument('--report', help='write the JSON reconciliation report')
    ver.add_argument('--json', action='store_true')
    ver.set_defaults(func=_cmd_verify)

    demo = sub.add_parser('demo',
                          help='build and run the canonical acceptance '
                               'scenario in a temp/work directory')
    demo.add_argument('--workdir', help='directory for samples and reports')
    demo.add_argument('--json', action='store_true')
    demo.set_defaults(func=_cmd_demo)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
