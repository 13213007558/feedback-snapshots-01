#!/usr/bin/python

#    This file is part of python-registry.
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.

"""
Read-only typed export support for registry values.

This module deliberately does not change the decoding behavior exposed by
``RegistryValue.value()`` or ``RegistryValue.raw_data()``.  It provides a
separate, explicit surface for producing records that are safe to hand to
another team: every record is bound to the snapshot it came from and every
value is classified by its actual registry data type.
"""

from __future__ import absolute_import, unicode_literals

import binascii
import datetime
import hashlib
import io
import os

from . import Registry
from . import RegistryParse

_UNKNOWN_TYPE_NAME = "Unknown"
_TYPE_NAMES = {
    Registry.RegSZ: "RegSZ",
    Registry.RegExpandSZ: "RegExpandSZ",
    Registry.RegBin: "RegBin",
    Registry.RegDWord: "RegDWord",
    Registry.RegMultiSZ: "RegMultiSZ",
    Registry.RegQWord: "RegQWord",
    Registry.RegNone: "RegNone",
    Registry.RegBigEndian: "RegBigEndian",
    Registry.RegLink: "RegLink",
    Registry.RegResourceList: "RegResourceList",
    Registry.RegFullResourceDescriptor: "RegFullResourceDescriptor",
    Registry.RegResourceRequirementsList: "RegResourceRequirementsList",
    RegistryParse.RegFileTime: "RegFileTime",
    RegistryParse.RegUint8: "RegUint8",
    RegistryParse.RegInt16: "RegInt16",
    RegistryParse.RegUint16: "RegUint16",
    RegistryParse.RegInt32: "RegInt32",
    RegistryParse.RegUint32: "RegUint32",
    RegistryParse.RegInt64: "RegInt64",
    RegistryParse.RegUint64: "RegUint64",
    RegistryParse.RegFloat: "RegFloat",
    RegistryParse.RegDouble: "RegDouble",
    RegistryParse.RegUnicodeChar: "RegUnicodeChar",
    RegistryParse.RegBoolean: "RegBoolean",
    RegistryParse.RegUnicodeString: "RegUnicodeString",
    RegistryParse.RegCompositeValue: "RegCompositeValue",
    RegistryParse.RegDateTimeOffset: "RegDateTimeOffset",
    RegistryParse.RegTimeSpan: "RegTimeSpan",
    RegistryParse.RegGUID: "RegGUID",
    RegistryParse.RegUnk111: "RegUnk111",
    RegistryParse.RegUnk112: "RegUnk112",
    RegistryParse.RegUnk113: "RegUnk113",
    RegistryParse.RegBytesArray: "RegBytesArray",
    RegistryParse.RegInt16Array: "RegInt16Array",
    RegistryParse.RegUint16Array: "RegUint16Array",
    RegistryParse.RegInt32Array: "RegInt32Array",
    RegistryParse.RegUInt32Array: "RegUInt32Array",
    RegistryParse.RegInt64Array: "RegInt64Array",
    RegistryParse.RegUInt64Array: "RegUInt64Array",
    RegistryParse.RegFloatArray: "RegFloatArray",
    RegistryParse.RegDoubleArray: "RegDoubleArray",
    RegistryParse.RegUnicodeCharArray: "RegUnicodeCharArray",
    RegistryParse.RegBooleanArray: "RegBooleanArray",
    RegistryParse.RegUnicodeStringArray: "RegUnicodeStringArray",
}

# Types with an unambiguous native Python representation in this library.
_TEXT_TYPES = frozenset((Registry.RegSZ, Registry.RegExpandSZ, Registry.RegMultiSZ))
_NUMBER_TYPES = frozenset((Registry.RegDWord, Registry.RegQWord))
_BYTES_TYPES = frozenset((Registry.RegBin, Registry.RegNone, Registry.RegBigEndian,
                          Registry.RegLink, Registry.RegResourceList,
                          Registry.RegFullResourceDescriptor,
                          Registry.RegResourceRequirementsList))


class RegistryExportError(Registry.RegistryParse.RegistryException):
    """Base class for export-related failures.

    The message is intentionally suitable for sharing: it never includes the
    hive contents or the name/value data, only structural identifiers that the
    caller supplied or that are safe to disclose.
    """

    def __init__(self, code, message=None):
        super(RegistryExportError, self).__init__(message or code)
        self.code = code
        self.message = message or code

    def __str__(self):
        return "%s: %s" % (self.code, self.message)


class SnapshotError(RegistryExportError):
    """Raised when a snapshot cannot be opened or identified."""


class RuleError(RegistryExportError):
    """Raised when an export rule is malformed."""


class KeyNotFoundError(RegistryExportError):
    """The requested key path is not present in the snapshot."""


class ValueNotFoundError(RegistryExportError):
    """The requested value name is not present in the requested key."""


class ValueReadError(RegistryExportError):
    """A value exists but its data cannot be read safely."""


class Snapshot(object):
    """An immutable identity for one offline registry snapshot.

    ``source`` is an opaque caller-supplied identifier (for example an evidence
    number or a relative filename).  It is never a full local path: only its
    basename is retained.  The digest binds records to the exact bytes read.
    """

    __slots__ = ("source", "sha256", "size")

    def __init__(self, source, sha256, size):
        self.source = source
        self.sha256 = sha256
        self.size = size

    def __repr__(self):
        return 'Snapshot(source="{0}", sha256="{1}", size={2})'.format(
            self.source, self.sha256, self.size)

    @property
    def digest(self):
        return self.sha256

    @property
    def identity(self):
        return self.sha256

    @property
    def name(self):
        return self.source

    def as_dict(self):
        return {"source": self.source, "sha256": self.sha256, "size": self.size}

    to_dict = as_dict


def _safe_source(source):
    if source is None:
        return None
    # Never leak directory structure from the analyst's workstation.  Accept
    # either a basename or a path and retain only the final component.
    return os.path.basename(str(source))


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def load_snapshot(filelikeobject, source=None):
    """Read a hive once and return ``(snapshot, round_trip_bytes)``.

    Passing a path keeps the snapshot identity bound to exactly the bytes that
    were parsed.  Callers that already have bytes may pass them directly; the
    returned bytes are a private copy suitable for later re-opening.
    """
    if isinstance(filelikeobject, (bytes, bytearray)):
        data = bytes(filelikeobject)
    else:
        try:
            data = filelikeobject.read()
        except AttributeError:
            with open(filelikeobject, "rb") as f:
                data = f.read()
        data = bytes(data)
    src = _safe_source(source)
    if src is None and not isinstance(filelikeobject, (bytes, bytearray)):
        try:
            src = os.path.basename(os.fspath(filelikeobject))
        except TypeError:
            src = None
    snapshot = Snapshot(src, _digest(data), len(data))
    return snapshot, data


def open_snapshot(snapshot, data):
    """Open a snapshot from its private byte copy.

    A fresh ``Registry`` is created for each call so that a caller can re-read
    one snapshot independently without affecting another open analysis.
    """
    if not isinstance(snapshot, Snapshot):
        raise SnapshotError("invalid-snapshot", "snapshot identity is required")
    if not isinstance(data, (bytes, bytearray)):
        raise SnapshotError("invalid-snapshot-data", "snapshot bytes are required")
    data = bytes(data)
    if _digest(data) != snapshot.sha256:
        raise SnapshotError("snapshot-digest-mismatch",
                            "snapshot bytes do not match the recorded digest")
    try:
        return Registry.Registry(io.BytesIO(data))
    except Exception:
        # Do not echo parser exception text: it may contain hive content.
        raise SnapshotError("unreadable-snapshot", "registry snapshot could not be parsed")


def type_name(data_type):
    """Return a stable, shareable name for ``data_type`` without echoing data."""
    return _TYPE_NAMES.get(data_type, _UNKNOWN_TYPE_NAME)


def _value_key(name):
    return "(default)" if name == "" else name


def value_name(value):
    """Return the external name for a value, mapping the unnamed value."""
    name = value.name()
    return _value_key(name)


def _type_family(data_type):
    if data_type in _TEXT_TYPES:
        return "text"
    if data_type in _NUMBER_TYPES:
        return "number"
    if data_type in _BYTES_TYPES:
        return "bytes"
    if data_type == RegistryParse.RegFileTime:
        return "time"
    if data_type == RegistryParse.RegDateTimeOffset:
        return "time"
    if data_type == RegistryParse.RegTimeSpan:
        return "duration"
    if data_type == RegistryParse.RegGUID:
        return "guid"
    if data_type in (RegistryParse.RegUnicodeChar, RegistryParse.RegCompositeValue):
        return "composite"
    # Settings-derived types and unrecognized types are retained as raw bytes;
    # callers that need to distinguish them can use ``type_name``.
    return "bytes" if data_type in _TYPE_NAMES else "unknown"


def _raw_bytes(value):
    try:
        data = value.raw_data()
    except Exception:
        raise ValueReadError("value-data-unreadable", "value data could not be read")
    return bytes(data)


def _decoded(value, data_type, raw):
    """Decode only when doing so is unambiguous; otherwise retain raw bytes."""
    if data_type in _TEXT_TYPES or data_type in _NUMBER_TYPES:
        try:
            return value.value()
        except Exception:
            raise ValueReadError("value-decode-failed",
                                 "value bytes could not be decoded for its type")
    if data_type == RegistryParse.RegFileTime:
        try:
            return value.value().isoformat()
        except Exception:
            raise ValueReadError("value-decode-failed",
                                 "value timestamp could not be decoded")
    # Binary, unknown, and settings-derived composite values are preserved as
    # raw bytes so no source content is lost or guessed.
    return raw


class TypedValue(object):
    """An immutable typed value record.

    The pair ``(data_type, type_name)`` is the complete type identity.  For
    unknown types, ``type_name`` is ``"Unknown"`` and ``value`` holds the exact
    original bytes so the caller can retain them without interpretation.
    """

    __slots__ = ("name", "data_type", "type_name", "type_family", "value",
                 "raw", "is_default")

    def __init__(self, name, data_type, type_name, type_family, value, raw, is_default):
        self.name = name
        self.data_type = data_type
        self.type_name = type_name
        self.type_family = type_family
        self.value = value
        self.raw = raw
        self.is_default = is_default

    def __repr__(self):
        return 'TypedValue(name="{0}", type="{1}", type_name="{2}")'.format(
            self.name, self.data_type, self.type_name)

    def as_dict(self):
        """Return a JSON-serializable, shareable representation.

        Byte payloads use a small tagged object so callers can transport them
        losslessly without base64 being implicit or locale-dependent.
        """
        def encode(value):
            if isinstance(value, (bytes, bytearray)):
                return {"format": "hex", "data": binascii.hexlify(bytes(value)).decode("ascii")}
            if isinstance(value, datetime.datetime):
                return {"format": "value", "data": value.isoformat()}
            if isinstance(value, list):
                return {"format": "list", "data": list(value)}
            return {"format": "value", "data": value}

        return {
            "name": self.name,
            "is_default": self.is_default,
            "data_type": self.data_type,
            "type_name": self.type_name,
            "type_family": self.type_family,
            "value": encode(self.value),
            "raw": encode(self.raw),
        }

    to_dict = as_dict


class ExportedValue(object):
    """One exported value bound to a snapshot, key path, and value name."""

    __slots__ = ("snapshot", "key_path", "value")

    def __init__(self, snapshot, key_path, value):
        self.snapshot = snapshot
        self.key_path = key_path
        self.value = value

    @property
    def identity(self):
        return (self.snapshot.sha256, self.key_path, self.value.name, self.value.data_type)

    @property
    def snapshot_id(self):
        return self.snapshot.sha256

    @property
    def value_name(self):
        return self.value.name

    @property
    def name(self):
        return self.value.name

    @property
    def data_type(self):
        return self.value.data_type

    @property
    def type_name(self):
        return self.value.type_name

    @property
    def type_family(self):
        return self.value.type_family

    @property
    def decoded(self):
        return self.value.value

    @property
    def raw(self):
        return self.value.raw

    @property
    def is_default(self):
        return self.value.is_default

    def __repr__(self):
        return 'ExportedValue(snapshot="{0}", key_path="{1}", value={2})'.format(
            self.snapshot.source, self.key_path, self.value)

    def as_dict(self):
        return {
            "snapshot": self.snapshot.as_dict(),
            "key_path": self.key_path,
            "value": self.value.as_dict(),
        }

    to_dict = as_dict


class ExportErrorRecord(object):
    """A sanitized failure record tied to a snapshot and rule.

    ``detail`` contains a stable error code, never hive bytes or value data.
    ``key_path`` and ``value_name`` are the rule's identifiers so consumers can
    correlate the failure without seeing unrelated registry content.
    """

    __slots__ = ("snapshot", "key_path", "value_name", "code", "detail")

    def __init__(self, snapshot, key_path, value_name, code, detail):
        self.snapshot = snapshot
        self.key_path = key_path
        self.value_name = value_name
        self.code = code
        self.detail = detail

    @property
    def snapshot_id(self):
        return self.snapshot.sha256

    @property
    def reason(self):
        return self.code

    @property
    def message(self):
        return self.detail

    def __repr__(self):
        return 'ExportErrorRecord(snapshot="{0}", key_path="{1}", value_name="{2}", code="{3}")'.format(
            self.snapshot.source, self.key_path, self.value_name, self.code)

    def as_dict(self):
        return {
            "snapshot": self.snapshot.as_dict(),
            "key_path": self.key_path,
            "value_name": self.value_name,
            "code": self.code,
            "detail": self.detail,
        }

    to_dict = as_dict


class ExportRule(object):
    """Bind one value identity to one snapshot.

    ``key_path`` is the complete key path as returned by ``RegistryKey.path()``.
    ``value_name`` uses ``"(default)"`` for the unnamed value.  A rule never
    matches on key path alone, so a default value and named values in the same
    key remain distinct.

    A rule may optionally retain the exact bytes loaded for its snapshot.  When
    present, ``read_rule`` and ``export_values`` can re-open that snapshot
    independently without a separate byte argument.
    """

    __slots__ = ("snapshot", "key_path", "value_name", "data")

    def __init__(self, snapshot, key_path, value_name, data=None):
        if not isinstance(snapshot, Snapshot):
            raise RuleError("invalid-rule-snapshot", "rule requires a snapshot identity")
        if not isinstance(key_path, str) or not key_path:
            raise RuleError("invalid-rule-path", "rule requires a complete key path")
        if not isinstance(value_name, str) or not value_name:
            raise RuleError("invalid-rule-value", "rule requires a value name")
        if data is not None:
            if not isinstance(data, (bytes, bytearray)):
                raise RuleError("invalid-rule-data", "rule bytes must be bytes")
            if _digest(bytes(data)) != snapshot.sha256:
                raise RuleError("rule-data-mismatch",
                                "rule bytes do not match the snapshot identity")
            data = bytes(data)
        self.snapshot = snapshot
        self.key_path = key_path
        self.value_name = _value_key(value_name)
        self.data = data

    @property
    def snapshot_id(self):
        return self.snapshot.sha256

    def __repr__(self):
        return 'ExportRule(source="{0}", key_path="{1}", value_name="{2}")'.format(
            self.snapshot.source, self.key_path, self.value_name)

    def as_dict(self):
        return {
            "snapshot": self.snapshot.as_dict(),
            "key_path": self.key_path,
            "value_name": self.value_name,
        }

    to_dict = as_dict


def _find_key(registry, key_path):
    """Find a key using an exact, case-insensitive path walk.

    ``RegistryKey.path()`` includes the root key name, so a path such as
    ``TimeZoneInformation`` is matched directly.  Paths beginning with a
    different root name are also accepted by walking from that key's parent.
    """
    if not isinstance(key_path, str) or not key_path:
        raise KeyNotFoundError("invalid-key-path", "key path is empty")
    normalized = key_path.strip("\\")
    parts = normalized.split("\\")
    root = registry.root()
    root_name = root.name()
    if parts and parts[0].lower() == root_name.lower():
        parts = parts[1:]
    key = root
    for part in parts:
        if part == "":
            continue
        try:
            key = key.subkey(part)
        except Registry.RegistryKeyNotFoundException:
            raise KeyNotFoundError("key-not-found", "key path is not present in the snapshot")
        except RegistryParse.RegistryException:
            raise KeyNotFoundError("key-unreadable", "key path could not be read")
    return key


def _find_value(key, value_name):
    value_name = _value_key(value_name)
    try:
        value = key.value(value_name)
    except Registry.RegistryValueNotFoundException:
        raise ValueNotFoundError("value-not-found",
                                 "value name is not present in the key")
    except RegistryParse.RegistryException:
        raise ValueReadError("value-unreadable", "value could not be read")
    # Ensure the returned value really is the requested name (defensive against
    # any future name matching changes).
    if value_name.lower() != _value_key(value.name()).lower():
        raise ValueNotFoundError("value-not-found",
                                 "value name is not present in the key")
    return value


def read_rule(snapshot, data, rule):
    """Read one rule from a freshly opened snapshot.

    Returns either an ``ExportedValue`` or an ``ExportErrorRecord``.  A rule
    for another snapshot is rejected rather than silently matched.  If
    ``data`` is ``None``, the rule's retained snapshot bytes are used.
    """
    if not isinstance(rule, ExportRule):
        raise RuleError("invalid-rule", "export rule is required")
    if rule.snapshot.sha256 != snapshot.sha256:
        raise RuleError("rule-snapshot-mismatch", "rule belongs to a different snapshot")
    if data is None:
        if rule.data is None:
            raise RuleError("missing-rule-data", "rule has no retained snapshot bytes")
        data = rule.data
    try:
        registry = open_snapshot(snapshot, data)
    except SnapshotError as e:
        return ExportErrorRecord(snapshot, rule.key_path, rule.value_name, e.code, e.message)
    try:
        key = _find_key(registry, rule.key_path)
    except KeyNotFoundError as e:
        return ExportErrorRecord(snapshot, rule.key_path, rule.value_name, e.code, e.message)
    try:
        value = _find_value(key, rule.value_name)
    except RegistryExportError as e:
        return ExportErrorRecord(snapshot, rule.key_path, rule.value_name, e.code, e.message)

    data_type = value.value_type()
    resolved_type_name = type_name(data_type)
    family = _type_family(data_type)
    try:
        raw = _raw_bytes(value)
        decoded = _decoded(value, data_type, raw)
    except RegistryExportError as e:
        return ExportErrorRecord(snapshot, rule.key_path, rule.value_name, e.code, e.message)

    typed = TypedValue(_value_key(value.name()), data_type, resolved_type_name, family,
                       decoded, raw, value.name() == _value_key(""))
    return ExportedValue(snapshot, key.path(), typed)


def export_values(snapshot, data, rules):
    """Read all rules from one snapshot, preserving rule order.

    Each rule opens a fresh view of the snapshot, so callers can re-run any
    rule independently and get the same source key and type.  ``data`` may be
    ``None`` when every rule retains its snapshot bytes.

    Returns a list where each item is either an ``ExportedValue`` or an
    ``ExportErrorRecord``.  The latter is intended for shared error reporting:
    it carries the snapshot identity, rule identifiers, and a stable code.
    """
    return [read_rule(snapshot, data, rule) for rule in rules]


def export_rules(rules):
    """Read every rule using the snapshot bytes retained by each rule.

    This supports interleaving records from multiple snapshots while keeping
    each record bound to its own source and data type.
    """
    return [read_rule(rule.snapshot, rule.data, rule) for rule in rules]


def read_snapshot(snapshot, data):
    """Return a fresh ``Registry`` for continued analysis of one snapshot.

    The original value API remains available on the returned object, so a
    caller can continue decoding in the same analysis round without using the
    export surface.
    """
    return open_snapshot(snapshot, data)

# Friendly aliases for callers that prefer explicit or shorter names.
load = load_snapshot
register = ExportRule
RegistrationRule = ExportRule
SnapshotIdentity = Snapshot
read_registered_values = export_values
export_registered_values = export_values
export = export_values
