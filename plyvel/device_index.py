"""
Version-aware device index storage built on top of Plyvel/LevelDB.

The device index stores device records under custom Plyvel comparator
ordering.  The comparator is registered under the *stable* name
``b"device-index"`` in every deployment generation.  LevelDB persists the
comparator name in its MANIFEST and only checks that string when opening a
database: a same-named comparator whose *semantics* changed therefore opens
without any error, while existing SST files (and the ordering assumptions of
range scans and compaction) still follow the old rule.  With a tiny sample
everything may still live in the WAL/memtable and reads look fine; after
background compaction and a reopen the old-ordered SSTs make new-order range
seeks skip boundary keys (a merged scan can also surface duplicates).

This module adds the missing generation contract on top of Plyvel:

* an explicit format/order marker inside the key space
  (``FORMAT_MARKER_KEY``) plus an atomic sidecar file
  (``DEVICE_INDEX_FORMAT``) so a compatible 100k-item library can be
  reopened with one cheap filesystem read plus a point lookup -- no full
  key scan;
* :func:`inspect_format` classifies a directory as ``current`` (safe to open
  with the current comparator), ``legacy`` (written by the old equivalence
  grouping and requiring migration) or ``empty``/``missing``/``unknown``;
* :func:`open_device_index` defaults to a strict gate: a legacy directory is
  rejected with :class:`LegacyFormatError` instead of being silently read
  with the wrong ordering;
* :func:`migrate_database` copies every committed key/value through the
  *source generation's* comparator (the ordering the existing SSTs and
  replayed WAL obey) into a fresh current-order database, verifies the
  complete map and boundary windows by real reads, and
  :func:`migrate_device_index` performs an atomic staging -> backup -> swap
  cutover with a journal and rollback/recovery helpers;
* the migration accepts a live source handle and a ``quiesce`` callback so a
  small set of still-old-order boundary keys can be modified concurrently
  while the copy runs and the last acknowledged writes are reconciled.

Key layout (all keys are bytes):

* metadata namespace: ``b"\\x00meta/..."`` -- bytewise identical and first
  in both comparator generations, so format markers are always reachable;
* device keys: ``b"\\x01" + class_tag + b"\\x1f" + device_id``.

Generation 1 (legacy, ``order_rule=1``) grouped business-equivalent classes
into shared rank buckets and ordered by ``(group rank, device id, tag)``:
``sensor``/``sensorpro`` share rank 0, ``gateway``/``gw`` rank 1,
``controller`` rank 2.  Generation 2 (current, ``order_rule=2``) uses the
canonical full-key lexicographic (bytewise) order, splitting those groups
back into raw tag order.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, Iterable, Sequence

import plyvel

__all__ = [
    "FORMAT_FAMILY", "COMPARATOR_NAME", "FORMAT_VERSION",
    "ORDER_RULE_LEGACY", "ORDER_RULE_CURRENT", "FORMAT_MARKER_KEY",
    "SIDECAR_NAME", "LEGACY_CLASS_GROUPS",
    "DeviceIndexError", "LegacyFormatError", "UnsupportedFormatError",
    "ComparatorIdentityError", "MigrationError", "CutoverJournalError",
    "device_key", "parse_device_key", "class_prefix", "class_range",
    "prefix_upper_bound", "current_compare", "legacy_compare",
    "CURRENT_COMPARATOR", "LEGACY_COMPARATOR",
    "encode_marker", "decode_marker", "marker_is_current",
    "read_sidecar", "write_sidecar", "inspect_format", "FormatInfo",
    "read_format_marker", "collect_key_values", "fingerprint_key_values",
    "map_fingerprint", "WindowResult", "scan_window", "check_window",
    "check_device_boundaries", "device_boundary_windows",
    "IndexView", "LegacyIndex", "DeviceIndex", "open_legacy",
    "open_device_index", "MigrationReport", "migrate_database",
    "migrate_device_index", "rollback_migration", "recover_cutover",
    "ReopenBenchmark", "benchmark_reopen", "verify_index_path", "main",
]

# ---------------------------------------------------------------------------
# Format identity
# ---------------------------------------------------------------------------

FORMAT_FAMILY = "device-index"
COMPARATOR_NAME = b"device-index"

FORMAT_VERSION = 2
ORDER_RULE_LEGACY = 1
ORDER_RULE_CURRENT = 2

#: In-key-space marker; the ``\x00`` prefix keeps it in a namespace ordered
#: identically (and first) by both comparator generations.
FORMAT_MARKER_KEY = b"\x00meta/device-index/format"
MARKER_PREFIX = b"\x00meta/device-index/"

#: Sidecar file inside the database directory (LevelDB ignores unknown
#: files).  Gives the reopen fast path a verdict without opening LevelDB.
SIDECAR_NAME = "DEVICE_INDEX_FORMAT"
JOURNAL_SUFFIX = ".migration-journal.json"

META_NAMESPACE_PREFIX = b"\x00"
DEVICE_NAMESPACE_PREFIX = b"\x01"
KEY_SEPARATOR = b"\x1f"

#: Legacy equivalence groups: rank -> class tags packed into one bucket.
LEGACY_CLASS_GROUPS: tuple[tuple[int, tuple[bytes, ...]], ...] = (
    (0, (b"sensor", b"sensorpro")),
    (1, (b"gateway", b"gw")),
    (2, (b"controller",)),
)
LEGACY_GROUP_OF: dict[bytes, int] = {
    tag: rank for rank, tags in LEGACY_CLASS_GROUPS for tag in tags
}

STATE_MISSING = "missing"
STATE_EMPTY = "empty"
STATE_CURRENT = "current"
STATE_LEGACY = "legacy"
STATE_UNKNOWN = "unknown"


class DeviceIndexError(Exception):
    """Base class for device-index storage errors."""


class LegacyFormatError(DeviceIndexError):
    """A generation-1 directory was opened with current ordering.

    The database is not corrupt: its SSTs and WAL follow the legacy
    comparator semantics.  Use :func:`open_legacy` for forensic reads or
    run :func:`migrate_device_index` before using the current store.
    """


class UnsupportedFormatError(DeviceIndexError):
    """The format marker/sidecar declares an unknown generation."""


class ComparatorIdentityError(DeviceIndexError):
    """The LevelDB MANIFEST comparator name does not match."""


class MigrationError(DeviceIndexError):
    """Migration verification or cutover failed; the source is preserved."""


class CutoverJournalError(DeviceIndexError):
    """The cutover journal describes an unrecoverable intermediate state."""


# ---------------------------------------------------------------------------
# Key encoding and comparator generations
# ---------------------------------------------------------------------------


def as_bytes(value, *, name: str = "key") -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise TypeError("%s must be bytes or str, got %r" % (name, type(value).__name__))


def device_key(class_tag, device_id) -> bytes:
    """Build a device index key ``\\x01<class>\\x1f<device id>``."""
    return (
        DEVICE_NAMESPACE_PREFIX
        + as_bytes(class_tag, name="class_tag")
        + KEY_SEPARATOR
        + as_bytes(device_id, name="device_id")
    )


def parse_device_key(key: bytes):
    """Return ``(class_tag, device_id)`` for device keys, else ``None``."""
    if not isinstance(key, bytes) or key[:1] != DEVICE_NAMESPACE_PREFIX:
        return None
    body = key[1:]
    tag, separator, device_id = body.partition(KEY_SEPARATOR)
    if not separator:
        return None
    return tag, device_id


def _byte_compare(left: bytes, right: bytes) -> int:
    if left == right:
        return 0
    return -1 if left < right else 1


def current_compare(left: bytes, right: bytes) -> int:
    """Generation-2 ordering: canonical full-key lexicographic byte order."""
    return _byte_compare(left, right)


def legacy_compare(left: bytes, right: bytes) -> int:
    """Generation-1 ordering with business-equivalent classes grouped.

    The projection is a pure total function of the key and the original key
    is appended as a final tie-break.  The callback must never raise: a
    Python exception from a Plyvel comparator aborts the LevelDB process.
    """
    left_meta = left[:1] == META_NAMESPACE_PREFIX
    right_meta = right[:1] == META_NAMESPACE_PREFIX
    if left_meta and right_meta:
        return _byte_compare(left, right)
    if left_meta:
        return -1
    if right_meta:
        return 1

    left_parsed = parse_device_key(left)
    right_parsed = parse_device_key(right)
    if left_parsed is None or right_parsed is None:
        left_proj = b"\x02raw\x00" + left
        right_proj = b"\x02raw\x00" + right
    else:
        left_tag, left_id = left_parsed
        right_tag, right_id = right_parsed
        left_rank = LEGACY_GROUP_OF.get(left_tag, 0xFE)
        right_rank = LEGACY_GROUP_OF.get(right_tag, 0xFE)
        left_proj = (
            b"\x01g" + bytes([left_rank]) + left_id + b"\x00t"
            + left_tag + b"\x00k" + left
        )
        right_proj = (
            b"\x01g" + bytes([right_rank]) + right_id + b"\x00t"
            + right_tag + b"\x00k" + right
        )
    return _byte_compare(left_proj, right_proj)


LEGACY_COMPARATOR = legacy_compare
CURRENT_COMPARATOR = current_compare


def prefix_upper_bound(prefix: bytes):
    """Exclusive upper bound for all keys with ``prefix`` (increment last byte)."""
    if not prefix:
        return None
    boundary = bytearray(prefix)
    for index in range(len(boundary) - 1, -1, -1):
        if boundary[index] != 0xFF:
            boundary[index] += 1
            del boundary[index + 1:]
            return bytes(boundary)
    return None


def class_prefix(class_tag) -> bytes:
    return DEVICE_NAMESPACE_PREFIX + as_bytes(class_tag, name="class_tag") + KEY_SEPARATOR


def class_range(class_tag):
    """Return ``(start, stop)`` for every key of one class under current order."""
    prefix = class_prefix(class_tag)
    return prefix, prefix_upper_bound(prefix)


# ---------------------------------------------------------------------------
# Format marker and on-disk classification
# ---------------------------------------------------------------------------


def encode_marker(*, order_rule: int, comparator_name: bytes = COMPARATOR_NAME,
                  **extra: object) -> bytes:
    payload = {
        "family": FORMAT_FAMILY,
        "format_version": FORMAT_VERSION,
        "order_rule": order_rule,
        "comparator_name": comparator_name.decode("utf-8", "replace"),
    }
    payload.update(extra)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def decode_marker(raw):
    if not raw:
        return None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("family") != FORMAT_FAMILY:
        return None
    return payload


def marker_is_current(marker) -> bool:
    return bool(
        marker
        and marker.get("format_version") == FORMAT_VERSION
        and marker.get("order_rule") == ORDER_RULE_CURRENT
    )


def _sidecar_path(path: str) -> str:
    return os.path.join(path, SIDECAR_NAME)


def read_sidecar(path: str):
    try:
        with open(_sidecar_path(path), "rb") as handle:
            text = handle.read().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        fields[key.strip()] = value.strip()
    if fields.get("family") != FORMAT_FAMILY:
        return None
    try:
        fields["format_version_int"] = int(fields.get("format_version", ""))
        fields["order_rule_int"] = int(fields.get("order_rule", ""))
    except ValueError:
        return None
    return fields


def _atomic_write_text(destination: str, text: str) -> str:
    directory = os.path.dirname(destination) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-format-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, destination)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return destination


def write_sidecar(path: str, *, order_rule: int = ORDER_RULE_CURRENT,
                  extra=None) -> str:
    fields = {
        "family": FORMAT_FAMILY,
        "format_version": str(FORMAT_VERSION),
        "order_rule": str(order_rule),
        "comparator_name": COMPARATOR_NAME.decode(),
        "written_at_unix": "%.6f" % time.time(),
    }
    if extra:
        fields.update(extra)
    lines = ["# Device index format marker -- do not edit by hand"]
    lines.extend("%s=%s" % (key, value) for key, value in sorted(fields.items()))
    return _atomic_write_text(_sidecar_path(path), "\n".join(lines) + "\n")


def _directory_has_leveldb_files(path: str) -> bool:
    try:
        entries = os.listdir(path)
    except OSError:
        return False
    for entry in entries:
        if entry in ("CURRENT", "LOCK", "LOG") or entry.startswith("MANIFEST-"):
            return True
        if entry.endswith((".ldb", ".sst", ".log")):
            return True
    return False


@dataclass
class FormatInfo:
    path: str
    state: str
    format_version: "int | None" = None
    order_rule: "int | None" = None
    evidence: str = ""
    sidecar: "dict | None" = None
    marker: "dict | None" = None

    @property
    def safe_to_open_current(self) -> bool:
        return self.state == STATE_CURRENT

    @property
    def needs_migration(self) -> bool:
        return self.state == STATE_LEGACY

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "state": self.state,
            "format_version": self.format_version,
            "order_rule": self.order_rule,
            "evidence": self.evidence,
            "safe_to_open_current": self.safe_to_open_current,
            "needs_migration": self.needs_migration,
        }


def inspect_format(path) -> FormatInfo:
    """Classify a device-index directory without opening LevelDB.

    O(1) in the number of keys: the sidecar decides current directories and
    the LevelDB file set identifies pre-versioning legacy directories.
    """
    path_str = os.fspath(path)
    if isinstance(path_str, bytes):  # pragma: no cover - convenience
        path_str = path_str.decode(sys.getfilesystemencoding() or "utf-8")
    if not os.path.exists(path_str):
        return FormatInfo(path_str, STATE_MISSING, evidence="path does not exist")

    sidecar = read_sidecar(path_str)
    if sidecar is not None:
        if sidecar["format_version_int"] == FORMAT_VERSION and (
            sidecar["order_rule_int"] == ORDER_RULE_CURRENT
        ):
            return FormatInfo(
                path_str, STATE_CURRENT, FORMAT_VERSION, ORDER_RULE_CURRENT,
                evidence="sidecar " + SIDECAR_NAME, sidecar=sidecar,
            )
        return FormatInfo(
            path_str, STATE_UNKNOWN, sidecar["format_version_int"],
            sidecar["order_rule_int"],
            evidence="sidecar declares unsupported format/order generation",
            sidecar=sidecar,
        )

    if not os.path.isdir(path_str):
        return FormatInfo(path_str, STATE_UNKNOWN, evidence="path is not a directory")

    try:
        entries = os.listdir(path_str)
    except OSError as exc:
        return FormatInfo(path_str, STATE_UNKNOWN, evidence="cannot list directory: %s" % exc)

    if not entries:
        return FormatInfo(path_str, STATE_EMPTY, evidence="empty directory")

    if _directory_has_leveldb_files(path_str):
        return FormatInfo(
            path_str, STATE_LEGACY, 1, ORDER_RULE_LEGACY,
            evidence="LevelDB files present but no %s marker; the comparator "
            "name alone does not prove order semantics" % SIDECAR_NAME,
        )

    return FormatInfo(path_str, STATE_UNKNOWN, evidence="directory has no LevelDB files")


def read_format_marker(db) -> "dict | None":
    return decode_marker(db.get(FORMAT_MARKER_KEY))


# ---------------------------------------------------------------------------
# Read verification primitives
# ---------------------------------------------------------------------------


def collect_key_values(db, *, include_meta: bool = False) -> dict[bytes, bytes]:
    """Complete latest key/value map from a full forward scan."""
    result: dict[bytes, bytes] = {}
    for key, value in db.iterator():
        if not include_meta and key.startswith(MARKER_PREFIX):
            continue
        result[key] = value
    return result


def fingerprint_key_values(items: Iterable[tuple[bytes, bytes]]) -> str:
    digest = hashlib.sha256()
    count = 0
    for key, value in items:
        digest.update(len(key).to_bytes(8, "little"))
        digest.update(key)
        digest.update(len(value).to_bytes(8, "little"))
        digest.update(value)
        count += 1
    digest.update(b"count=%d" % count)
    return digest.hexdigest()


def map_fingerprint(key_values: dict[bytes, bytes]) -> str:
    return fingerprint_key_values(sorted(key_values.items()))


@dataclass
class WindowResult:
    label: str
    start: bytes
    stop: "bytes | None"
    expected_count: int
    read_count: int
    missing: list[bytes] = field(default_factory=list)
    extra: list[bytes] = field(default_factory=list)
    duplicate_keys: list[bytes] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.missing or self.extra or self.duplicate_keys)

    def as_dict(self) -> dict:
        return {
            "label": self.label,
            "expected_count": self.expected_count,
            "read_count": self.read_count,
            "missing": [key.hex() for key in self.missing],
            "extra": [key.hex() for key in self.extra],
            "duplicate_keys": [key.hex() for key in self.duplicate_keys],
            "ok": self.ok,
        }


def scan_window(db, start: bytes, stop: "bytes | None" = None, *,
                reverse: bool = False) -> list[tuple[bytes, bytes]]:
    kwargs = {"start": start, "reverse": reverse}
    if stop is not None:
        kwargs["stop"] = stop
    return list(db.iterator(**kwargs))


def check_window(db, expected: dict[bytes, bytes], start: bytes,
                 stop: "bytes | None", *, label: str = "window") -> WindowResult:
    """Real-read a bounded range and reconcile it against an expected map.

    Bounds use Python byte comparison, matching the current bytewise
    comparator.  The check also flags keys surfaced more than once.
    """
    rows = scan_window(db, start, stop)
    read_keys = [key for key, _ in rows]
    expected_keys = sorted(
        key for key in expected if key >= start and (stop is None or key < stop)
    )
    read_set = set(read_keys)
    read_counts = Counter(read_keys)
    duplicate_keys = sorted(key for key, count in read_counts.items() if count > 1)
    missing = [key for key in expected_keys if key not in read_set]
    extra = [key for key in read_keys if key not in expected]
    return WindowResult(
        label=label, start=start, stop=stop,
        expected_count=len(expected_keys), read_count=len(read_keys),
        missing=missing, extra=extra, duplicate_keys=duplicate_keys,
    )


def device_boundary_windows(sample_ids: "Sequence[bytes]" = ()):
    """Windows straddling the legacy equivalence-group edges."""
    windows = [
        ("sensor-id-boundary", device_key(b"sensor", b"000008"),
         device_key(b"sensor", b"000016")),
        ("sensor-class-prefix", *class_range(b"sensor")),
        ("sensorpro-class-prefix", *class_range(b"sensorpro")),
        ("gateway-class-prefix", *class_range(b"gateway")),
        ("gw-class-prefix", *class_range(b"gw")),
        ("controller-class-prefix", *class_range(b"controller")),
        ("gw-to-sensor-edge", device_key(b"gw", b"999999"),
         device_key(b"sensor", b"000001")),
    ]
    if sample_ids:
        first = sorted(sample_ids)[0]
        windows.append((
            "first-id-edge",
            device_key(b"sensor", first),
            prefix_upper_bound(device_key(b"sensor", first))
            or device_key(b"sensor", b"\xff"),
        ))
    return windows


def check_device_boundaries(db, expected: dict[bytes, bytes],
                            sample_ids: "Sequence[bytes]" = ()) -> list[WindowResult]:
    return [
        check_window(db, expected, start, stop, label=label)
        for label, start, stop in device_boundary_windows(sample_ids)
    ]


# ---------------------------------------------------------------------------
# Store handles
# ---------------------------------------------------------------------------


class IndexView:
    """Wrapper around an open Plyvel DB with a declared order rule."""

    order_rule: int = ORDER_RULE_CURRENT
    comparator: Callable = current_compare

    def __init__(self, db, *, owns_db: bool = True):
        self.db = db
        self._owns_db = owns_db
        self._closed = False
        self.format_marker = None

    def get(self, key, default=None):
        return self.db.get(as_bytes(key, name="key"), default=default)

    def put(self, key, value, *, sync: bool = False) -> None:
        self.db.put(as_bytes(key, name="key"), value, sync=sync)

    def delete(self, key, *, sync: bool = False) -> None:
        self.db.delete(as_bytes(key, name="key"), sync=sync)

    def iterator(self, **kwargs):
        return self.db.iterator(**kwargs)

    def snapshot(self):
        return self.db.snapshot()

    def compact_range(self, *, start=None, stop=None):
        self.db.compact_range(start=start, stop=stop)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._owns_db:
            self.db.close()

    @property
    def closed(self) -> bool:
        return self._closed

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __repr__(self) -> str:
        return "<%s order_rule=%d db=%r>" % (
            type(self).__name__, self.order_rule, getattr(self.db, "name", None),
        )


class LegacyIndex(IndexView):
    """A device-index directory opened with the generation-1 ordering."""

    order_rule = ORDER_RULE_LEGACY
    comparator = legacy_compare


class DeviceIndex(IndexView):
    """Current-generation (order rule 2) device index with the format gate."""

    order_rule = ORDER_RULE_CURRENT
    comparator = current_compare

    @classmethod
    def create(cls, path, *, comparator: Callable = current_compare,
               comparator_name: bytes = COMPARATOR_NAME,
               write_sidecar_file: bool = True, **db_kwargs) -> "DeviceIndex":
        path_str = os.fspath(path)
        if isinstance(path_str, bytes):  # pragma: no cover
            path_str = path_str.decode(sys.getfilesystemencoding() or "utf-8")
        os.makedirs(path_str, exist_ok=True)
        db = plyvel.DB(
            path_str, create_if_missing=True,
            comparator=comparator, comparator_name=comparator_name, **db_kwargs,
        )
        db.put(
            FORMAT_MARKER_KEY,
            encode_marker(order_rule=ORDER_RULE_CURRENT, comparator_name=comparator_name),
            sync=True,
        )
        if write_sidecar_file:
            write_sidecar(path_str, order_rule=ORDER_RULE_CURRENT)
        index = cls(db)
        index.format_marker = read_format_marker(db)
        return index

    @classmethod
    def open(cls, path, *, create_if_missing: bool = False,
             verify_marker: bool = True, **db_kwargs) -> "DeviceIndex":
        """Open a current-format index; legacy directories raise."""
        path_str = os.fspath(path)
        if isinstance(path_str, bytes):  # pragma: no cover
            path_str = path_str.decode(sys.getfilesystemencoding() or "utf-8")
        info = inspect_format(path_str)

        if info.state == STATE_MISSING:
            if create_if_missing:
                return cls.create(path_str, **db_kwargs)
            raise DeviceIndexError("device index does not exist: %s" % path_str)

        if info.state == STATE_LEGACY:
            raise LegacyFormatError(
                "device index at %s uses legacy comparator order "
                "(order_rule=%d; comparator name %r is unchanged). Opening it "
                "with the current order skips boundary keys. Migrate it with "
                "plyvel.device_index.migrate_device_index(%r) or "
                "`python -m plyvel.device_index migrate %s`."
                % (path_str, ORDER_RULE_LEGACY, COMPARATOR_NAME.decode(),
                   path_str, path_str)
            )

        if info.state == STATE_UNKNOWN:
            raise UnsupportedFormatError(
                "device index at %s has an unrecognized format marker: %s"
                % (path_str, info.evidence)
            )

        db = plyvel.DB(
            path_str, create_if_missing=create_if_missing,
            comparator=current_compare, comparator_name=COMPARATOR_NAME, **db_kwargs,
        )
        index = cls(db)
        if verify_marker:
            marker = read_format_marker(db)
            if marker_is_current(marker):
                index.format_marker = marker
                return index
            if info.sidecar is not None and marker is None:
                # Directories produced by the migration tooling carry the
                # sidecar atomically with the data; repair the key marker.
                db.put(FORMAT_MARKER_KEY,
                        encode_marker(order_rule=ORDER_RULE_CURRENT), sync=True)
                index.format_marker = read_format_marker(db)
                return index
            index.close()
            raise LegacyFormatError(
                "device index at %s has no current format marker in the key "
                "space; refusing to read it with the new ordering" % path_str
            )
        return index

    # -- domain helpers -----------------------------------------------------

    def put_device(self, class_tag, device_id, value: bytes, *, sync: bool = False):
        self.put(device_key(class_tag, device_id), value, sync=sync)

    def get_device(self, class_tag, device_id, default=None):
        return self.get(device_key(class_tag, device_id), default=default)

    def delete_device(self, class_tag, device_id, *, sync: bool = False):
        self.delete(device_key(class_tag, device_id), sync=sync)

    def iter_class(self, class_tag, *, reverse: bool = False):
        start, stop = class_range(class_tag)
        return self.iterator(start=start, stop=stop, reverse=reverse)

    def verify_complete(self, expected: dict[bytes, bytes],
                        sample_ids: "Sequence[bytes]" = ()) -> list[WindowResult]:
        actual = collect_key_values(self.db)
        missing = sorted(set(expected) - set(actual))
        extra = sorted(set(actual) - set(expected))
        wrong = [key for key in expected if key in actual and actual[key] != expected[key]]
        windows = check_device_boundaries(self.db, expected, sample_ids)
        bad_windows = [w for w in windows if not w.ok]
        if missing or extra or wrong or bad_windows:
            raise MigrationError(
                "post-migration verification failed: missing=%d extra=%d "
                "wrong=%d bad_windows=%s"
                % (len(missing), len(extra), len(wrong),
                   [w.as_dict() for w in bad_windows])
            )
        return windows


def open_legacy(path, **db_kwargs) -> LegacyIndex:
    """Open a legacy-generation directory with its matching comparator."""
    path_str = os.fspath(path)
    try:
        db = plyvel.DB(
            path_str, create_if_missing=False,
            comparator=legacy_compare, comparator_name=COMPARATOR_NAME, **db_kwargs,
        )
    except plyvel.Error as exc:
        if "Comparator" in str(exc) and "mismatch" in str(exc):
            raise ComparatorIdentityError(str(exc)) from exc
        raise
    return LegacyIndex(db)


def open_device_index(path, *, on_legacy: str = "reject",
                      create_if_missing: bool = False, **kwargs) -> IndexView:
    """Open a device index with the version gate.

    ``on_legacy`` is ``"reject"`` (default, :class:`LegacyFormatError`),
    ``"migrate"`` (in-place migration then current open) or
    ``"open-legacy"`` (legacy comparator for recovery/forensics).
    """
    if on_legacy == "open-legacy":
        return open_legacy(path, **kwargs)
    if on_legacy == "migrate":
        info = inspect_format(path)
        if info.state == STATE_LEGACY:
            migrate_device_index(path)
        return DeviceIndex.open(path, create_if_missing=create_if_missing, **kwargs)
    if on_legacy != "reject":
        raise ValueError("on_legacy must be 'reject', 'migrate' or 'open-legacy'")
    return DeviceIndex.open(path, create_if_missing=create_if_missing, **kwargs)


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------


@dataclass
class MigrationReport:
    source: str
    destination: str
    action: str
    source_order_rule: int
    target_order_rule: int
    source_count: int = 0
    copied_count: int = 0
    verified_count: int = 0
    source_fingerprint: str = ""
    target_fingerprint: str = ""
    windows: list = field(default_factory=list)
    backup_path: "str | None" = None
    journal_path: "str | None" = None
    duration_s: float = 0.0
    notes: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        if self.action == "already-current":
            return True
        return (
            self.source_count == self.verified_count
            and bool(self.source_fingerprint)
            and self.source_fingerprint == self.target_fingerprint
            and all(window.ok for window in self.windows)
        )

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "destination": self.destination,
            "action": self.action,
            "source_order_rule": self.source_order_rule,
            "target_order_rule": self.target_order_rule,
            "source_count": self.source_count,
            "copied_count": self.copied_count,
            "verified_count": self.verified_count,
            "source_fingerprint": self.source_fingerprint,
            "target_fingerprint": self.target_fingerprint,
            "windows": [window.as_dict() for window in self.windows],
            "backup_path": self.backup_path,
            "journal_path": self.journal_path,
            "duration_s": round(self.duration_s, 4),
            "ok": self.ok,
            "notes": self.notes,
        }


def _fresh_directory(path_str: str) -> str:
    if os.path.exists(path_str):
        if not os.path.isdir(path_str) or os.listdir(path_str):
            raise MigrationError(
                "destination already exists and is not empty: %s" % path_str)
    else:
        os.makedirs(path_str, exist_ok=True)
    return path_str


def _copy_iterator_batches(dst_db, iterator, batch_size: int,
                           progress, label: str) -> int:
    """Copy iterator KV into bounded explicit WriteBatches."""
    count = 0
    batch = dst_db.write_batch()
    pending = 0
    for key, value in iterator:
        batch.put(key, value)
        count += 1
        pending += 1
        if pending >= batch_size:
            batch.write()
            batch.clear()
            pending = 0
            if progress is not None and count % (batch_size * 8) == 0:
                progress("%s: %d keys" % (label, count))
    if pending:
        batch.write()
        batch.clear()
    return count


def migrate_database(
    source,
    destination,
    *,
    source_comparator: Callable = legacy_compare,
    source_name: bytes = COMPARATOR_NAME,
    target_comparator: Callable = current_compare,
    target_name: bytes = COMPARATOR_NAME,
    source_db=None,
    quiesce: "Callable[[], None] | None" = None,
    batch_size: int = 4096,
    write_marker: bool = True,
    write_sidecar_file: bool = True,
    verify: bool = True,
    check_boundaries: bool = True,
    sample_ids: "Sequence[bytes]" = (),
    progress: "Callable[[str], None] | None" = None,
) -> MigrationReport:
    """Copy every committed KV from one comparator generation into a new DB.

    The source is read with its own generation comparator (matching the
    physical order of its SSTs and replayed WAL).  A snapshot backs the
    bulk copy; ``quiesce`` runs afterwards so concurrent writers sharing the
    source handle can be stopped before the final reconciliation pass.
    """
    started = time.monotonic()

    if source_db is not None:
        src_db = source_db.db if isinstance(source_db, IndexView) else source_db
        source_path = getattr(src_db, "name", None) or os.fspath(source)
        owns_source = False
        # A caller-supplied handle was opened with the caller's comparator;
        # source_comparator is only used for the report's generation label.
        source_order = ORDER_RULE_LEGACY if source_comparator.__name__ == "legacy_compare" else -1
    else:
        source_path = os.fspath(source)
        src_db = plyvel.DB(
            source_path, create_if_missing=False,
            comparator=source_comparator, comparator_name=source_name,
        )
        owns_source = True
        source_order = (
            ORDER_RULE_LEGACY if source_comparator.__name__ == "legacy_compare" else -1
        )

    destination_path = _fresh_directory(os.fspath(destination))
    dst_db = plyvel.DB(
        destination_path, create_if_missing=True,
        comparator=target_comparator, comparator_name=target_name,
    )
    target_order = (
        ORDER_RULE_CURRENT if target_comparator.__name__ == "current_compare" else -1
    )

    report = MigrationReport(
        source=str(source_path), destination=destination_path,
        action="migrated", source_order_rule=source_order,
        target_order_rule=target_order,
    )

    try:
        def emit(message: str) -> None:
            if progress is not None:
                progress(message)

        snapshot = src_db.snapshot()
        try:
            snapshot_count = _copy_iterator_batches(
                dst_db, snapshot.iterator(), batch_size, progress, "snapshot-copy")
        finally:
            snapshot.close()
        report.copied_count = snapshot_count
        emit("snapshot copy committed: %d keys" % snapshot_count)

        if quiesce is not None:
            emit("quiescing concurrent writers")
            quiesce()

        final_count = _copy_iterator_batches(
            dst_db, src_db.iterator(), batch_size, progress, "final-reconcile")
        report.copied_count = final_count
        emit("final reconciliation committed: %d keys" % final_count)

        if write_marker:
            dst_db.put(
                FORMAT_MARKER_KEY,
                encode_marker(
                    order_rule=ORDER_RULE_CURRENT,
                    comparator_name=target_name,
                    migrated_from_order_rule=source_order,
                    source=str(source_path),
                    source_count=final_count,
                ),
                sync=True,
            )
        if write_sidecar_file:
            write_sidecar(
                destination_path, order_rule=ORDER_RULE_CURRENT,
                extra={"migrated_from": str(source_path),
                       "key_count": str(final_count)},
            )

        if verify:
            source_map = collect_key_values(src_db)
            target_map = collect_key_values(dst_db)
            report.source_count = len(source_map)
            report.verified_count = len(target_map)
            report.source_fingerprint = map_fingerprint(source_map)
            report.target_fingerprint = map_fingerprint(target_map)
            if source_map != target_map:
                missing = sorted(set(source_map) - set(target_map))
                wrong = [
                    key for key in source_map
                    if key in target_map and target_map[key] != source_map[key]
                ]
                raise MigrationError(
                    "map verification failed %s -> %s: missing=%d wrong=%d"
                    % (source_path, destination_path, len(missing), len(wrong)))
            if check_boundaries and target_comparator is current_compare:
                report.windows = check_device_boundaries(
                    dst_db, target_map, sample_ids)
                bad = [window for window in report.windows if not window.ok]
                if bad:
                    raise MigrationError(
                        "boundary verification failed: %s"
                        % [window.as_dict() for window in bad])
            emit("verification OK: %d keys, %d boundary windows"
                 % (len(target_map), len(report.windows)))

        report.duration_s = time.monotonic() - started
        return report
    finally:
        dst_db.close()
        if owns_source:
            src_db.close()


# ---------------------------------------------------------------------------
# In-place cutover with journal, backup and rollback
# ---------------------------------------------------------------------------


def _journal_path(parent: str, base: str) -> str:
    return os.path.join(parent, "." + base + JOURNAL_SUFFIX)


def _write_journal(journal_path: str, state: str, **fields) -> dict:
    record = {"state": state, "updated_at_unix": time.time()}
    record.update(fields)
    _atomic_write_text(
        journal_path,
        json.dumps(record, sort_keys=True, indent=2, default=str) + "\n",
    )
    return record


def read_journal(path) -> "dict | None":
    try:
        with open(os.fspath(path), "r", encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None
    return record if isinstance(record, dict) else None


def _timestamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-%06d" % (int(time.time() * 1e6) % 1_000_000)


def migrate_device_index(
    path,
    *,
    destination=None,
    backup: bool = True,
    source_db=None,
    quiesce: "Callable[[], None] | None" = None,
    batch_size: int = 4096,
    sample_ids: "Sequence[bytes]" = (),
    progress: "Callable[[str], None] | None" = None,
) -> MigrationReport:
    """Migrate a device-index directory to current ordering.

    With ``destination=None`` the migration builds a verified staging copy
    next to the source and performs an atomic directory cutover:

    ``source -> backup`` then ``staging -> source``.  The original legacy
    directory is retained as ``<name>.legacy-backup-<ts>`` so the rejection
    path and the old ordering remain readable for forensic verification.

    Pass ``destination`` (and optionally a live ``source_db`` plus
    ``quiesce``) to copy an open timeline into a separate directory without
    touching the source; this is the mode used for two concurrent timelines.
    """
    path_str = os.fspath(path)
    if isinstance(path_str, bytes):  # pragma: no cover
        path_str = path_str.decode(sys.getfilesystemencoding() or "utf-8")
    info = inspect_format(path_str)

    if source_db is not None or destination is not None:
        target = os.fspath(destination) if destination is not None else path_str + ".migrated"
        return migrate_database(
            path_str, target,
            source_db=source_db, quiesce=quiesce, batch_size=batch_size,
            sample_ids=sample_ids, progress=progress,
        )

    if info.state == STATE_CURRENT:
        index = DeviceIndex.open(path_str)
        try:
            marker = index.format_marker or read_format_marker(index.db)
        finally:
            index.close()
        return MigrationReport(
            source=path_str, destination=path_str, action="already-current",
            source_order_rule=ORDER_RULE_CURRENT, target_order_rule=ORDER_RULE_CURRENT,
            notes=["format marker %s" % (marker or {})],
            duration_s=0.0,
        )

    if info.state in (STATE_MISSING, STATE_EMPTY):
        index = DeviceIndex.create(path_str)
        index.close()
        return MigrationReport(
            source=path_str, destination=path_str, action="created",
            source_order_rule=ORDER_RULE_CURRENT, target_order_rule=ORDER_RULE_CURRENT,
            source_count=0, verified_count=0,
        )

    if info.state != STATE_LEGACY:
        raise UnsupportedFormatError(
            "refusing to migrate %s: %s" % (path_str, info.evidence))

    parent = os.path.dirname(os.path.abspath(path_str))
    base = os.path.basename(os.path.abspath(path_str))
    journal_path = _journal_path(parent, base)
    staging = tempfile.mkdtemp(prefix=".%s.migrate-" % base, dir=parent)
    backup_path = os.path.join(parent, base + ".legacy-backup-" + _timestamp()) if backup else None

    _write_journal(journal_path, "starting", path=path_str, staging=staging,
                   backup=backup_path)
    try:
        report = migrate_database(
            path_str, staging, batch_size=batch_size,
            sample_ids=sample_ids, progress=progress,
        )
        report.journal_path = journal_path
        _write_journal(journal_path, "staged", path=path_str, staging=staging,
                       backup=backup_path, report=report.as_dict())

        if backup_path is not None:
            os.rename(path_str, backup_path)
        else:
            shutil.rmtree(path_str)
        _write_journal(journal_path, "source-moved", path=path_str, staging=staging,
                       backup=backup_path)

        try:
            os.rename(staging, path_str)
        except BaseException:
            if backup_path is not None and os.path.exists(backup_path) and not os.path.exists(path_str):
                os.rename(backup_path, path_str)
                _write_journal(journal_path, "rolled-back", path=path_str,
                               backup=backup_path, staging=staging)
            raise
        _write_journal(journal_path, "swapped", path=path_str, staging=path_str,
                       backup=backup_path)

        # Post-cutover real-read verification through the strict current gate.
        try:
            reopened = DeviceIndex.open(path_str)
            try:
                post_map = collect_key_values(reopened.db)
            finally:
                reopened.close()
        except BaseException as verify_exc:
            _rollback_cutover(path_str, backup_path, journal_path, reason=repr(verify_exc))
            raise MigrationError(
                "post-cutover open/verify failed; legacy backup restored: %r"
                % verify_exc) from verify_exc
        post_fingerprint = map_fingerprint(post_map)
        if post_fingerprint != report.target_fingerprint or len(post_map) != report.verified_count:
            mismatch = MigrationError(
                "post-cutover read mismatch: fingerprint %s != %s"
                % (post_fingerprint, report.target_fingerprint))
            _rollback_cutover(path_str, backup_path, journal_path, reason=str(mismatch))
            raise mismatch

        _write_journal(journal_path, "done", path=path_str, backup=backup_path,
                       migrated=path_str)
        report.backup_path = backup_path
        report.destination = path_str
        report.notes.append("cutover complete; original retained at %s" % backup_path)
        return report
    except MigrationError:
        # _rollback_cutover already handled swap-stage failures and recorded
        # the rolled-back terminal state; preserve that journal entry.
        journal_record = read_journal(journal_path)
        if not journal_record or journal_record.get("state") != "rolled-back":
            # Pre-swap failures leave the original directory in place; drop
            # the incomplete staging copy.
            if os.path.isdir(staging) and os.path.basename(staging).startswith(
                ".%s.migrate-" % base
            ) and inspect_format(path_str).state != STATE_CURRENT:
                shutil.rmtree(staging, ignore_errors=True)
            _write_journal(journal_path, "failed", path=path_str,
                           staging=staging, backup=backup_path)
        raise
    except BaseException as exc:
        if os.path.isdir(staging) and os.path.basename(staging).startswith(
            ".%s.migrate-" % base
        ) and inspect_format(path_str).state != STATE_CURRENT:
            shutil.rmtree(staging, ignore_errors=True)
        _write_journal(journal_path, "failed", error=repr(exc), path=path_str,
                       staging=staging, backup=backup_path)
        raise MigrationError("migration of %s failed: %r" % (path_str, exc)) from exc


def _rollback_cutover(path_str: str, backup_path: "str | None",
                      journal_path: str, *, reason: str) -> None:
    """Move a failed swapped directory aside and restore the legacy backup."""
    if backup_path is None or not os.path.exists(backup_path):
        return
    if os.path.exists(path_str):
        aside = path_str + ".failed-migration-" + _timestamp()
        os.rename(path_str, aside)
    os.rename(backup_path, path_str)
    _write_journal(journal_path, "rolled-back", path=path_str,
                   backup=backup_path, reason=reason)


def rollback_migration(path, *, journal=None) -> "str | None":
    """Restore the legacy backup after a completed cutover.

    The migrated current directory is preserved alongside as
    ``<name>.failed-migration-<ts>`` for inspection.  Returns the restored
    legacy path.
    """
    path_str = os.path.abspath(os.fspath(path))
    parent = os.path.dirname(path_str)
    base = os.path.basename(path_str)
    journal_path = journal or _journal_path(parent, base)
    record = read_journal(journal_path)
    if not record or not record.get("backup") or not os.path.exists(record["backup"]):
        raise CutoverJournalError("no usable backup in journal %s" % journal_path)
    backup_path = record["backup"]
    moved_aside = None
    if os.path.exists(path_str):
        moved_aside = os.path.join(parent, base + ".failed-migration-" + _timestamp())
        os.rename(path_str, moved_aside)
    os.rename(backup_path, path_str)
    _write_journal(journal_path, "rolled-back", path=path_str, backup=backup_path,
                  moved_aside=moved_aside)
    return path_str


def recover_cutover(path, *, action: str = "finish") -> dict:
    """Recover an interrupted cutover using its journal.

    ``action="finish"`` completes a swap whose staging copy is verified;
    ``action="rollback"`` restores the legacy backup.
    """
    path_str = os.path.abspath(os.fspath(path))
    parent = os.path.dirname(path_str)
    base = os.path.basename(path_str)
    journal_path = _journal_path(parent, base)
    record = read_journal(journal_path)
    if record is None:
        raise CutoverJournalError("no migration journal at %s" % journal_path)

    state = record.get("state")
    staging = record.get("staging")
    backup = record.get("backup")

    if state in ("done", "rolled-back", "already-current"):
        return {"state": state, "journal": journal_path}

    if action == "rollback":
        if backup and os.path.exists(backup) and not os.path.exists(path_str):
            os.rename(backup, path_str)
        _write_journal(journal_path, "rolled-back", path=path_str, backup=backup)
        return {"state": "rolled-back", "path": path_str}

    if state == "swapped":
        return {"state": "swapped", "path": path_str}

    if state in ("starting", "staged", "source-moved"):
        if state == "source-moved" and backup and os.path.exists(backup):
            if os.path.exists(path_str):
                raise CutoverJournalError(
                    "both target and backup exist; refusing to guess")
            if staging and os.path.isdir(staging) and os.path.exists(
                os.path.join(staging, SIDECAR_NAME)
            ):
                os.rename(staging, path_str)
                _write_journal(journal_path, "done", path=path_str, backup=backup)
                return {"state": "done", "path": path_str}
            os.rename(backup, path_str)
            _write_journal(journal_path, "rolled-back", path=path_str, backup=backup)
            return {"state": "rolled-back", "path": path_str}
        return {"state": state, "journal": journal_path,
                "hint": "re-run migrate_device_index for a fresh copy"}

    raise CutoverJournalError("unknown journal state %r" % state)


# ---------------------------------------------------------------------------
# Reopen performance budget
# ---------------------------------------------------------------------------


@dataclass
class ReopenBenchmark:
    path: str
    repeats: int
    raw_median_s: float
    guarded_median_s: float
    extra_median_s: float
    raw_min_s: float
    guarded_min_s: float
    budget_s: float = 0.300

    @property
    def within_budget(self) -> bool:
        return self.extra_median_s <= self.budget_s

    def as_dict(self) -> dict:
        return {
            "path": self.path,
            "repeats": self.repeats,
            "raw_median_ms": round(self.raw_median_s * 1000, 3),
            "guarded_median_ms": round(self.guarded_median_s * 1000, 3),
            "extra_median_ms": round(self.extra_median_s * 1000, 3),
            "raw_min_ms": round(self.raw_min_s * 1000, 3),
            "guarded_min_ms": round(self.guarded_min_s * 1000, 3),
            "budget_ms": self.budget_s * 1000,
            "within_budget": self.within_budget,
        }


def _median(values: list[float]) -> float:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def benchmark_reopen(path, *, repeats: int = 12, warmup: int = 3,
                    budget_s: float = 0.300) -> ReopenBenchmark:
    """Compare a plain current-comparator reopen with the version-guarded one.

    The guarded path performs :func:`inspect_format` (sidecar read) plus the
    marker point lookup inside :meth:`DeviceIndex.open`.
    """
    path_str = os.fspath(path)
    raw_times: list[float] = []
    guarded_times: list[float] = []
    for index in range(warmup + repeats):
        started = time.perf_counter()
        raw_db = plyvel.DB(
            path_str, create_if_missing=False,
            comparator=current_compare, comparator_name=COMPARATOR_NAME,
        )
        raw_db.close()
        raw_elapsed = time.perf_counter() - started

        started = time.perf_counter()
        index_view = DeviceIndex.open(path_str)
        index_view.close()
        guarded_elapsed = time.perf_counter() - started

        if index >= warmup:
            raw_times.append(raw_elapsed)
            guarded_times.append(guarded_elapsed)

    raw_median = _median(raw_times)
    guarded_median = _median(guarded_times)
    return ReopenBenchmark(
        path=path_str, repeats=repeats,
        raw_median_s=raw_median, guarded_median_s=guarded_median,
        extra_median_s=guarded_median - raw_median,
        raw_min_s=min(raw_times), guarded_min_s=min(guarded_times),
        budget_s=budget_s,
    )


def verify_index_path(path) -> dict:
    """Open a current index through the gate and reconcile full vs ranges."""
    index = DeviceIndex.open(path)
    try:
        expected = collect_key_values(index.db)
        windows = check_device_boundaries(index.db, expected)
        keys = [key for key, _ in index.iterator()]
        key_counts = Counter(keys)
        duplicates = sorted(key for key, count in key_counts.items() if count > 1)
        return {
            "path": os.fspath(path),
            "key_count": len(expected),
            "unique_scan_keys": len(key_counts),
            "duplicate_keys": [key.hex() for key in duplicates],
            "windows": [window.as_dict() for window in windows],
            "ok": not duplicates and all(window.ok for window in windows),
            "marker": index.format_marker,
        }
    finally:
        index.close()


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m plyvel.device_index",
        description="Version-gated device index opening and legacy migration.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    inspect_cmd = sub.add_parser("inspect", help="classify a device-index directory")
    inspect_cmd.add_argument("path")
    inspect_cmd.add_argument("--json", action="store_true")

    migrate_cmd = sub.add_parser("migrate", help="migrate a legacy directory to current order")
    migrate_cmd.add_argument("path")
    migrate_cmd.add_argument("--to", dest="destination", default=None,
                             help="copy to a separate directory instead of in-place cutover")
    migrate_cmd.add_argument("--no-backup", action="store_true",
                              help="do not retain the legacy backup (in-place only)")
    migrate_cmd.add_argument("--progress", action="store_true")

    verify_cmd = sub.add_parser("verify", help="real-read reconciliation of a current index")
    verify_cmd.add_argument("path")

    bench_cmd = sub.add_parser("benchmark", help="measure guarded reopen overhead")
    bench_cmd.add_argument("path")
    bench_cmd.add_argument("--repeats", type=int, default=12)

    rollback_cmd = sub.add_parser("rollback", help="restore the legacy backup")
    rollback_cmd.add_argument("path")

    return parser


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "inspect":
        info = inspect_format(args.path)
        if args.json:
            print(json.dumps(info.as_dict(), ensure_ascii=False, indent=2))
        else:
            print("%s: %s (%s)" % (info.path, info.state, info.evidence))
        return 0

    if args.command == "migrate":
        report = migrate_device_index(
            args.path, destination=args.destination, backup=not args.no_backup,
            progress=(print if args.progress else None),
        )
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2, default=str))
        return 0 if report.ok else 1

    if args.command == "verify":
        result = verify_index_path(args.path)
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
        return 0 if result["ok"] else 1

    if args.command == "benchmark":
        result = benchmark_reopen(args.path, repeats=args.repeats)
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
        return 0 if result.within_budget else 1

    if args.command == "rollback":
        restored = rollback_migration(args.path)
        print("restored legacy index at %s" % restored)
        return 0

    parser.error("unknown command")  # pragma: no cover
    return 2  # pragma: no cover


if __name__ == "__main__":
    raise SystemExit(main())
