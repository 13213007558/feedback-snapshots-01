"""Policy-controlled bulk data externalization for DICOM JSON.

This module supports delivering de-identified datasets through the DICOM
JSON Model where large binary values are handed off to an external bulk
data area instead of being inlined as base64:

* :class:`BulkDataPolicy` lets the application declare which fields -
  identified by their actual tag path through (nested) sequences - are
  approved for externalization. The decision is based on field ownership,
  never on the value, so identical values at different locations are
  treated independently.
* :class:`InMemoryBulkDataStore` is a temporary in-memory bulk data area
  with versioned, approved outputs. Each export is staged and only becomes
  visible to readers once committed; every "BulkDataURI" it hands out
  identifies the approved output (version) and field it belongs to.
* :func:`to_json_dict` exports a dataset to a DICOM JSON dict, staging all
  external writes and committing them atomically. If the bulk data
  callback fails partway through, the staged output is discarded and
  downstream readers keep seeing the previously approved output.
* :func:`from_json` reads a DICOM JSON document back, resolving each
  "BulkDataURI" against the approved outputs of the store and recording
  every read-back.
"""

import re
from collections.abc import Callable, Iterable
from typing import Any, NamedTuple

from pydicom.dataelem import DataElement
from pydicom.dataset import Dataset
from pydicom.fileutil import reset_buffer_position
from pydicom.valuerep import AMBIGUOUS_VR, BYTES_VR, VR

# VRs that may be externalized as bulk data, mirroring the binary
# handling in DataElement.to_json_dict
BULK_CAPABLE_VR = (BYTES_VR | AMBIGUOUS_VR) - {VR.US_SS}


class BulkDataError(Exception):
    """Raised for bulk data export, storage and retrieval failures."""


class PathSegment(NamedTuple):
    """One step of a field path through a dataset.

    Attributes
    ----------
    tag : str
        The element tag as 8-character uppercase hex, e.g. ``"7FE00010"``.
    item : int or None
        The sequence item index if this step descends into an **SQ**
        element's item, otherwise ``None`` for the element itself.
    """

    tag: str
    item: int | None


FieldPath = tuple[PathSegment, ...]

_SEGMENT_RE = re.compile(r"^([0-9A-Fa-f]{8})(?:\[(\d+)\])?$")


def format_path(path: FieldPath) -> str:
    """Return `path` as ``"0040A730[0]/7FE00010"`` style string."""
    return "/".join(
        f"{seg.tag}[{seg.item}]" if seg.item is not None else seg.tag for seg in path
    )


def parse_path(value: str) -> FieldPath:
    """Parse a ``"0040A730[0]/7FE00010"`` style string into a field path."""
    segments = []
    for part in value.split("/"):
        match = _SEGMENT_RE.match(part)
        if match is None:
            raise ValueError(
                f"Invalid bulk data field path segment '{part}' in '{value}'"
            )
        tag, item = match.groups()
        segments.append(
            PathSegment(tag.upper(), int(item) if item is not None else None)
        )
    return tuple(segments)


class BulkDataPolicy:
    """Decide which fields are approved for the external bulk data area.

    Parameters
    ----------
    allowed_paths : iterable of str, optional
        Field paths approved for externalization, each a ``"/"``-joined
        sequence of 8-hex tags, e.g. ``"7FE00010"`` or
        ``"0040A730/0040A730/7FE00010"``. A sequence step may pin an item
        index (``"0040A730[1]"``); without an index the step matches the
        sequence in any item position.
    predicate : callable, optional
        Additional check called as ``predicate(path, element)`` with the
        formatted field path and the :class:`~pydicom.dataelem.DataElement`;
        returning ``True`` approves the field.
    """

    def __init__(
        self,
        allowed_paths: Iterable[str] = (),
        predicate: Callable[[str, DataElement], bool] | None = None,
    ) -> None:
        self._patterns = [parse_path(p) for p in allowed_paths]
        self._predicate = predicate

    def allows(self, path: FieldPath, element: DataElement) -> bool:
        """Return ``True`` if the field at `path` may be externalized."""
        if self._predicate is not None and self._predicate(format_path(path), element):
            return True
        return any(_path_matches(pattern, path) for pattern in self._patterns)


def _path_matches(pattern: FieldPath, path: FieldPath) -> bool:
    if len(pattern) != len(path):
        return False
    return all(
        pat.tag == seg.tag and (pat.item is None or pat.item == seg.item)
        for pat, seg in zip(pattern, path)
    )


class BulkDataWrite(NamedTuple):
    """Audit record of one external bulk data write call."""

    version: int
    path: str
    length: int


class BulkDataRead(NamedTuple):
    """Audit record of one bulk data read-back."""

    version: int
    path: str
    length: int


class InMemoryBulkDataStore:
    """Temporary in-memory bulk data area with approved output versions.

    Each export stages its writes under a new version; :meth:`commit`
    makes that version the approved output visible to readers, while
    :meth:`abort` discards it. Every "BulkDataURI" produced by the store
    encodes the version and field path, so a read-back always knows which
    approved output a reference belongs to. All write and read calls are
    recorded in :attr:`writes` and :attr:`reads`.
    """

    URI_SCHEME = "bulkdata"

    def __init__(self) -> None:
        self._committed: dict[int, dict[FieldPath, bytes]] = {}
        self._staged: dict[FieldPath, bytes] = {}
        self._staged_version: int | None = None
        self._approved_version = 0
        self.writes: list[BulkDataWrite] = []
        self.reads: list[BulkDataRead] = []

    @property
    def approved_version(self) -> int:
        """The latest committed output version (``0`` if none)."""
        return self._approved_version

    def begin(self) -> int:
        """Start staging a new output and return its version number."""
        if self._staged_version is not None:
            raise BulkDataError("A bulk data export is already in progress")
        self._staged_version = self._approved_version + 1
        self._staged = {}
        return self._staged_version

    def uri_for(self, version: int, path: FieldPath) -> str:
        """Return the "BulkDataURI" for `path` in output `version`."""
        return f"{self.URI_SCHEME}://v{version}/{format_path(path)}"

    def write(self, version: int, path: FieldPath, data: bytes) -> str:
        """Stage `data` for `path` in `version` and return its URI."""
        if version != self._staged_version:
            raise BulkDataError(f"Version {version} is not the export in progress")
        self._staged[path] = data
        self.writes.append(BulkDataWrite(version, format_path(path), len(data)))
        return self.uri_for(version, path)

    def commit(self, version: int) -> None:
        """Approve the staged output `version` for downstream readers."""
        if version != self._staged_version:
            raise BulkDataError(f"Version {version} is not the export in progress")
        self._committed[version] = self._staged
        self._staged = {}
        self._staged_version = None
        self._approved_version = version

    def abort(self, version: int) -> None:
        """Discard the staged output `version` without approving it."""
        if version != self._staged_version:
            raise BulkDataError(f"Version {version} is not the export in progress")
        self._staged = {}
        self._staged_version = None

    def read_uri(self, uri: str) -> bytes:
        """Return the approved bulk data referenced by `uri`.

        Raises
        ------
        BulkDataError
            If `uri` does not reference a field of an approved output.
        """
        version, path = self._parse_uri(uri)
        if version not in self._committed or version > self._approved_version:
            raise BulkDataError(
                f"Bulk data reference '{uri}' does not belong to an " "approved output"
            )
        try:
            data = self._committed[version][path]
        except KeyError:
            raise BulkDataError(
                f"Bulk data reference '{uri}' matches no approved field"
            ) from None
        self.reads.append(BulkDataRead(version, format_path(path), len(data)))
        return data

    def uri_handler(
        self,
    ) -> Callable[[str, str, str], bytes]:
        """Return a ``bulk_data_uri_handler`` for :meth:`Dataset.from_json`."""

        def handler(tag: str, vr: str, uri: str) -> bytes:
            return self.read_uri(uri)

        return handler

    @classmethod
    def _parse_uri(cls, uri: str) -> tuple[int, FieldPath]:
        prefix = f"{cls.URI_SCHEME}://v"
        if not isinstance(uri, str) or not uri.startswith(prefix):
            raise BulkDataError(f"Not a bulk data reference: '{uri}'")
        version_str, _, path_str = uri[len(prefix) :].partition("/")
        try:
            version = int(version_str)
        except ValueError:
            raise BulkDataError(f"Not a bulk data reference: '{uri}'") from None
        try:
            path = parse_path(path_str)
        except ValueError as exc:
            raise BulkDataError(str(exc)) from None
        return version, path


def _element_bytes(element: DataElement) -> bytes:
    value = element.value
    if element.is_buffered:
        with reset_buffer_position(value):
            value.seek(0)
            return value.read()
    return value


def _export_dataset(
    dataset: Dataset,
    store: InMemoryBulkDataStore,
    policy: BulkDataPolicy,
    version: int,
    path: FieldPath,
    bulk_data_threshold: int,
) -> dict[str, Any]:
    json_dataset: dict[str, Any] = {}
    for element in dataset:
        tag = f"{element.tag:08X}"
        if element.VR == VR.SQ:
            json_dataset[tag] = {
                "vr": "SQ",
                "Value": [
                    _export_dataset(
                        item,
                        store,
                        policy,
                        version,
                        path + (PathSegment(tag, index),),
                        bulk_data_threshold,
                    )
                    for index, item in enumerate(element.value)
                ],
            }
            continue

        element_path = path + (PathSegment(tag, None),)
        handler = None
        if element.VR in BULK_CAPABLE_VR and policy.allows(element_path, element):

            def handler(elem: DataElement, _path: FieldPath = element_path) -> str:
                return store.write(version, _path, _element_bytes(elem))

        json_dataset[tag] = element.to_json_dict(handler, bulk_data_threshold)
    return json_dataset


def to_json_dict(
    dataset: Dataset,
    store: InMemoryBulkDataStore,
    policy: BulkDataPolicy,
    bulk_data_threshold: int = 1024,
) -> dict[str, Any]:
    """Return `dataset` as a DICOM JSON dict with policy-approved bulk data.

    Binary fields approved by `policy` (and larger than
    `bulk_data_threshold`) are staged in `store` and referenced by
    "BulkDataURI"; all other fields are inlined. The staged output is
    committed atomically on success, so downstream readers only ever see
    complete approved outputs.

    Parameters
    ----------
    dataset : Dataset
        The dataset to export.
    store : InMemoryBulkDataStore
        The bulk data area receiving externalized values.
    policy : BulkDataPolicy
        Which fields are approved for the external data area.
    bulk_data_threshold : int, optional
        Size of base64 encoded data above which an approved value is
        externalized rather than inlined (default ``1024``).

    Returns
    -------
    dict
        The DICOM JSON Model representation of `dataset`.

    Raises
    ------
    BulkDataError
        If the export fails (e.g. the bulk data callback raises); the
        staged output is discarded and the previously approved output
        remains in effect.
    """
    version = store.begin()
    try:
        document = _export_dataset(
            dataset, store, policy, version, (), bulk_data_threshold
        )
    except Exception as exc:
        store.abort(version)
        raise BulkDataError(
            f"Bulk data export of version {version} failed; the staged "
            "output was discarded"
        ) from exc
    store.commit(version)
    return document


def from_json(
    json_dataset: dict[str, Any] | str | bytes | bytearray,
    store: InMemoryBulkDataStore,
) -> Dataset:
    """Return a :class:`Dataset` read back from a DICOM JSON document.

    Every "BulkDataURI" is resolved against the approved outputs of
    `store` and recorded in :attr:`InMemoryBulkDataStore.reads`.
    """
    return Dataset.from_json(json_dataset, bulk_data_uri_handler=store.uri_handler())
