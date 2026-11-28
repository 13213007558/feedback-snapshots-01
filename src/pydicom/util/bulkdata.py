"""Policy-gated bulk data delivery for DICOM JSON exports.

DICOMweb style DICOM JSON may move large binary elements out of the JSON
document and reference them through a ``BulkDataURI``.  The helpers in this
module add two guarantees on top of that mechanism:

* an application-defined *field policy* decides which elements may be moved
  to the external data area, based on the actual element location inside the
  dataset (so identical values in different sequences are treated
  independently);
* every external reference carries the output it belongs to together with a
  version, and read-back only resolves references that belong to an approved
  output/version.

The external area used here is an in-memory store, making the behaviour easy
to demonstrate and test without any network or filesystem dependency.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast
from uuid import uuid4

from pydicom.dataelem import DataElement
from pydicom.tag import BaseTag
from pydicom.valuerep import AMBIGUOUS_VR, BYTES_VR, VR

if TYPE_CHECKING:  # pragma: no cover
    from pydicom.dataset import Dataset

PathPart = int | str | BaseTag


class BulkDataApprovalError(PermissionError):
    """Raised when a bulk data reference is not approved for read-back."""


def _normalize_path(path: tuple[PathPart, ...]) -> tuple[str, ...]:
    """Return `path` as a tuple of uppercase hex tag strings."""
    return tuple(
        part if isinstance(part, str) else format(int(part), "08X") for part in path
    )


class BulkDataPolicy:
    """Allowlist of dataset field paths that may be externalized.

    A path is a tuple of tags (``int``, :class:`~pydicom.tag.Tag` or
    uppercase hex strings), from the dataset root down to the element itself.
    Item indices are intentionally not part of a path: an element is approved
    by its *field attribution*, meaning every item of an approved sequence
    element follows the same rule while a different field with the same tag
    in another sequence is governed by its own path.
    """

    def __init__(self, *allowed_paths: tuple[PathPart, ...]) -> None:
        self._allowed: set[tuple[str, ...]] = {
            _normalize_path(path) for path in allowed_paths
        }

    def allows(self, path: tuple[PathPart, ...]) -> bool:
        """Return ``True`` if the element at `path` may use bulk data."""
        return _normalize_path(path) in self._allowed


@dataclass(frozen=True)
class BulkWriteRecord:
    """A single external write performed by the store."""

    uri: str
    output_id: str
    version: int
    path: tuple[str, ...]
    tag: str
    vr: str
    size: int
    committed: bool


@dataclass(frozen=True)
class BulkReadRecord:
    """A single external read-back performed through the store."""

    uri: str
    output_id: str
    version: int
    key: str
    size: int


@dataclass
class InMemoryBulkStore:
    """Temporary, process-local external bulk data area.

    Data is written through :meth:`stage` for a specific (output, version)
    pair and only becomes retrievable once :meth:`commit` approves that
    version.  This mirrors a delivery pipeline where a JSON document is only
    published after all its external parts are approved together.
    """

    uri_scheme: str = "mem-bulk"
    _objects: dict[str, bytes] = field(default_factory=dict, init=False)
    _versions: dict[tuple[str, int], set[str]] = field(default_factory=dict, init=False)
    _staged: dict[str, tuple[str, int]] = field(default_factory=dict, init=False)
    writes: list[BulkWriteRecord] = field(default_factory=list, init=False)
    reads: list[BulkReadRecord] = field(default_factory=list, init=False)

    def stage(
        self,
        data: bytes,
        output_id: str,
        version: int,
        path: tuple[PathPart, ...],
        tag: str,
        vr: str,
    ) -> str:
        """Stage `data` and return its (not yet approved) bulk data URI."""
        key = uuid4().hex
        self._objects[key] = bytes(data)
        self._staged[key] = (output_id, version)
        uri = self._build_uri(output_id, version, key)
        self.writes.append(
            BulkWriteRecord(
                uri=uri,
                output_id=output_id,
                version=version,
                path=_normalize_path(path),
                tag=tag,
                vr=vr,
                size=len(data),
                committed=False,
            )
        )
        return uri

    def commit(self, output_id: str, version: int) -> None:
        """Approve every object staged for `output_id` at `version`."""
        approved = {
            key
            for key, identity in self._staged.items()
            if identity == (output_id, version)
        }
        if not approved:
            raise KeyError(
                f"No staged bulk data for output {output_id!r} version {version}"
            )
        self._versions[(output_id, version)] = approved
        for key in approved:
            del self._staged[key]
        for index, record in enumerate(self.writes):
            if record.output_id == output_id and record.version == version:
                self.writes[index] = BulkWriteRecord(
                    **{**record.__dict__, "committed": True}
                )

    def rollback(self, output_id: str, version: int) -> None:
        """Discard every object still staged for `output_id` at `version`."""
        for key, identity in list(self._staged.items()):
            if identity == (output_id, version):
                self._objects.pop(key, None)
                del self._staged[key]

    def read(self, uri: str) -> bytes:
        """Return the bytes behind an approved `uri`.

        References that do not parse, point at unknown objects or target a
        version that was never committed are refused.
        """
        output_id, version, key = self.parse_uri(uri)
        if key not in self._objects:
            raise BulkDataApprovalError(f"Unknown bulk data reference: {uri!r}")
        if key in self._staged:
            raise BulkDataApprovalError(
                f"Bulk data reference is not committed yet: {uri!r}"
            )
        approved = self._versions.get((output_id, version))
        if approved is None or key not in approved:
            raise BulkDataApprovalError(
                "Bulk data reference does not belong to approved output "
                f"{output_id!r} version {version}: {uri!r}"
            )
        data = self._objects[key]
        self.reads.append(
            BulkReadRecord(
                uri=uri,
                output_id=output_id,
                version=version,
                key=key,
                size=len(data),
            )
        )
        return data

    def _build_uri(self, output_id: str, version: int, key: str) -> str:
        return f"{self.uri_scheme}://output/{output_id}/v{version}/{key}"

    def parse_uri(self, uri: str) -> tuple[str, int, str]:
        """Split a bulk data URI into its output, version and object key."""
        prefix = f"{self.uri_scheme}://output/"
        if not uri.startswith(prefix):
            raise BulkDataApprovalError(f"Unsupported bulk data URI: {uri!r}")
        try:
            output_id, version_part, key = uri[len(prefix) :].split("/", 2)
            if not version_part.startswith("v"):
                raise ValueError
            version = int(version_part[1:])
        except ValueError as exc:
            raise BulkDataApprovalError(f"Malformed bulk data URI: {uri!r}") from exc
        if not output_id or not key:
            raise BulkDataApprovalError(f"Malformed bulk data URI: {uri!r}")
        return output_id, version, key


class ApprovedBulkWriter:
    """Serialize datasets while gating external writes through a policy."""

    def __init__(
        self,
        store: InMemoryBulkStore,
        policy: BulkDataPolicy,
        output_id: str,
        version: int,
        bulk_data_threshold: int = 1024,
    ) -> None:
        self.store = store
        self.policy = policy
        self.output_id = output_id
        self.version = version
        self.bulk_data_threshold = bulk_data_threshold

    def write_dataset(self, dataset: Dataset) -> dict[str, Any]:
        """Return a DICOM JSON dict for `dataset`.

        Approved bulk elements become staged ``BulkDataURI`` references and
        are committed together.  Any failure before completion rolls the
        staged objects back, so the returned (or raised) state never exposes
        unapproved external references.
        """
        try:
            json_dict = self._encode_dataset(dataset, ())
            self.store.commit(self.output_id, self.version)
        except BaseException:
            self.store.rollback(self.output_id, self.version)
            raise
        return json_dict

    def _encode_dataset(
        self, dataset: Dataset, parent_path: tuple[PathPart, ...]
    ) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for elem in dataset.values():
            tag = format(int(elem.tag), "08X")
            path = (*parent_path, tag)
            result[tag] = self._encode_element(cast(DataElement, elem), path)
        return result

    def _encode_element(
        self, elem: DataElement, path: tuple[PathPart, ...]
    ) -> dict[str, Any]:
        if elem.VR == "SQ":
            return {
                "vr": "SQ",
                "Value": [self._encode_dataset(item, path) for item in elem.value],
            }
        if not self._is_externalizable(elem) or not self.policy.allows(path):
            return elem.to_json_dict(
                bulk_data_element_handler=None,
                bulk_data_threshold=self.bulk_data_threshold,
            )
        return self._externalize(elem, path)

    def _externalize(
        self, elem: DataElement, path: tuple[PathPart, ...]
    ) -> dict[str, Any]:
        tag = format(int(elem.tag), "08X")
        try:
            uri = self.store.stage(
                bytes(elem.value),
                self.output_id,
                self.version,
                path,
                tag,
                elem.VR,
            )
        except Exception:
            # A callback that fails late must not leave a dangling URI:
            # keep the value inline within the JSON document instead.
            return elem.to_json_dict(
                bulk_data_element_handler=None,
                bulk_data_threshold=self.bulk_data_threshold,
            )
        return {"vr": elem.VR, "BulkDataURI": uri}

    def _is_externalizable(self, elem: DataElement) -> bool:
        binary_vrs = (BYTES_VR | AMBIGUOUS_VR) - {VR.US_SS}
        return (
            elem.VR in binary_vrs
            and not elem.is_empty
            and len(bytes(elem.value)) > (self.bulk_data_threshold // 4) * 3
        )


class ApprovedBulkReader:
    """Bulk data URI handler bound to one or more approved outputs."""

    def __init__(
        self,
        store: InMemoryBulkStore,
        approved_outputs: dict[str, int | set[int] | None] | None = None,
    ) -> None:
        """Create a reader.

        Parameters
        ----------
        store : InMemoryBulkStore
            The external data area holding the committed objects.
        approved_outputs : dict, optional
            Mapping of approved output IDs to the version(s) that may be read.
            A ``set`` lists explicit versions, an ``int`` pins one version
            and ``None`` allows any committed version of that output.  When
            omitted, every committed output/version in `store` is approved.
        """
        self.store = store
        self.approved_outputs = approved_outputs

    def __call__(self, tag: str, vr: str, uri: str) -> bytes:
        output_id, version, _ = self.store.parse_uri(uri)
        self._check_approval(output_id, version)
        return self.store.read(uri)

    def _check_approval(self, output_id: str, version: int) -> None:
        if self.approved_outputs is None:
            return
        if output_id not in self.approved_outputs:
            raise BulkDataApprovalError(
                f"Output {output_id!r} is not an approved bulk data source"
            )
        allowed = self.approved_outputs[output_id]
        if allowed is None:
            return
        allowed_versions = allowed if isinstance(allowed, set) else {allowed}
        if version not in allowed_versions:
            raise BulkDataApprovalError(
                f"Version {version} of output {output_id!r} is not approved"
            )
