from __future__ import annotations

import base64
import datetime
import hashlib
import json
import plistlib
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, BinaryIO

from dissect.util.exceptions import Error

_FORMAT = "dissect.util.nskeyedarchiver-evidence"
_VERSION = 1
_UID_RE = re.compile(r"^objects\[(\d+)\]$")


class EvidenceError(Error):
    """Base class for evidence export and verification errors."""


class InvalidEvidenceError(EvidenceError):
    """Raised when an evidence package is malformed or fails verification."""


class ObjectKind(Enum):
    """The source representation of an archive object."""

    NULL = "null"
    STRING = "string"
    BYTES = "bytes"
    BOOLEAN = "boolean"
    INTEGER = "integer"
    REAL = "real"
    DATE = "date"
    DATA = "data"
    UUID = "uuid"
    ARRAY = "array"
    DICTIONARY = "dictionary"
    OBJECT = "object"
    CLASS = "class"
    UNRESOLVED = "unresolved"
    WITHHELD = "withheld"
    RETAINED = "retained"
    OTHER = "other"


class EdgeStatus(Enum):
    """Evidence status of a relationship from one object to another."""

    EXPANDED = "expanded"
    RETAINED = "retained"
    UNRESOLVED = "unresolved"
    FORBIDDEN = "forbidden"


@dataclass(frozen=True)
class Edge:
    """A relationship between two archive objects, as observed along one traversal path.

    Attributes:
        source: Address of the object containing the edge, such as ``objects[1]``.
        target: Address of the referenced object, such as ``objects[4]``.
        path: Traversal path that produced this edge.
        status: Whether the target was expanded, retained without expansion, unresolved, or forbidden.
        reason: Human-readable evidence scope for a non-expanded status.
    """

    source: str
    target: str
    path: str
    status: EdgeStatus
    reason: str | None = None

    def as_dict(self) -> dict[str, Any]:
        result = {
            "source": self.source,
            "target": self.target,
            "path": self.path,
            "status": self.status.value,
        }
        if self.reason is not None:
            result["reason"] = self.reason
        return result


@dataclass(frozen=True)
class EvidenceObject:
    """The evidence recorded for one archive object.

    Attributes:
        address: Stable address of the object in the archive, such as ``objects[1]``.
        kind: Source representation of the object.
        class_name: NSKeyedArchiver class name, if available under the active access scope.
        value: Fields and literal values encoded for JSON. Object references use bare ``$ref``
            entries; per-path evidence scope is recorded on the corresponding :class:`Edge`.
        edges: Direct relationships originating at this object, across all traversed paths.
        expanded: Whether this object's children were substantiated from the archive.
        reason: Explanation when this object was retained but not expanded.
    """

    address: str
    kind: ObjectKind
    class_name: str | None = None
    value: Any = None
    edges: tuple[Edge, ...] = ()
    expanded: bool = True
    reason: str | None = None
    paths: tuple[tuple[str, EdgeStatus], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "address": self.address,
            "object_id": object_identity(self.address),
            "kind": self.kind.value,
            "expanded": self.expanded,
        }
        if self.class_name is not None:
            result["class_name"] = self.class_name
        if self.value is not None:
            result["value"] = self.value
        if self.reason is not None:
            result["reason"] = self.reason
        if self.edges:
            result["edges"] = [edge.as_dict() for edge in self.edges]
        if self.paths:
            result["paths"] = [
                {"path": path, "status": status.value} for path, status in sorted(self.paths)
            ]
        return result


@dataclass(frozen=True)
class EvidencePackage:
    """A deterministic, independently verifiable export of an archive object graph.

    Attributes:
        roots: Mapping of archive top-level names to the addresses they reference.
        objects: Objects and references retained in the export, ordered by archive UID.
        allowed_paths: Allow-list applied during export, or ``None`` when unrestricted.
        denied_paths: Deny-list applied during export.
        digest: SHA-256 digest of the canonical package body.
    """

    roots: dict[str, str | None]
    objects: dict[str, EvidenceObject]
    allowed_paths: tuple[str, ...] | None = None
    denied_paths: tuple[str, ...] = ()
    digest: str = ""
    _body: bytes = field(default=b"", repr=False, compare=False)

    @property
    def scope(self) -> tuple[str, ...]:
        """Return the effective allow-list, or an empty tuple when unrestricted."""
        return self.allowed_paths or ()

    @property
    def unresolved(self) -> tuple[Edge, ...]:
        """Return edges whose target could not be found in the archive."""
        return self._edges_with_status(EdgeStatus.UNRESOLVED)

    @property
    def retained(self) -> tuple[Edge, ...]:
        """Return edges retained at the boundary of the expanded evidence."""
        return self._edges_with_status(EdgeStatus.RETAINED)

    @property
    def forbidden(self) -> tuple[Edge, ...]:
        """Return edges that access policy did not permit following."""
        return self._edges_with_status(EdgeStatus.FORBIDDEN)

    def _edges_with_status(self, status: EdgeStatus) -> tuple[Edge, ...]:
        return tuple(
            edge for obj in self.objects.values() for edge in obj.edges if edge.status is status
        )

    def as_dict(self) -> dict[str, Any]:
        """Return the canonical JSON-compatible representation of this package."""
        if self._body:
            return json.loads(self._body)
        return {
            "format": _FORMAT,
            "version": _VERSION,
            "access": {
                "allowed": None if self.allowed_paths is None else list(self.allowed_paths),
                "denied": list(self.denied_paths),
            },
            "roots": dict(sorted(self.roots.items())),
            "objects": [self.objects[address].as_dict() for address in sorted(self.objects, key=_address_key)],
            "digest": self.digest,
        }

    def to_bytes(self) -> bytes:
        """Serialize the package as canonical UTF-8 JSON."""
        return _canonical_bytes(self.as_dict())

    def dump(self, fh: BinaryIO | str | Path) -> None:
        """Write the package as canonical JSON to a binary file handle or path."""
        if hasattr(fh, "write"):
            fh.write(self.to_bytes())
        else:
            Path(fh).write_bytes(self.to_bytes())

    def verify(self) -> None:
        """Verify the package digest, identity mapping, reference closure, and access scope."""
        _verify_package(self.as_dict())


def object_identity(address: str) -> str:
    """Return the archive UID identity for an object address."""
    match = _UID_RE.match(address)
    if match is None:
        raise ValueError(f"Invalid object address: {address!r}")
    return f"uid:{int(match.group(1))}"


def _address(uid: int) -> str:
    return f"objects[{uid}]"


def _address_key(address: str) -> tuple[int, str]:
    match = _UID_RE.match(address)
    return (int(match.group(1)), address) if match else (-1, address)


def _canonical_bytes(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _digest(body: Mapping[str, Any]) -> str:
    payload = dict(body)
    payload.pop("digest", None)
    return "sha256:" + hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def _uid(value: Any) -> int | None:
    return int(value.data) if isinstance(value, plistlib.UID) else None


def _decode_scalar(value: Any) -> tuple[ObjectKind, Any]:
    if value is None or value == "$null":
        return ObjectKind.NULL, None
    if isinstance(value, bool):
        return ObjectKind.BOOLEAN, value
    if isinstance(value, int):
        return ObjectKind.INTEGER, value
    if isinstance(value, float):
        return ObjectKind.REAL, value
    if isinstance(value, str):
        return ObjectKind.STRING, value
    if isinstance(value, bytes):
        return ObjectKind.BYTES, base64.b64encode(value).decode("ascii")
    if isinstance(value, datetime.datetime):
        return ObjectKind.DATE, value.isoformat()
    if isinstance(value, uuid.UUID):
        return ObjectKind.UUID, str(value)
    return ObjectKind.OTHER, _json_value(value)


def _json_value(value: Any) -> Any:
    if isinstance(value, plistlib.UID):
        return {"$ref": _address(int(value.data))}
    if isinstance(value, bytes):
        return {"$bytes": base64.b64encode(value).decode("ascii")}
    if isinstance(value, datetime.datetime):
        return {"$date": value.isoformat()}
    if isinstance(value, uuid.UUID):
        return {"$uuid": str(value)}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_value(item) for key, item in value.items()}
    return str(value)


class EvidenceExporter:
    """Export an NSKeyedArchiver object graph while preserving archive object identity.

    Every UID is retained as an edge, even when the target is a scalar. This makes each
    relationship independently checkable against ``$objects``. Access is evaluated for each
    path before the target is expanded, so a denied path cannot contribute evidence merely
    because another path reaches the same object.

    Args:
        archive: An :class:`~dissect.util.plist.NSKeyedArchiver`, a decoded plist, or a binary file handle.
        allowed_paths: Optional allow-list of traversal paths. If omitted, every path is allowed.
        denied_paths: Optional deny-list evaluated before ``allowed_paths``.

    Path syntax starts at ``$top:<name>``, followed by segments separated by ``/``.
    Segments are archive field names such as ``$class``, ``NS.keys[0]``, ``NS.objects[0]``,
    or an array index such as ``items[0]``. A single ``*`` segment is a wildcard. A final
    ``/**`` allows or denies a whole subtree. A bare ``*`` matches every path.
    """

    MAX_DEPTH = 256

    def __init__(
        self,
        archive: Any,
        allowed_paths: Iterable[str] | None = None,
        denied_paths: Iterable[str] | None = None,
    ) -> None:
        from dissect.util.plist import NSKeyedArchiver

        if isinstance(archive, NSKeyedArchiver):
            self.plist = archive.plist
        else:
            if hasattr(archive, "read"):
                archive = plistlib.load(archive)
            if not isinstance(archive, dict):
                raise ValueError("File is not an NSKeyedArchiver plist")
            self.plist = archive

        if not all(key in self.plist for key in ("$version", "$archiver", "$top", "$objects")):
            raise ValueError("File is not an NSKeyedArchiver plist")

        self._objects = self.plist["$objects"]
        if not isinstance(self._objects, list):
            raise ValueError("NSKeyedArchiver $objects must be a list")

        self.allowed_paths = tuple(sorted(allowed_paths)) if allowed_paths is not None else None
        self.denied_paths = tuple(sorted(denied_paths)) if denied_paths is not None else ()

    def export(self, roots: Iterable[str] | None = None) -> EvidencePackage:
        """Export the selected top-level roots and their reachable object graph.

        Args:
            roots: Top-level names to export. Defaults to all names in ``$top``.
        """
        top = self.plist["$top"]
        if not isinstance(top, Mapping):
            raise ValueError("NSKeyedArchiver $top must be a dictionary")

        selected = tuple(sorted(top if roots is None else roots))
        missing = [name for name in selected if name not in top]
        if missing:
            raise KeyError(f"Unknown top-level root(s): {', '.join(missing)}")

        records: dict[str, EvidenceObject] = {}
        visiting: set[int] = set()
        processed: set[tuple[int, str]] = set()
        paths: dict[str, set[tuple[str, EdgeStatus]]] = {}
        root_addresses: dict[str, str | None] = {}

        for name in selected:
            uid = _uid(top[name])
            path = f"$top:{name}"
            if uid is None:
                root_addresses[name] = None
                continue

            address = _address(uid)
            root_addresses[name] = address
            if self._access(path) is EdgeStatus.FORBIDDEN:
                _add_path(paths, address, path, EdgeStatus.FORBIDDEN)
                _merge(
                    records,
                    EvidenceObject(
                        address=address,
                        kind=ObjectKind.WITHHELD,
                        expanded=False,
                        reason="path is not permitted",
                    ),
                )
            elif not self._in_bounds(uid):
                _add_path(paths, address, path, EdgeStatus.UNRESOLVED)
                _merge(records, _unresolved(address))
            else:
                self._visit(uid, path, records, visiting, processed, 0, paths)

        body: dict[str, Any] = {
            "format": _FORMAT,
            "version": _VERSION,
            "access": {
                "allowed": None if self.allowed_paths is None else list(self.allowed_paths),
                "denied": list(self.denied_paths),
            },
            "roots": root_addresses,
            "objects": [
                _with_paths(records[address], paths).as_dict() for address in sorted(records, key=_address_key)
            ],
        }
        body["digest"] = _digest(body)
        _verify_package(body)
        return _package_from_dict(body, body_bytes=_canonical_bytes(body))

    def _in_bounds(self, uid: int) -> bool:
        return 0 <= uid < len(self._objects)

    def _access(self, path: str) -> EdgeStatus:
        if any(_matches(pattern, path) for pattern in self.denied_paths):
            return EdgeStatus.FORBIDDEN
        if self.allowed_paths is None or any(_matches(pattern, path) for pattern in self.allowed_paths):
            return EdgeStatus.EXPANDED
        return EdgeStatus.FORBIDDEN

    def _visit(
        self,
        uid: int,
        path: str,
        records: dict[str, EvidenceObject],
        visiting: set[int],
        processed: set[tuple[int, str]],
        depth: int,
        paths: dict[str, set[tuple[str, EdgeStatus]]],
    ) -> None:
        key = (uid, path)
        if key in processed:
            return
        processed.add(key)

        address = _address(uid)
        _add_path(paths, address, path, EdgeStatus.EXPANDED)
        if uid in visiting:
            _merge(records, EvidenceObject(address=address, kind=ObjectKind.OBJECT, expanded=False, reason="cycle"))
            return
        if depth > self.MAX_DEPTH:
            _merge(records, _retained(address, "maximum evidence depth reached"))
            return

        visiting.add(uid)
        try:
            record = self._record(uid, address, path, records, visiting, processed, depth, paths)
        finally:
            visiting.discard(uid)
        _merge(records, record)

    def _record(
        self,
        uid: int,
        address: str,
        path: str,
        records: dict[str, EvidenceObject],
        visiting: set[int],
        processed: set[tuple[int, str]],
        depth: int,
        paths: dict[str, set[tuple[str, EdgeStatus]]],
    ) -> EvidenceObject:
        raw = self._objects[uid]
        if isinstance(raw, list):
            edges, value = self._container(address, path, raw, records, visiting, processed, depth, "items", paths)
            return EvidenceObject(address=address, kind=ObjectKind.ARRAY, value=value, edges=edges)
        if not isinstance(raw, dict):
            kind, value = _decode_scalar(raw)
            return EvidenceObject(address=address, kind=kind, value=value)
        return self._record_dict(address, path, raw, records, visiting, processed, depth, paths)

    def _record_dict(
        self,
        address: str,
        path: str,
        raw: dict[str, Any],
        records: dict[str, EvidenceObject],
        visiting: set[int],
        processed: set[tuple[int, str]],
        depth: int,
        paths: dict[str, set[tuple[str, EdgeStatus]]],
    ) -> EvidenceObject:
        edges: list[Edge] = []
        value: dict[str, Any] = {}

        class_uid = _uid(raw.get("$class"))
        class_name = None
        if class_uid is not None:
            class_path = f"{path}/$class"
            class_edge = self._reference(
                address, class_uid, class_path, records, visiting, processed, depth, paths
            )
            edges.append(class_edge)
            value["$class"] = _ref_value(class_edge)
            class_record = records.get(class_edge.target)
            if class_edge.status is EdgeStatus.EXPANDED and class_record and class_record.expanded:
                candidate = _dict_value(class_record.value, "$classname")
                class_name = candidate if isinstance(candidate, str) else None

        named_class = class_name
        if named_class in ("NSDictionary", "NSMutableDictionary"):
            kind = ObjectKind.DICTIONARY
        elif named_class in ("NSArray", "NSMutableArray", "NSSet", "NSMutableSet"):
            kind = ObjectKind.ARRAY
        elif "$classname" in raw:
            kind = ObjectKind.CLASS
        else:
            kind = ObjectKind.OBJECT

        if named_class == "NSData" or named_class == "NSMutableData":
            kind = ObjectKind.DATA
        if named_class == "NSDate":
            kind = ObjectKind.DATE
        if named_class == "NSUUID":
            kind = ObjectKind.UUID

        for key, item in raw.items():
            if key == "$class":
                continue
            if isinstance(item, list):
                key_edges, key_value = self._container(
                    address, f"{path}/{key}", item, records, visiting, processed, depth, key, paths
                )
                edges.extend(key_edges)
                value[key] = key_value
            elif (target_uid := _uid(item)) is not None:
                edge = self._reference(
                    address, target_uid, f"{path}/{key}", records, visiting, processed, depth, paths
                )
                edges.append(edge)
                value[key] = _ref_value(edge)
            else:
                value[key] = _json_value(item)

        return EvidenceObject(
            address=address,
            kind=kind,
            class_name=class_name,
            value=value,
            edges=tuple(sorted(set(edges), key=_edge_key)),
        )

    def _container(
        self,
        source: str,
        path: str,
        values: list[Any],
        records: dict[str, EvidenceObject],
        visiting: set[int],
        processed: set[tuple[int, str]],
        depth: int,
        key: str,
        paths: dict[str, set[tuple[str, EdgeStatus]]],
    ) -> tuple[list[Edge], list[Any]]:
        edges = []
        value = []
        for position, item in enumerate(values):
            target_uid = _uid(item)
            if target_uid is None:
                value.append(_json_value(item))
                continue
            edge = self._reference(
                source, target_uid, f"{path}/{key}[{position}]", records, visiting, processed, depth, paths
            )
            edges.append(edge)
            value.append(_ref_value(edge))
        return edges, value

    def _reference(
        self,
        source: str,
        target_uid: int,
        path: str,
        records: dict[str, EvidenceObject],
        visiting: set[int],
        processed: set[tuple[int, str]],
        depth: int,
        paths: dict[str, set[tuple[str, EdgeStatus]]],
    ) -> Edge:
        target = _address(target_uid)
        access = self._access(path)
        if access is EdgeStatus.FORBIDDEN:
            _add_path(paths, target, path, EdgeStatus.FORBIDDEN)
            _merge(
                records,
                EvidenceObject(
                    address=target,
                    kind=ObjectKind.WITHHELD,
                    expanded=False,
                    reason="path is not permitted",
                ),
            )
            return Edge(source, target, path, EdgeStatus.FORBIDDEN, "path is not permitted")
        if not self._in_bounds(target_uid):
            _add_path(paths, target, path, EdgeStatus.UNRESOLVED)
            _merge(records, _unresolved(target))
            return Edge(source, target, path, EdgeStatus.UNRESOLVED, "target UID is not present in $objects")
        if target_uid in visiting:
            _add_path(paths, target, path, EdgeStatus.RETAINED)
            _merge(records, EvidenceObject(address=target, kind=ObjectKind.OBJECT, expanded=False, reason="cycle"))
            return Edge(source, target, path, EdgeStatus.RETAINED, "cycle")
        if depth + 1 > self.MAX_DEPTH:
            _add_path(paths, target, path, EdgeStatus.RETAINED)
            _merge(records, _retained(target, "maximum evidence depth reached"))
            return Edge(source, target, path, EdgeStatus.RETAINED, "maximum evidence depth reached")

        self._visit(target_uid, path, records, visiting, processed, depth + 1, paths)
        target_record = records.get(target)
        if target_record is not None and not target_record.expanded:
            _add_path(paths, target, path, EdgeStatus.RETAINED)
            return Edge(source, target, path, EdgeStatus.RETAINED, target_record.reason or "target was not expanded")
        return Edge(source, target, path, EdgeStatus.EXPANDED)


def _add_path(paths: dict[str, set[tuple[str, EdgeStatus]]], address: str, path: str, status: EdgeStatus) -> None:
    paths.setdefault(address, set()).add((path, status))


def _with_paths(record: EvidenceObject, paths: dict[str, set[tuple[str, EdgeStatus]]]) -> EvidenceObject:
    record_paths = tuple(sorted(paths.get(record.address, ()), key=lambda item: (item[0], item[1].value)))
    if not record_paths:
        return record
    reasons = sorted({record.reason} - {None})
    return EvidenceObject(
        address=record.address,
        kind=record.kind,
        class_name=record.class_name,
        value=record.value,
        edges=record.edges,
        expanded=record.expanded,
        reason=None if record.expanded else (reasons[0] if reasons else "path is not permitted"),
        paths=record_paths,
    )


def _dict_value(value: Any, key: str) -> Any:
    return value.get(key) if isinstance(value, dict) else None


def _ref_value(edge: Edge) -> dict[str, Any]:
    return {"$ref": edge.target}


def _retained(address: str, reason: str) -> EvidenceObject:
    return EvidenceObject(address=address, kind=ObjectKind.RETAINED, expanded=False, reason=reason)


def _unresolved(address: str) -> EvidenceObject:
    return EvidenceObject(
        address=address,
        kind=ObjectKind.UNRESOLVED,
        expanded=False,
        reason="target object is not present in $objects",
    )


def _merge(records: dict[str, EvidenceObject], record: EvidenceObject) -> None:
    previous = records.get(record.address)
    if previous is None:
        records[record.address] = record
        return

    if record.expanded and not previous.expanded:
        kind = record.kind
    elif previous.expanded and not record.expanded:
        kind = previous.kind
    elif previous.kind is ObjectKind.OTHER and record.kind is not ObjectKind.OTHER:
        kind = record.kind
    elif record.kind is ObjectKind.OTHER:
        kind = previous.kind
    else:
        kind = record.kind

    if isinstance(previous.value, dict) and isinstance(record.value, dict):
        value = {**previous.value, **record.value}
    else:
        value = record.value if record.value is not None else previous.value

    expanded = previous.expanded or record.expanded
    reasons = sorted({reason for reason in (previous.reason, record.reason) if reason})
    records[record.address] = EvidenceObject(
        address=record.address,
        kind=kind,
        class_name=record.class_name or previous.class_name,
        value=value,
        edges=tuple(sorted(set(previous.edges).union(record.edges), key=_edge_key)),
        expanded=expanded,
        reason=None if expanded else (reasons[0] if reasons else None),
    )


def _edge_key(edge: Edge) -> tuple[str, str, str, str, str]:
    return (edge.source, edge.target, edge.path, edge.status.value, edge.reason or "")


def _matches(pattern: str, path: str) -> bool:
    if pattern in ("*", "**"):
        return True
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    pattern_parts = pattern.split("/")
    path_parts = path.split("/")
    if len(pattern_parts) != len(path_parts):
        return False
    return all(
        expected == "*" or expected == actual
        for expected, actual in zip(pattern_parts, path_parts, strict=True)
    )


def _package_from_dict(data: Mapping[str, Any], body_bytes: bytes = b"") -> EvidencePackage:
    access = data["access"]
    objects = {}
    for raw in data["objects"]:
        objects[raw["address"]] = EvidenceObject(
            address=raw["address"],
            kind=ObjectKind(raw["kind"]),
            class_name=raw.get("class_name"),
            value=raw.get("value"),
            edges=tuple(
                Edge(
                    source=edge["source"],
                    target=edge["target"],
                    path=edge["path"],
                    status=EdgeStatus(edge["status"]),
                    reason=edge.get("reason"),
                )
                for edge in raw.get("edges", [])
            ),
            expanded=raw["expanded"],
            reason=raw.get("reason"),
            paths=tuple(
                (entry["path"], EdgeStatus(entry["status"]))
                for entry in raw.get("paths", ())
            ),
        )
    allowed = access.get("allowed")
    return EvidencePackage(
        roots=dict(data["roots"]),
        objects=objects,
        allowed_paths=None if allowed is None else tuple(allowed),
        denied_paths=tuple(access.get("denied", ())),
        digest=data["digest"],
        _body=body_bytes,
    )


def _verify_package(data: Mapping[str, Any]) -> None:
    if data.get("format") != _FORMAT:
        raise InvalidEvidenceError("Unrecognized evidence format")
    if data.get("version") != _VERSION:
        raise InvalidEvidenceError("Unsupported evidence version")

    objects = data.get("objects")
    if not isinstance(objects, list):
        raise InvalidEvidenceError("Evidence objects must be a list")

    seen: dict[str, dict[str, Any]] = {}
    for obj in objects:
        address = obj.get("address")
        if not isinstance(address, str):
            raise InvalidEvidenceError("Object address must be a string")
        try:
            expected_identity = object_identity(address)
        except ValueError as e:
            raise InvalidEvidenceError(str(e)) from e
        if address in seen:
            raise InvalidEvidenceError(f"Duplicate object address: {address}")
        if obj.get("object_id") != expected_identity:
            raise InvalidEvidenceError(f"Object identity does not match address: {address}")
        if obj.get("kind") not in {kind.value for kind in ObjectKind}:
            raise InvalidEvidenceError(f"Unknown object kind for {address}: {obj.get('kind')!r}")
        if not isinstance(obj.get("expanded"), bool):
            raise InvalidEvidenceError(f"Object {address} has no boolean expanded status")
        seen[address] = obj

    expected = _digest(data)
    if data.get("digest") != expected:
        raise InvalidEvidenceError(f"Evidence digest mismatch: expected {expected}, got {data.get('digest')!r}")

    access = data.get("access")
    if not isinstance(access, dict):
        raise InvalidEvidenceError("Evidence access scope is missing")
    allowed = access.get("allowed")
    denied = access.get("denied", ())
    if allowed is not None and not isinstance(allowed, list):
        raise InvalidEvidenceError("Evidence allow-list must be a list or null")
    if not isinstance(denied, list):
        raise InvalidEvidenceError("Evidence deny-list must be a list")

    roots = data.get("roots")
    if not isinstance(roots, dict):
        raise InvalidEvidenceError("Evidence roots must be a dictionary")
    for name, address in roots.items():
        if address is None:
            continue
        if not isinstance(address, str) or address not in seen:
            raise InvalidEvidenceError(f"Root {name!r} references missing object {address!r}")
        path = f"$top:{name}"
        root_statuses = _path_statuses(seen[address])
        expected = EdgeStatus.FORBIDDEN if _is_forbidden(path, allowed, denied) else EdgeStatus.EXPANDED
        if path not in root_statuses:
            raise InvalidEvidenceError(f"Root {path!r} has no recorded path status")
        status = root_statuses[path]
        if status is EdgeStatus.UNRESOLVED:
            if seen[address]["kind"] != ObjectKind.UNRESOLVED.value:
                raise InvalidEvidenceError(f"Unresolved root {path!r} is recorded as substantiated")
            continue
        if status is not expected:
            raise InvalidEvidenceError(
                f"Root {path!r} status {status.value!r} conflicts with access scope"
            )
        if expected is EdgeStatus.FORBIDDEN and seen[address].get("reason") != "path is not permitted":
            raise InvalidEvidenceError(f"Forbidden root {path!r} is not marked as access-denied")

    for address, obj in seen.items():
        for edge in obj.get("edges", []):
            if edge.get("source") != address:
                raise InvalidEvidenceError(
                    f"Edge source {edge.get('source')!r} is not its containing object {address!r}"
                )
            target = edge.get("target")
            if not isinstance(target, str) or target not in seen:
                raise InvalidEvidenceError(f"Edge target {target!r} is missing from evidence")
            if edge.get("status") not in {status.value for status in EdgeStatus}:
                raise InvalidEvidenceError(f"Unknown edge status: {edge.get('status')!r}")
            path = edge.get("path")
            if not isinstance(path, str):
                raise InvalidEvidenceError("Edge path must be a string")
            status = EdgeStatus(edge["status"])
            target_statuses = _path_statuses(seen[target])
            if path not in target_statuses:
                raise InvalidEvidenceError(f"Edge path {path!r} is missing from target {target!r}")
            if target_statuses[path] is not status:
                raise InvalidEvidenceError(f"Edge path {path!r} conflicts with target status")
            if status is EdgeStatus.EXPANDED:
                if not seen[target]["expanded"]:
                    raise InvalidEvidenceError(f"Expanded edge to {target!r} has no expanded object record")
                if _is_forbidden(path, allowed, denied):
                    raise InvalidEvidenceError(f"Expanded edge path {path!r} is outside the recorded access scope")
            if status is EdgeStatus.RETAINED and not edge.get("reason"):
                raise InvalidEvidenceError(f"Retained edge to {target!r} has no evidence scope")
            if status is EdgeStatus.FORBIDDEN and edge.get("reason") != "path is not permitted":
                raise InvalidEvidenceError(f"Forbidden edge to {target!r} has an invalid reason")
            if status is EdgeStatus.UNRESOLVED and seen[target]["kind"] != ObjectKind.UNRESOLVED.value:
                raise InvalidEvidenceError(f"Unresolved edge target {target!r} is recorded as substantiated")


def _path_statuses(obj: Mapping[str, Any]) -> dict[str, EdgeStatus]:
    raw = obj.get("paths")
    if not isinstance(raw, list):
        return {}
    result = {}
    for entry in raw:
        path = entry.get("path") if isinstance(entry, dict) else None
        status = entry.get("status") if isinstance(entry, dict) else None
        if not isinstance(path, str) or status not in {item.value for item in EdgeStatus}:
            raise InvalidEvidenceError(f"Invalid path status in object {obj.get('address')!r}")
        if path in result:
            raise InvalidEvidenceError(f"Duplicate path status for {path!r}")
        result[path] = EdgeStatus(status)
    return result


def _is_forbidden(path: str, allowed: Any, denied: Any) -> bool:
    if any(_matches(pattern, path) for pattern in denied):
        return True
    return allowed is not None and not any(_matches(pattern, path) for pattern in allowed)


def load(source: BinaryIO | bytes | str | Path) -> EvidencePackage:
    """Load and independently verify an evidence package from a handle, path, or raw bytes."""
    try:
        if hasattr(source, "read"):
            data = json.load(source)
        elif isinstance(source, (bytes, bytearray)):
            data = json.loads(source)
        else:
            data = json.loads(Path(source).read_text())
    except (json.JSONDecodeError, OSError, UnicodeError) as e:
        raise InvalidEvidenceError(f"Invalid evidence JSON: {e}") from e
    if not isinstance(data, dict):
        raise InvalidEvidenceError("Evidence root must be a JSON object")
    _verify_package(data)
    return _package_from_dict(data, body_bytes=_canonical_bytes(data))


__all__ = [
    "Edge",
    "EdgeStatus",
    "EvidenceError",
    "EvidenceExporter",
    "EvidenceObject",
    "EvidencePackage",
    "InvalidEvidenceError",
    "ObjectKind",
    "load",
    "object_identity",
]
