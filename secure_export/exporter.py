"""The safe export stage.

The exporter is the gate between a (possibly legacy) source configuration and
the artifact handed to a consumer. For every candidate it:

1. parses the source with :class:`AdmissionLoader` (no unsafe construction);
2. dumps the in-memory object to canonical YAML with :class:`yaml.SafeDumper`;
3. **reloads** that serialized text and checks it equals the original object -
   a real round-trip rather than a structural assumption;
4. walks the representation tree checking each tag against the policy's
   ``allowed_tags`` and each constructed value against ``allowed_types``;
5. confirms ordinary anchor/alias sharing survived the round-trip (aliases keep
   referencing one shared object), reported as a control comparison;
6. only on success publishes the artifact, writing atomically so the original
   file is never overwritten or left half-written.

On failure nothing is published and a :class:`ValidationReport` with located
problems is returned (or raised) while the original stays byte-for-byte intact.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import yaml

from .errors import ValidationReport
from .loader import AdmissionDumper, AdmissionLoader, CustomTag
from .policy import AdmissionPolicy


@dataclass
class AnchorComparison:
    """Result of checking that ordinary anchors keep shared meaning."""

    anchor: str
    shared_identity_preserved: bool
    alias_count: int


@dataclass
class ExportResult:
    """Outcome of an export run."""

    source: str
    destination: Optional[str]
    policy: str
    report: ValidationReport
    published: bool = False
    serialized: Optional[str] = None
    anchor_checks: List[AnchorComparison] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.report.ok and self.published

    def raise_if_invalid(self) -> None:
        self.report.raise_if_invalid()


def _iter_nodes(node: yaml.Node):
    """Yield every node in a representation tree (pre-order)."""
    yield node
    if isinstance(node, yaml.SequenceNode):
        for child in node.value:
            yield from _iter_nodes(child)
    elif isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            yield from _iter_nodes(key_node)
            yield from _iter_nodes(value_node)


def _check_value_type(value: Any, policy: AdmissionPolicy, report: ValidationReport,
                      file_name: str, mark: Optional[yaml.Mark], tag: str) -> None:
    if isinstance(value, CustomTag):
        # The wrapper itself is only acceptable when its tag is admitted; its
        # payload is checked separately by recursion.
        return
    if not policy.type_allowed(value):
        report.fail(
            "type_not_allowed",
            f"value of type {type(value).__name__} is not in the consumer's "
            f"allowed types {[s.name for s in policy.allowed_types]}",
            mark=mark, file=file_name, tag=tag,
        )


def _check_loaded_value(value: Any, policy: AdmissionPolicy,
                        report: ValidationReport, file_name: str,
                        seen: Optional[set] = None) -> None:
    """Recursively type-check a reloaded Python object."""
    if seen is None:
        seen = set()
    if id(value) in seen:
        return
    seen.add(id(value))

    if isinstance(value, CustomTag):
        # Tag admission is handled authoritatively by the representation-tree
        # scan (_check_node_tags); here we only type-check the inert payload.
        _check_loaded_value(value.value, policy, report, file_name, seen)
        return

    _check_value_type(value, policy, report, file_name, None, "")
    if isinstance(value, dict):
        for key, item in value.items():
            _check_loaded_value(key, policy, report, file_name, seen)
            _check_loaded_value(item, policy, report, file_name, seen)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_loaded_value(item, policy, report, file_name, seen)


def _check_node_tags(node: yaml.Node, policy: AdmissionPolicy,
                     report: ValidationReport, file_name: str) -> None:
    """Walk the representation tree and gate every tag against the policy."""
    for current in _iter_nodes(node):
        tag = current.tag
        if not policy.tag_allowed(tag):
            report.fail(
                "tag_not_allowed",
                f"tag {tag!r} is not in the consumer's allow-list",
                mark=current.start_mark, file=file_name, tag=tag,
            )


def _anchor_summary(text: str) -> Dict[str, int]:
    """Map each anchor name to its number of alias references.

    Anchor names and ``AliasEvent`` references are read directly from the
    parse-event stream, which the composer's per-document anchor reset does not
    affect.
    """
    alias_counts: Dict[str, int] = {}
    for event in yaml.parse(text, Loader=AdmissionLoader):
        if isinstance(event, yaml.AliasEvent):
            alias_counts[event.anchor] = alias_counts.get(event.anchor, 0) + 1
    return alias_counts


def _object_visit_counts(value: Any) -> Dict[int, int]:
    """Count how many times each container object id is reached in a tree."""
    visit_counts: Dict[int, int] = {}

    def walk(obj: Any) -> None:
        if isinstance(obj, (dict, list)):
            visit_counts[id(obj)] = visit_counts.get(id(obj), 0) + 1
            iterator = obj.values() if isinstance(obj, dict) else obj
            for child in iterator:
                walk(child)

    walk(value)
    return visit_counts


def _map_repeated_nodes_to_objects(root_node: yaml.Node,
                                   root_data: Any) -> Dict[int, Any]:
    """Map repeated (aliased) node ids to the object they constructed."""
    node_occurrences: Dict[int, int] = {}
    for current in _iter_nodes(root_node):
        node_occurrences[id(current)] = node_occurrences.get(id(current), 0) + 1
    repeated_ids = {nid for nid, count in node_occurrences.items() if count > 1}

    mapped: Dict[int, Any] = {}

    def walk(node: yaml.Node, data: Any) -> None:
        if id(node) in repeated_ids:
            mapped.setdefault(id(node), data)
        if isinstance(node, yaml.SequenceNode) and isinstance(data, list):
            for child_node, child_data in zip(node.value, data):
                walk(child_node, child_data)
        elif isinstance(node, yaml.MappingNode) and isinstance(data, dict):
            value_nodes = [value_node for _, value_node in node.value]
            for child_node, child_data in zip(value_nodes, data.values()):
                walk(child_node, child_data)

    walk(root_node, root_data)
    return mapped


def _anchor_identity_check(text: str, file_name: str,
                           report: ValidationReport) -> List[AnchorComparison]:
    """Reload and confirm ordinary anchors keep their shared meaning.

    Two YAML constructs are deliberately contrasted:

    * an ordinary ``*alias`` resolves to the *same* Python object as its
      anchor, so the constructed object is reached more than once
      (``shared=True``);
    * a merge key (``<<: *anchor``) copies the anchor's key/values into a new
      mapping, so the anchor's own object is not shared (``shared=False``).

    The same structural sharing pattern must be reproduced after reloading the
    exact bytes that would be published. The loader's node-id -> anchor index
    supplies authoritative anchor names; alias events supply the counts.
    """
    comparisons: List[AnchorComparison] = []
    alias_counts = _anchor_summary(text)

    loader = AdmissionLoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return comparisons
        data = loader.construct_document(node)
        repeated_objects = _map_repeated_nodes_to_objects(node, data)
        anchor_name_by_node_id = dict(loader.anchor_names_by_node_id)
    finally:
        loader.dispose()

    reloaded = yaml.load(
        yaml.dump(data, Dumper=AdmissionDumper, sort_keys=False),
        Loader=AdmissionLoader,
    )
    if not _objects_equal(data, reloaded):
        report.fail(
            "roundtrip_mismatch",
            "reloaded artifact does not equal the parsed source object",
            file=file_name,
        )

    before_counts = _object_visit_counts(data)
    after_counts = _object_visit_counts(reloaded)
    sharing_structure_preserved = (
        sorted(before_counts.values()) == sorted(after_counts.values())
    )

    # node id -> whether its constructed object genuinely shares identity.
    shared_by_node_id = {
        nid: before_counts.get(id(obj), 0) > 1
        for nid, obj in repeated_objects.items()
    }

    for anchor, alias_count in alias_counts.items():
        node_id = next(
            (nid for nid, name in anchor_name_by_node_id.items() if name == anchor),
            None,
        )
        is_shared = node_id is not None and shared_by_node_id.get(node_id, False)
        comparisons.append(AnchorComparison(
            anchor=anchor,
            shared_identity_preserved=is_shared and sharing_structure_preserved,
            alias_count=alias_count,
        ))
    return comparisons


def _objects_equal(left: Any, right: Any) -> bool:
    """Equality that treats CustomTag wrappers as opaque, comparable values."""
    if isinstance(left, CustomTag) or isinstance(right, CustomTag):
        return type(left) is type(right) and getattr(left, "tag", None) == \
            getattr(right, "tag", None) and _objects_equal(
                getattr(left, "value", None), getattr(right, "value", None))
    if type(left) is not type(right):
        # SafeDump turns tuples into lists; normalize that one difference.
        if isinstance(left, tuple) and isinstance(right, list):
            return len(left) == len(right) and all(
                _objects_equal(a, b) for a, b in zip(left, right))
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _objects_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _objects_equal(a, b) for a, b in zip(left, right))
    return left == right


def _atomic_write(destination: str, content: str) -> None:
    directory = os.path.dirname(os.path.abspath(destination)) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".export-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, destination)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def export_configuration(source_path: str, destination: str,
                         policy: AdmissionPolicy) -> ExportResult:
    """Run the full safe-export gate for one source file.

    The original ``source_path`` is opened for reading only. The artifact is
    written to ``destination`` exclusively on a clean admission; a failed run
    leaves both the source and any pre-existing destination untouched.
    """
    file_name = os.path.basename(source_path)
    report = ValidationReport(source=source_path)

    with open(source_path, "r", encoding="utf-8") as handle:
        source_text = handle.read()

    # Stage 1: parse safely. A parse/constructor failure is a located problem.
    try:
        loaded = yaml.load(source_text, Loader=AdmissionLoader)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        report.fail("unsafe_or_invalid_yaml", str(error), mark=mark, file=file_name)
        return ExportResult(source_path, None, policy.name, report,
                            published=False)

    # Stage 2: serialize then reload - the round-trip gate.
    serialized = yaml.dump(loaded, Dumper=AdmissionDumper,
                           sort_keys=False, allow_unicode=True)
    try:
        reloaded = yaml.load(serialized, Loader=AdmissionLoader)
    except yaml.YAMLError as error:
        report.fail("reload_failed", str(error), file=file_name)
        return ExportResult(source_path, None, policy.name, report,
                            published=False, serialized=serialized)

    if not _objects_equal(loaded, reloaded):
        report.fail("roundtrip_mismatch",
                    "reloaded artifact does not match the parsed source object",
                    file=file_name)

    # Stage 3: actual type check on the reloaded object.
    _check_loaded_value(reloaded, policy, report, file_name)

    # Stage 4: tag admission on the representation tree of the reloaded text.
    reloaded_node = yaml.compose(serialized, Loader=AdmissionLoader)
    if reloaded_node is not None:
        _check_node_tags(reloaded_node, policy, report, file_name)

    # Stage 5: anchor/alias shared-meaning control comparison.
    anchor_checks = _anchor_identity_check(source_text, file_name, report)

    result = ExportResult(
        source=source_path,
        destination=destination if report.ok else None,
        policy=policy.name,
        report=report,
        published=False,
        serialized=serialized,
        anchor_checks=anchor_checks,
    )

    # Stage 6: publish only when admitted; the original is never modified.
    if report.ok:
        _atomic_write(destination, serialized)
        result.destination = destination
        result.published = True

    return result
