"""Optional diagnostic location tracing for OpenAPI validation errors.

The tracer reconstructs the real reference chain that leads from the entry
document to the schema node an error was raised against. It combines three
coordinates that the validator already has available:

* the loader base URI of the entry document (``SchemaPath.base_uri``),
* the ``$ref`` hops performed while navigating ``SchemaPath`` parts,
* JSON Schema composition branches (``allOf``/``anyOf``/``oneOf``) found on
  the logical path and inside the error context.

Source positions (1-based line/column) are resolved from local YAML/JSON
documents when possible.

The feature is opt-in. The default validation result (exception type,
message and attributes) is unchanged; when tracing is enabled the raised
``OpenAPIValidationError`` carries a ``location`` attribute holding a
:class:`DiagnosticLocation`.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING
from typing import Any
from urllib.parse import unquote
from urllib.parse import urlparse

import yaml
from jsonschema_path.nodes import SchemaNode
from jsonschema_path.paths import SchemaPath
from jsonschema_path.utils import is_ref

if TYPE_CHECKING:
    from collections.abc import Sequence

    from jsonschema.exceptions import ValidationError

log = logging.getLogger(__name__)

COMPOSITION_KEYWORDS: frozenset[str] = frozenset(
    {"allOf", "anyOf", "oneOf"},
)

CONCLUSION_FAILED = "failed"
CONCLUSION_CONTROL = "control"
CONCLUSION_UNKNOWN = "unknown"


@dataclass(frozen=True)
class SourcePosition:
    """1-based position of a node in its source document."""

    line: int
    column: int

    def to_dict(self) -> dict[str, int]:
        return {"line": self.line, "column": self.column}


@dataclass(frozen=True)
class ReferenceHop:
    """One ``$ref`` hop on the chain from the entry document to a target."""

    source_uri: str
    source_pointer: tuple[str | int, ...]
    ref: str
    target_uri: str
    target_pointer: tuple[str | int, ...]
    source_position: SourcePosition | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_uri": self.source_uri,
            "source_pointer": list(self.source_pointer),
            "ref": self.ref,
            "target_uri": self.target_uri,
            "target_pointer": list(self.target_pointer),
            "source_position": (
                self.source_position.to_dict()
                if self.source_position is not None
                else None
            ),
        }


@dataclass(frozen=True)
class CompositionBranch:
    """A single branch of a JSON Schema composition keyword."""

    keyword: str
    index: int
    pointer: tuple[str | int, ...]
    site_uri: str
    site_pointer: tuple[str | int, ...]
    position: SourcePosition | None
    uri: str
    pointer_in_document: tuple[str | int, ...]
    conclusion: str
    detail: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "keyword": self.keyword,
            "index": self.index,
            "pointer": list(self.pointer),
            "site_uri": self.site_uri,
            "site_pointer": list(self.site_pointer),
            "position": (
                self.position.to_dict() if self.position is not None else None
            ),
            "uri": self.uri,
            "pointer_in_document": list(self.pointer_in_document),
            "conclusion": self.conclusion,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DiagnosticLocation:
    """Full diagnostic coordinates for one validation error."""

    entry_uri: str
    definition_uri: str
    definition_pointer: tuple[str | int, ...]
    definition_position: SourcePosition | None
    reference_chain: tuple[ReferenceHop, ...]
    composition_branches: tuple[CompositionBranch, ...]
    failing_composition: CompositionBranch | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "message": self.message,
            "entry_uri": self.entry_uri,
            "definition": {
                "uri": self.definition_uri,
                "pointer": list(self.definition_pointer),
                "position": (
                    self.definition_position.to_dict()
                    if self.definition_position is not None
                    else None
                ),
            },
            "reference_chain": [hop.to_dict() for hop in self.reference_chain],
            "composition_branches": [
                branch.to_dict() for branch in self.composition_branches
            ],
            "failing_composition": (
                self.failing_composition.to_dict()
                if self.failing_composition is not None
                else None
            ),
        }

    def render(self) -> str:
        """Return a human-readable, grep-friendly location report."""

        lines: list[str] = []
        if self.message:
            lines.append(f"Location trace for error: {self.message}")
        lines.append(
            f"  Entry document: {display_uri(self.entry_uri, self.entry_uri)}",
        )
        definition = join_uri_pointer(
            display_uri(self.definition_uri, self.entry_uri),
            self.definition_pointer,
        )
        definition_line = ""
        if self.definition_position is not None:
            definition_line = (
                f" (line {self.definition_position.line}, "
                f"column {self.definition_position.column})"
            )
        lines.append(
            f"  Failing definition: {definition}{definition_line}",
        )

        if self.reference_chain:
            lines.append(
                f"  Reference chain ({len(self.reference_chain)} hop(s)):",
            )
            for number, hop in enumerate(self.reference_chain, start=1):
                source = join_uri_pointer(
                    display_uri(hop.source_uri, self.entry_uri),
                    hop.source_pointer,
                )
                position = ""
                if hop.source_position is not None:
                    position = f" (line {hop.source_position.line})"
                lines.append(f"    {number}. {source}{position}")
                lines.append(f'       $ref: "{hop.ref}"')
                target = join_uri_pointer(
                    display_uri(hop.target_uri, self.entry_uri),
                    hop.target_pointer,
                )
                lines.append(f"       -> {target}")

        if self.composition_branches:
            lines.append("  Composition branches:")
            for branch in self.composition_branches:
                site = join_uri_pointer(
                    display_uri(branch.site_uri, self.entry_uri),
                    branch.site_pointer,
                )
                target = join_uri_pointer(
                    display_uri(branch.uri, self.entry_uri),
                    branch.pointer_in_document,
                )
                position = ""
                if branch.position is not None:
                    position = f" (line {branch.position.line})"
                marker = (
                    "FAILED"
                    if branch.conclusion == CONCLUSION_FAILED
                    else branch.conclusion.upper()
                )
                lines.append(
                    f"    - {branch.keyword}[{branch.index}] {marker}: "
                    f"{site}{position} -> {target}",
                )
                if branch.detail:
                    lines.append(f"        {branch.detail}")

        if self.failing_composition is not None:
            branch = self.failing_composition
            site = join_uri_pointer(
                display_uri(branch.site_uri, self.entry_uri),
                branch.site_pointer,
            )
            target = join_uri_pointer(
                display_uri(branch.uri, self.entry_uri),
                branch.pointer_in_document,
            )
            lines.append(
                f"  Branch conclusion: {branch.keyword}[{branch.index}] "
                f"is the failed composition branch at {site}; "
                f"the resolved definition is {target}.",
            )

        return "\n".join(lines)


@dataclass
class _WalkResult:
    final_node: Any
    final_uri: str
    final_pointer: tuple[str | int, ...]
    terminal_site_uri: str
    terminal_site_pointer: tuple[str | int, ...]
    terminal_position: SourcePosition | None
    hops: list[ReferenceHop]
    branch_events: list[_BranchEvent]


@dataclass(frozen=True)
class _BranchEvent:
    keyword: str
    index: int
    logical_pointer: tuple[str | int, ...]


def format_json_pointer(parts: Sequence[str | int]) -> str:
    """Format path parts as an RFC 6901 JSON Pointer."""

    if not parts:
        return ""
    tokens: list[str] = []
    for part in parts:
        token = str(part).replace("~", "~0").replace("/", "~1")
        tokens.append(token)
    return "/" + "/".join(tokens)


def join_uri_pointer(uri: str, pointer: Sequence[str | int]) -> str:
    """Join a display URI with a JSON Pointer using the ``#`` separator."""

    rendered = format_json_pointer(pointer)
    if rendered:
        return f"{uri}#{rendered}"
    return uri


def format_location(location: DiagnosticLocation) -> str:
    """Render a :class:`DiagnosticLocation` as a human-readable report."""

    return location.render()


def uri_to_path(uri: str) -> str | None:
    """Return the local filesystem path for a ``file://`` URI."""

    if not uri:
        return None
    parsed = urlparse(uri)
    if parsed.scheme != "file":
        return None
    path = unquote(parsed.path)
    # file:///C:/dir on Windows parses to /C:/dir; drop the leading slash.
    if (
        os.name == "nt"
        and len(path) >= 3
        and path[0] == "/"
        and path[2] == ":"
    ):
        path = path[1:]
    return path


def display_uri(uri: str, entry_uri: str) -> str:
    """Render a URI as a relative, POSIX-style path when possible."""

    if not uri:
        return "<inline document>"
    uri_path = uri_to_path(uri)
    entry_path = uri_to_path(entry_uri)
    if uri_path is not None and entry_path is not None:
        try:
            relative = os.path.relpath(
                uri_path,
                start=os.path.dirname(entry_path),
            )
        except ValueError:
            relative = uri_path
        return relative.replace(os.sep, "/").replace("\\", "/")
    parsed = urlparse(uri)
    if parsed.scheme in {"", "file"}:
        return unquote(parsed.path or uri).replace("\\", "/")
    return uri


def _fragment_pointer(ref: str) -> tuple[str | int, ...]:
    if "#" not in ref:
        return ()
    fragment = ref.split("#", 1)[1]
    if not fragment.startswith("/"):
        return ()
    tokens = fragment.lstrip("/").split("/")
    return tuple(
        token.replace("~1", "/").replace("~0", "~") for token in tokens
    )


def _composition_keys_from_error(
    error: ValidationError | None,
) -> dict[tuple[str, int], str]:
    """Collect ``(keyword, index)`` composition branches implicated by errors.

    jsonschema composition errors carry per-branch sub-errors in ``context``;
    leaf errors keep the composition path in ``schema_path``.
    """

    implicated: dict[tuple[str, int], str] = {}
    seen: set[int] = set()

    def visit(current: ValidationError | None) -> None:
        if current is None or id(current) in seen:
            return
        seen.add(id(current))
        schema_path = list(getattr(current, "schema_path", ()))
        absolute_schema_path = getattr(
            current,
            "absolute_schema_path",
            None,
        )
        if absolute_schema_path:
            schema_path = list(absolute_schema_path)
        for position, part in enumerate(schema_path[:-1]):
            next_part = schema_path[position + 1]
            if (
                isinstance(part, str)
                and part in COMPOSITION_KEYWORDS
                and isinstance(next_part, int)
            ):
                key = (part, next_part)
                implicated.setdefault(key, current.message)
        for child in getattr(current, "context", ()):
            visit(child)

    visit(error)
    return implicated


class LocationTracer:
    """Build :class:`DiagnosticLocation` coordinates from SchemaPath context."""

    def __init__(self, root_path: SchemaPath) -> None:
        self._root_path = root_path
        self._entry_uri = root_path.base_uri or ""
        self._document_cache: dict[str, Any] = {}

    @property
    def entry_uri(self) -> str:
        return self._entry_uri

    def annotate(
        self,
        error: ValidationError,
        context_path: SchemaPath,
        subpath: Sequence[str | int] = (),
    ) -> DiagnosticLocation | None:
        """Attach a traced location to ``error``.

        Location tracing is diagnostic-only; any unexpected tracing failure
        is logged and leaves the original validation error untouched.
        """
        try:
            location = self.trace(context_path, subpath, error=error)
        except Exception:
            log.debug("Failed to build diagnostic location", exc_info=True)
            return None
        setattr(error, "location", location)
        return location

    def trace(
        self,
        context_path: SchemaPath,
        subpath: Sequence[str | int] = (),
        error: ValidationError | None = None,
    ) -> DiagnosticLocation:
        parts: tuple[str | int, ...] = tuple(context_path.parts) + tuple(
            subpath
        )
        walked = self._walk(parts)
        implicated = _composition_keys_from_error(error)
        branches = self._build_branches(walked, implicated)

        failing: CompositionBranch | None = None
        if walked.branch_events:
            last_event = walked.branch_events[-1]
            failing = next(
                (
                    branch
                    for branch in branches
                    if branch.pointer == last_event.logical_pointer
                ),
                None,
            )
        if failing is None:
            failed_branches = [
                branch
                for branch in branches
                if branch.conclusion == CONCLUSION_FAILED
            ]
            failing = failed_branches[-1] if failed_branches else None

        return DiagnosticLocation(
            entry_uri=self._entry_uri,
            definition_uri=walked.final_uri or self._entry_uri,
            definition_pointer=walked.final_pointer,
            definition_position=self._position_at(
                walked.final_uri,
                walked.final_pointer,
            ),
            reference_chain=tuple(walked.hops),
            composition_branches=tuple(branches),
            failing_composition=failing,
            message=error.message if error is not None else "",
        )

    def _build_branches(
        self,
        walked: _WalkResult,
        implicated: dict[tuple[str, int], str],
    ) -> list[CompositionBranch]:
        branches: list[CompositionBranch] = []
        seen_pointers: set[tuple[str | int, ...]] = set()

        for event in walked.branch_events:
            list_prefix = event.logical_pointer[:-1]
            list_walk = self._walk(list_prefix)
            sibling_count = self._sequence_length(list_walk.final_node)
            if sibling_count <= event.index:
                sibling_count = event.index + 1

            for index in range(sibling_count):
                logical_pointer = list_prefix + (index,)
                if logical_pointer in seen_pointers:
                    continue
                seen_pointers.add(logical_pointer)
                sibling_walk = self._walk(logical_pointer)
                key = (event.keyword, index)
                is_failed = (
                    key == (event.keyword, event.index) or key in implicated
                )
                detail = implicated.get(key)
                if is_failed:
                    conclusion = CONCLUSION_FAILED
                else:
                    conclusion = CONCLUSION_CONTROL
                branches.append(
                    CompositionBranch(
                        keyword=event.keyword,
                        index=index,
                        pointer=logical_pointer,
                        site_uri=sibling_walk.terminal_site_uri
                        or self._entry_uri,
                        site_pointer=sibling_walk.terminal_site_pointer,
                        position=sibling_walk.terminal_position,
                        uri=sibling_walk.final_uri or self._entry_uri,
                        pointer_in_document=sibling_walk.final_pointer,
                        conclusion=conclusion,
                        detail=detail,
                    ),
                )

        branches.sort(
            key=lambda branch: (
                branch.keyword,
                branch.index,
                branch.pointer,
            ),
        )
        return branches

    @staticmethod
    def _sequence_length(node: Any) -> int:
        try:
            return len(node)
        except TypeError:
            return 0

    def _walk(self, parts: Sequence[str | int]) -> _WalkResult:
        accessor = self._root_path.accessor
        node: Any = getattr(accessor, "_node")
        path_resolver = getattr(accessor, "_path_resolver")
        resolver: Any = path_resolver.resolver

        doc_uri = self._entry_uri
        doc_pointer: list[str | int] = []
        hops: list[ReferenceHop] = []
        branch_events: list[_BranchEvent] = []
        terminal_site_uri = self._entry_uri
        terminal_site_pointer: tuple[str | int, ...] = ()
        terminal_position: SourcePosition | None = None

        for position, part in enumerate(parts):
            parent_pointer = tuple(doc_pointer)
            node = SchemaNode._get_subnode(node, part)
            doc_pointer.append(part)

            terminal_site_uri = str(
                getattr(resolver, "_base_uri", "") or doc_uri,
            )
            terminal_site_pointer = tuple(doc_pointer)
            terminal_position = self._position_at(
                terminal_site_uri,
                terminal_site_pointer,
            )

            if (
                isinstance(part, int)
                and parent_pointer
                and isinstance(parent_pointer[-1], str)
                and parent_pointer[-1] in COMPOSITION_KEYWORDS
            ):
                keyword = parent_pointer[-1]
                branch_events.append(
                    _BranchEvent(
                        keyword=keyword,
                        index=part,
                        logical_pointer=tuple(parts[: position + 1]),
                    ),
                )

            while is_ref(node):
                ref_value = str(node["$ref"])
                source_pointer = tuple(doc_pointer)
                source_uri = str(getattr(resolver, "_base_uri", "") or doc_uri)
                source_position = self._position_at(source_uri, source_pointer)
                resolved = resolver.lookup(ref_value)
                resolver = resolved.resolver
                target_uri = str(
                    getattr(resolver, "_base_uri", "") or source_uri
                )
                target_pointer = _fragment_pointer(ref_value)
                hops.append(
                    ReferenceHop(
                        source_uri=source_uri,
                        source_pointer=source_pointer,
                        ref=ref_value,
                        target_uri=target_uri,
                        target_pointer=target_pointer,
                        source_position=source_position,
                    ),
                )
                node = resolved.contents
                doc_uri = target_uri
                doc_pointer = list(target_pointer)

        final_uri = str(getattr(resolver, "_base_uri", "") or doc_uri)
        return _WalkResult(
            final_node=node,
            final_uri=final_uri,
            final_pointer=tuple(doc_pointer),
            terminal_site_uri=terminal_site_uri,
            terminal_site_pointer=terminal_site_pointer,
            terminal_position=terminal_position,
            hops=hops,
            branch_events=branch_events,
        )

    def _compose_document(self, path: str) -> Any:
        if path in self._document_cache:
            return self._document_cache[path]
        document: Any = None
        try:
            with open(path, encoding="utf-8") as stream:
                document = yaml.compose(stream, Loader=yaml.SafeLoader)
        except (OSError, yaml.YAMLError):
            document = None
        self._document_cache[path] = document
        return document

    def _position_at(
        self,
        uri: str,
        pointer: Sequence[str | int],
    ) -> SourcePosition | None:
        path = uri_to_path(uri)
        if path is None or not os.path.isfile(path):
            return None
        root = self._compose_document(path)
        if root is None:
            return None
        node: Any = root
        for segment in pointer:
            node = _compose_child(node, segment)
            if node is None:
                return None
        mark = getattr(node, "start_mark", None)
        if mark is None:
            return None
        return SourcePosition(line=mark.line + 1, column=mark.column + 1)


def _compose_child(node: Any, segment: str | int) -> Any:
    if isinstance(node, yaml.MappingNode):
        for key_node, value_node in node.value:
            if getattr(key_node, "value", None) == str(segment):
                return value_node
        return None
    if isinstance(node, yaml.SequenceNode):
        index = int(segment)
        if 0 <= index < len(node.value):
            return node.value[index]
    return None
