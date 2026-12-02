"""Path-scoped scalar type contracts for the release configuration service.

The service loads YAML with PyYAML's :class:`yaml.SafeLoader` and keeps its
default resolution rules untouched: a bare ``2026-12-03`` still resolves to
:class:`datetime.date`, a quoted or ``!!str`` scalar stays :class:`str`, and
``yaml.safe_load`` / ``yaml.safe_load_all`` behave exactly as before.

The only extra policy is an *explicit path type contract*: the scalar at
``release.date_code`` and the ``date_code`` field of every deployment record
(``deployments[].date_code``) must be strings.  Contracts are enforced after
safe composition/construction as a path-aware walk over every occurrence in
the document tree, so a violation always carries its canonical logical path
(``release.date_code`` / ``deployments[0].date_code``), the expected and
actual Python types, the resolved YAML tag and the source mark.

Why path-level validation instead of a loader constructor hook:

* PyYAML resolves and constructs a node once.  An anchor/alias pair reuses the
  same :class:`~yaml.nodes.ScalarNode` and the same constructed Python object
  at every reference.  A node-local constructor therefore cannot give one
  shared scalar two different types at two paths.
* The contract is a property of the *path occurrence*, not of the scalar
  node.  Walking the tree with the concrete path of each occurrence checks the
  shared node independently at ``release.date`` (ordinary date rule) and at
  ``release.date_code`` (string contract), reporting the mismatch only at
  the contracted path.
* No global resolver/constructor table is modified.  :class:`ContractSafeLoader`
  is a per-stream subclass of :class:`yaml.SafeLoader` that registers nothing;
  every entry point builds a fresh loader instance.  PyYAML itself resets the
  composer anchor table after each document, which keeps multi-document
  streams independent.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Mapping, Sequence
from typing import Any, TextIO, Union

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

__all__ = [
    "PathTypeContract",
    "DEFAULT_CONTRACTS",
    "DATE_CODE_PATH",
    "DEPLOYMENT_DATE_CODE_PATH",
    "ContractViolation",
    "DocumentReport",
    "ContractReport",
    "ContractTypeError",
    "ContractSafeLoader",
    "parse_path_pattern",
    "canonical_path",
    "type_name",
    "validate",
    "validate_all",
    "load",
    "load_all",
    "validate_file",
    "load_file",
    "load_all_file",
    "check_paths",
    "format_violations",
]

PathSource = Union[str, bytes, TextIO]
_MISSING = object()


class _WildcardIndex:
    """Token matching any sequence index in a path pattern."""

    def __repr__(self) -> str:
        return "*"


_WILDCARD_INDEX = _WildcardIndex()
_PATH_TOKEN_RE = re.compile(r"([^.[\]]*)((?:\[[^\]]*\])*)$")
_BRACKET_RE = re.compile(r"\[([^\]]*)\]")
_SIMPLE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def type_name(value: Any) -> str:
    """Return a stable, human-readable type name for ``value``."""
    cls = value if isinstance(value, type) else type(value)
    if cls.__module__ == "builtins":
        return cls.__name__
    return f"{cls.__module__}.{cls.__name__}"


def parse_path_pattern(pattern: str) -> tuple[Any, ...]:
    """Compile a path DSL pattern into matching tokens.

    ``release.date_code``            -> ``("release", "date_code")``
    ``deployments[].date_code``      -> ``("deployments", WILDCARD, "date_code")``
    ``deployments[0].date_code``     -> ``("deployments", 0, "date_code")``

    ``[]`` (and ``[*]``) matches any sequence index.  Dot-separated tokens are
    mapping keys; bracketed numbers are concrete sequence indices.
    """
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"path contract pattern must be a non-empty string, got {pattern!r}")
    tokens: list[Any] = []
    for segment in pattern.split("."):
        match = _PATH_TOKEN_RE.fullmatch(segment)
        if match is None:
            raise ValueError(f"invalid path contract pattern {pattern!r} in segment {segment!r}")
        key, brackets = match.group(1), match.group(2)
        if key:
            tokens.append(key)
        for bracket in _BRACKET_RE.findall(brackets):
            if bracket in ("", "*"):
                tokens.append(_WILDCARD_INDEX)
            elif re.fullmatch(r"\d+", bracket):
                tokens.append(int(bracket))
            else:
                tokens.append(bracket)
        if not key and not brackets:
            raise ValueError(f"empty path segment in contract pattern {pattern!r}")
    if not tokens:
        raise ValueError(f"path contract pattern {pattern!r} produced no tokens")
    return tuple(tokens)


def canonical_path(parts: tuple[Any, ...] | list[Any]) -> str:
    """Render concrete walk parts as a dotted path with ``[index]`` suffixes."""
    rendered = ""
    for part in parts:
        if isinstance(part, int) and not isinstance(part, bool):
            rendered += f"[{part}]"
        else:
            key = str(part)
            if not rendered:
                rendered = key
            elif _SIMPLE_KEY_RE.fullmatch(key):
                rendered += f".{key}"
            else:
                rendered += f"[{key!r}]"
    return rendered or "$"


@dataclasses.dataclass(frozen=True)
class PathTypeContract:
    """An explicit type convention for one path pattern.

    Attributes:
        path: Path DSL, e.g. ``release.date_code`` or
            ``deployments[].date_code``.
        expected: The Python type every value at a matching path must be an
            instance of.  The service contract here is ``str``.
        description: Human-readable statement of the convention.
    """

    path: str
    expected: type = str
    description: str = ""
    tokens: tuple[Any, ...] = dataclasses.field(init=False, repr=False)
    expected_name: str = dataclasses.field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "tokens", parse_path_pattern(self.path))
        object.__setattr__(self, "expected_name", type_name(self.expected))

    def matches(self, parts: tuple[Any, ...]) -> bool:
        if len(self.tokens) != len(parts):
            return False
        for token, part in zip(self.tokens, parts):
            if token is _WILDCARD_INDEX:
                if not isinstance(part, int) or isinstance(part, bool):
                    return False
            elif isinstance(token, int):
                if token != part:
                    return False
            elif token != part:
                return False
        return True


DATE_CODE_PATH = "release.date_code"
DEPLOYMENT_DATE_CODE_PATH = "deployments[].date_code"

DEFAULT_CONTRACTS: tuple[PathTypeContract, ...] = (
    PathTypeContract(
        DATE_CODE_PATH,
        str,
        "release.date_code must be a string: quote it (\"2026-12-03\") or tag "
        "it !!str; a bare date-like scalar is resolved by SafeLoader as "
        "datetime.date and violates this contract.",
    ),
    PathTypeContract(
        DEPLOYMENT_DATE_CODE_PATH,
        str,
        "date_code of every record in the deployments sequence "
        "(deployments[0].date_code, deployments[1].date_code, ...) must be a "
        "string; all other date fields keep the normal SafeLoader date rules.",
    ),
)


@dataclasses.dataclass(frozen=True)
class ContractViolation:
    """One path contract mismatch with its location evidence."""

    document: int
    path: str
    expected: str
    actual: str
    yaml_tag: str | None = None
    line: int | None = None
    column: int | None = None
    source: str | None = None

    def location(self, *, include_document: bool = False) -> str:
        location = self.path
        if include_document:
            location = f"document[{self.document}] {location}"
        if self.line is not None:
            location += f" (line {self.line}, column {self.column or 1})"
        return location

    def render(self, *, include_document: bool = False) -> str:
        prefix = f"[{self.source}] " if self.source else ""
        tag = f"; resolved YAML tag {self.yaml_tag}" if self.yaml_tag else ""
        return (
            f"{prefix}{self.location(include_document=include_document)}: "
            f"expected {self.expected}, got {self.actual}{tag}"
        )


@dataclasses.dataclass
class DocumentReport:
    """Validation result for one YAML document."""

    index: int
    data: Any
    violations: list[ContractViolation]

    @property
    def ok(self) -> bool:
        return not self.violations


@dataclasses.dataclass
class ContractReport:
    """Validation result for a whole YAML stream (one or more documents)."""

    source: str | None
    documents: list[DocumentReport]
    contracts: tuple[PathTypeContract, ...] = DEFAULT_CONTRACTS

    @property
    def ok(self) -> bool:
        return all(document.ok for document in self.documents)

    def violations(self) -> list[ContractViolation]:
        return [
            violation
            for document in self.documents
            for violation in document.violations
        ]

    def data_list(self) -> list[Any]:
        return [document.data for document in self.documents]


class ContractTypeError(yaml.YAMLError):
    """Raised by the strict entries when one or more path contracts fail."""

    def __init__(
        self,
        violations: Sequence[ContractViolation],
        report: ContractReport | None = None,
        *,
        include_document: bool | None = None,
    ) -> None:
        self.violations: list[ContractViolation] = list(violations)
        self.report = report
        if include_document is None:
            include_document = report is not None and len(report.documents) > 1
        lines = [f"Path type contract violation(s) ({len(self.violations)}):"]
        lines.extend(f"  - {v.render(include_document=include_document)}" for v in self.violations)
        super().__init__("\n".join(lines))


class ContractSafeLoader(yaml.SafeLoader):
    """Per-stream safe loader used by the contract entries.

    It deliberately adds no constructors or implicit resolvers.  A fresh
    instance is created for every stream, matching ``yaml.safe_load`` /
    ``yaml.safe_load_all`` state separation.
    """


def format_violations(violations: Sequence[ContractViolation], *, include_document: bool = True) -> str:
    return "\n".join(f"  - {v.render(include_document=include_document)}" for v in violations)


def _node_mark(node: Node) -> tuple[int | None, int | None]:
    mark = getattr(node, "start_mark", None)
    if mark is None:
        return None, None
    return mark.line + 1, mark.column + 1


def _check_node(
    node: Any,
    data: Any,
    parts: tuple[Any, ...],
    document_index: int,
    contracts: Sequence[PathTypeContract],
    source_name: str | None,
    violations: list[ContractViolation],
) -> None:
    path = canonical_path(parts)
    for contract in contracts:
        if contract.matches(parts) and not isinstance(data, contract.expected):
            line, column = _node_mark(node)
            violations.append(
                ContractViolation(
                    document=document_index,
                    path=path,
                    expected=contract.expected_name,
                    actual=type_name(data) if data is not _MISSING else "unresolved",
                    yaml_tag=getattr(node, "tag", None),
                    line=line,
                    column=column,
                    source=source_name,
                )
            )

    if isinstance(node, MappingNode):
        data_map = data if isinstance(data, Mapping) else {}
        for key_node, value_node in node.value:
            key = key_node.value if isinstance(key_node, ScalarNode) else canonical_path(parts)
            child_data = data_map.get(key, _MISSING) if isinstance(data_map, Mapping) else _MISSING
            _check_node(
                value_node,
                child_data,
                parts + (key,),
                document_index,
                contracts,
                source_name,
                violations,
            )
    elif isinstance(node, SequenceNode):
        data_seq = data if isinstance(data, Sequence) and not isinstance(data, (str, bytes, bytearray)) else []
        for index, item_node in enumerate(node.value):
            child_data = data_seq[index] if index < len(data_seq) else _MISSING
            _check_node(
                item_node,
                child_data,
                parts + (index,),
                document_index,
                contracts,
                source_name,
                violations,
            )


def _run_stream(
    source: PathSource,
    *,
    contracts: Sequence[PathTypeContract],
    source_name: str | None,
    single_document: bool,
) -> ContractReport:
    loader = ContractSafeLoader(source)
    reports: list[DocumentReport] = []
    try:
        if single_document:
            root_node = loader.get_single_node()
            if root_node is not None:
                data = loader.construct_document(root_node)
                violations: list[ContractViolation] = []
                _check_node(root_node, data, (), 0, contracts, source_name, violations)
                reports.append(DocumentReport(0, data, violations))
        else:
            document_index = 0
            while loader.check_node():
                root_node = loader.get_node()
                data = loader.construct_document(root_node)
                doc_violations: list[ContractViolation] = []
                _check_node(
                    root_node,
                    data,
                    (),
                    document_index,
                    contracts,
                    source_name,
                    doc_violations,
                )
                reports.append(DocumentReport(document_index, data, doc_violations))
                document_index += 1
    finally:
        loader.dispose()
    return ContractReport(source=source_name, documents=reports, contracts=tuple(contracts))


def validate(
    source: PathSource,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
    source_name: str | None = None,
) -> ContractReport:
    """Parse every document in ``source`` with SafeLoader and check contracts.

    Never raises for contract mismatches: the returned :class:`ContractReport`
    carries the constructed objects and all :class:`ContractViolation` records.
    YAML syntax/tag errors still propagate as :class:`yaml.YAMLError`.
    """
    return _run_stream(
        source,
        contracts=contracts,
        source_name=source_name,
        single_document=False,
    )


validate_all = validate


def load(
    source: PathSource,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
    source_name: str | None = None,
) -> Any:
    """Single-document strict entry, mirroring :func:`yaml.safe_load`.

    Returns the constructed object when every contract holds; raises
    :class:`ContractTypeError` listing every violation otherwise.  A stream
    with more than one document raises ``yaml.composer.ComposerError``,
    exactly like ``yaml.safe_load``.
    """
    report = _run_stream(
        source,
        contracts=contracts,
        source_name=source_name,
        single_document=True,
    )
    violations = report.violations()
    if violations:
        raise ContractTypeError(violations, report, include_document=False)
    return report.documents[0].data if report.documents else None


def load_all(
    source: PathSource,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
    source_name: str | None = None,
) -> list[Any]:
    """Multi-document strict entry, mirroring :func:`yaml.safe_load_all`.

    Returns one constructed object per document when all contracts hold;
    otherwise raises :class:`ContractTypeError` aggregating violations across
    all documents (each tagged with its zero-based document index).
    """
    report = validate(source, contracts=contracts, source_name=source_name)
    violations = report.violations()
    if violations:
        raise ContractTypeError(violations, report)
    return report.data_list()


def _read_text(path: Any) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def validate_file(
    path: Any,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
) -> ContractReport:
    return validate(_read_text(path), contracts=contracts, source_name=str(path))


def load_file(
    path: Any,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
) -> Any:
    return load(_read_text(path), contracts=contracts, source_name=str(path))


def load_all_file(
    path: Any,
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
) -> list[Any]:
    return load_all(_read_text(path), contracts=contracts, source_name=str(path))


def check_paths(
    paths: Sequence[Any],
    *,
    contracts: Sequence[PathTypeContract] = DEFAULT_CONTRACTS,
) -> list[ContractReport]:
    """Validate a set of config files; each file may contain several documents."""
    return [validate_file(path, contracts=contracts) for path in paths]
