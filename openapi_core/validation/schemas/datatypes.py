from dataclasses import dataclass
from dataclasses import field
from enum import Enum
from types import MappingProxyType
from typing import Any
from typing import Callable
from typing import Dict
from typing import Mapping
from typing import Optional

from jsonschema_path import SchemaPath

FormatValidator = Callable[[Any], bool]

FormatValidatorsDict = Dict[str, FormatValidator]


class SchemaBranchStatus(str, Enum):
    """Outcome of selecting a schema branch for composed schemas.

    The values are stable strings so applications can branch on them
    without importing the enum, e.g. ``result.branch.status == "ambiguous"``.
    """

    SELECTED = "selected"
    NO_MATCH = "no_match"
    AMBIGUOUS = "ambiguous"
    CONVERSION_FAILED = "conversion_failed"

    # Readable aliases for the same values (members compare by value).
    OK = "selected"
    NO_BRANCH = "no_match"
    MULTIPLE_MATCHES = "ambiguous"
    FAILED = "conversion_failed"


def _branch_raw_value(schema: SchemaPath) -> Any:
    """Return the branch node exactly as written in the document.

    ``SchemaPath.read_value()`` resolves ``$ref``; for branch identity
    we need the unresolved node so a reference branch remains visible
    as a reference instead of collapsing into its target.
    """
    if not schema.parts:
        return schema.read_value()
    try:
        raw = schema.parent.read_value()
    except (KeyError, IndexError, TypeError):
        return schema.read_value()
    key = schema.parts[-1]
    try:
        return raw[key]
    except (KeyError, IndexError, TypeError):
        return schema.read_value()


def get_schema_branch(schema: SchemaPath) -> "SchemaBranch":
    """Describe a composed-schema branch without losing its reference form."""
    raw = _branch_raw_value(schema)
    ref = raw.get("$ref") if isinstance(raw, dict) else None
    resolved = schema.read_value()
    x_model = (schema / "x-model").read_str(None)
    x_model_path = (schema / "x-model-path").read_str(None)
    return SchemaBranch(
        schema=schema,
        ref=ref,
        schema_value=resolved,
        x_model=x_model,
        x_model_path=x_model_path,
    )


@dataclass(frozen=True, slots=True)
class SchemaBranch:
    """A single ``oneOf`` / ``anyOf`` / ``allOf`` branch.

    Attributes:
        schema: Navigation path to the branch as written in the document.
        ref: ``$ref`` string when the branch is a reference, else ``None``.
        schema_value: The resolved branch schema.
        x_model: The branch's ``x-model`` name, if any.
        x_model_path: The branch's ``x-model-path``, if any.
    """

    schema: SchemaPath
    ref: Optional[str] = None
    schema_value: Any = None
    x_model: Optional[str] = None
    x_model_path: Optional[str] = None
    matched: bool = False

    @property
    def is_reference(self) -> bool:
        return self.ref is not None

    @property
    def is_inline(self) -> bool:
        return self.ref is None

    @property
    def path(self) -> tuple[Any, ...]:
        return tuple(self.schema.parts)

    @property
    def name(self) -> Any:
        return self.schema.parts[-1]

    @property
    def model_name(self) -> Optional[str]:
        if self.x_model_path is not None:
            return self.x_model_path
        return self.x_model

    def details(self) -> Dict[str, Any]:
        return {
            "path": list(self.path),
            "ref": self.ref,
            "is_reference": self.is_reference,
            "x_model": self.x_model,
            "x_model_path": self.x_model_path,
            "matched": self.matched,
        }


@dataclass(frozen=True, slots=True)
class SchemaBranchSelection:
    """The result of choosing a branch inside a composed schema.

    Besides the status, callers can inspect:

    * ``selected`` -- the branch actually used (for ``selected`` and
      ``conversion_failed`` outcomes),
    * ``candidates`` -- all branches that matched when several did,
    * ``branches`` -- every branch that was considered,
    * ``object`` -- the business object produced from that branch,
    * ``converter`` -- the format conversion callable that was invoked,
    * ``error`` / ``error_path`` -- the original conversion failure and
      its position relative to the composed schema.
    """

    status: SchemaBranchStatus
    schema: SchemaPath
    keyword: str = "oneOf"
    branches: tuple[SchemaBranch, ...] = ()
    candidates: tuple[SchemaBranch, ...] = ()
    selected: Optional[SchemaBranch] = None
    object: Any = field(default=None, compare=False)
    converter: Optional[Callable[..., Any]] = None
    error: Optional[BaseException] = None
    error_path: tuple[Any, ...] = ()
    value: Any = None

    @property
    def is_selected(self) -> bool:
        return self.status == SchemaBranchStatus.SELECTED

    @property
    def is_no_match(self) -> bool:
        return self.status == SchemaBranchStatus.NO_MATCH

    @property
    def is_no_branch(self) -> bool:
        return self.status == SchemaBranchStatus.NO_MATCH

    @property
    def is_ambiguous(self) -> bool:
        return self.status == SchemaBranchStatus.AMBIGUOUS

    @property
    def is_multiple_matches(self) -> bool:
        return self.status == SchemaBranchStatus.AMBIGUOUS

    @property
    def is_conversion_failed(self) -> bool:
        return self.status == SchemaBranchStatus.CONVERSION_FAILED

    @property
    def is_conversion_error(self) -> bool:
        return self.status == SchemaBranchStatus.CONVERSION_FAILED

    @property
    def multiple_matches(self) -> bool:
        """True when more than one branch validated, whatever the status."""
        return len(self.candidates) > 1

    @property
    def status_name(self) -> str:
        return self.status.value

    @property
    def selected_schema(self) -> Optional[SchemaPath]:
        return self.selected.schema if self.selected is not None else None

    @property
    def candidate_schemas(self) -> tuple[SchemaPath, ...]:
        return tuple(candidate.schema for candidate in self.candidates)

    @property
    def error_type(self) -> Optional[str]:
        if self.error is None:
            return None
        return type(self.error).__name__

    # Common aliases keep the result convenient to consume.
    @property
    def branch(self) -> Optional[SchemaBranch]:
        return self.selected

    @property
    def selected_branch(self) -> Optional[SchemaBranch]:
        return self.selected

    @property
    def matched_branches(self) -> tuple[SchemaBranch, ...]:
        return self.candidates

    @property
    def candidate_branches(self) -> tuple[SchemaBranch, ...]:
        return self.candidates

    @property
    def downstream_object(self) -> Any:
        return self.object

    def with_object(self, value: Any) -> "SchemaBranchSelection":
        from dataclasses import replace

        return replace(self, object=value)

    def with_conversion_error(
        self,
        error: BaseException,
        converter: Optional[Callable[..., Any]] = None,
        error_path: tuple[Any, ...] = (),
    ) -> "SchemaBranchSelection":
        from dataclasses import replace

        return replace(
            self,
            status=SchemaBranchStatus.CONVERSION_FAILED,
            error=error,
            converter=converter,
            error_path=error_path,
        )

    def details(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "keyword": self.keyword,
            "schema": str(self.schema),
            "selected": (
                self.selected.details() if self.selected is not None else None
            ),
            "candidates": [
                candidate.details() for candidate in self.candidates
            ],
            "branches": [branch.details() for branch in self.branches],
            "error_type": (
                type(self.error).__name__ if self.error is not None else None
            ),
            "error_path": list(self.error_path),
            "object_type": (
                type(self.object).__name__ if self.object is not None else None
            ),
        }


# Shared, read-only "empty container" singletons used as the default
# values for ValidationState collection fields. Because ValidationState
# is frozen these are safe to share across instances -- there is no
# code path that mutates the fields after construction. Using a single
# empty mapping/tuple instead of allocating a fresh dict/() for every
# leaf state cuts the per-instance allocation count from ~5 to 1.
_EMPTY_STATES: Mapping[str, "ValidationState"] = MappingProxyType({})
_EMPTY_STATE_TUPLE: tuple["ValidationState", ...] = ()


@dataclass(frozen=True, slots=True)
class ValidationState:
    """The result of validating ``value`` against ``schema``.

    Carries forward two pieces of information that the unmarshaller
    would otherwise have to recompute:

    1. The fact that ``value`` was validated -- so child unmarshallers
       can skip re-running ``validate()`` against the same value.
    2. Which composed schemas matched (``one_of_state``,
       ``any_of_states``, ``all_of_states``) -- so the unmarshaller
       doesn't have to re-resolve ``oneOf`` / ``anyOf`` / ``allOf``
       branch selection at unmarshal time.

    State is only built for sub-trees that actually carry one of these
    two pieces of information. Sub-trees with no composition anywhere
    don't get a populated state; the unmarshaller takes a fast bare-
    state path for them. See ``SchemaValidator._schema_needs_state``.
    """

    schema: SchemaPath
    value: Any
    primitive_type: Optional[str] = None
    property_states: Mapping[str, "ValidationState"] = field(
        default_factory=lambda: _EMPTY_STATES,
    )
    additional_property_states: Mapping[str, "ValidationState"] = field(
        default_factory=lambda: _EMPTY_STATES,
    )
    item_states: tuple["ValidationState", ...] = _EMPTY_STATE_TUPLE
    one_of_state: Optional["ValidationState"] = None
    any_of_states: tuple["ValidationState", ...] = _EMPTY_STATE_TUPLE
    all_of_states: tuple["ValidationState", ...] = _EMPTY_STATE_TUPLE


__all__ = [
    "FormatValidator",
    "FormatValidatorsDict",
    "SchemaBranch",
    "SchemaBranchSelection",
    "SchemaBranchStatus",
    "ValidationState",
    "get_schema_branch",
]
