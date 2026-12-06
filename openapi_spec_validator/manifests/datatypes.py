"""Data types for pre-release deployment manifests."""

from dataclasses import dataclass
from dataclasses import field
from enum import Enum


class DeclarationLevel(str, Enum):
    """Where a server declaration appears in the document tree."""

    ROOT = "root"
    PATH = "path"
    OPERATION = "operation"


class CandidateStatus(str, Enum):
    """Whether a server template yields a fully known deployment address."""

    KNOWN = "known"
    UNENUMERABLE = "unenumerable"
    AMBIGUOUS = "ambiguous"


class ChangeStatus(str, Enum):
    """How a candidate changes between two releases of a service."""

    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    UNENUMERABLE = "unenumerable"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True)
class DeclarationLocation:
    """Pointer to a server declaration and the document that owns it."""

    level: DeclarationLevel
    json_pointer: str
    source_uri: str
    ref: str | None = None


@dataclass(frozen=True)
class ServerCandidate:
    """One server entry as resolved for a single operation."""

    template: str
    status: CandidateStatus
    location: DeclarationLocation
    addresses: tuple[str, ...] = ()
    missing_variables: tuple[str, ...] = ()
    ambiguity_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class OperationManifest:
    """Effective deployment information for one operation."""

    path: str
    method: str
    operation_id: str | None
    effective_level: DeclarationLevel
    candidates: tuple[ServerCandidate, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DeploymentManifest:
    """Per-operation deployment addresses of a single spec release."""

    base_uri: str
    operations: tuple[OperationManifest, ...] = field(default_factory=tuple)

    def operation_keys(self) -> tuple[tuple[str, str], ...]:
        return tuple((op.path, op.method) for op in self.operations)


@dataclass(frozen=True)
class CandidateChange:
    """Comparison of one candidate across two releases."""

    status: ChangeStatus
    template: str
    addresses: tuple[str, ...] = ()
    missing_variables: tuple[str, ...] = ()
    ambiguity_reasons: tuple[str, ...] = ()
    location: DeclarationLocation | None = None
    previous_location: DeclarationLocation | None = None


@dataclass(frozen=True)
class OperationDiff:
    """Deployment diff for one operation between two releases."""

    path: str
    method: str
    operation_id: str | None
    changes: tuple[CandidateChange, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class DeploymentDiff:
    """Result of comparing two deployment manifests."""

    added_operations: tuple[OperationManifest, ...] = field(
        default_factory=tuple
    )
    removed_operations: tuple[OperationManifest, ...] = field(
        default_factory=tuple
    )
    operation_diffs: tuple[OperationDiff, ...] = field(default_factory=tuple)
