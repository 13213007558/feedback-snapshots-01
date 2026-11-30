# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.
"""Batch auditing of dependency markers against supplied target environments.

The functions in this module answer an auditing question that a single
:meth:`~packaging.markers.Marker.evaluate` call cannot answer on its own:
given a dependency manifest, the interpreter/platform data a publishing
platform collected for one or more target environments, and the extras and
dependency groups a business side selected, *which requirements would be
installed on each target, and why*?

Unlike :meth:`~packaging.markers.Marker.evaluate`, an audit never consults the
auditing machine: values are taken exclusively from the target environment
mappings supplied to the audit. A marker that references a key absent from
those mappings is reported as :data:`AuditDecision.INCONCLUSIVE` rather than
filled in from :func:`~packaging.markers.default_environment`. Every audit
captures an immutable :class:`AuditSnapshot` of its inputs at call time, so
later mutation of the caller's mappings and sets cannot change the stored
report, and reports can be serialized to JSON for a second, independent
review pass.

The single-requirement :meth:`~packaging.markers.Marker.evaluate` behavior is
unchanged; this module builds its own trace-producing, short-circuiting
evaluator on top of the marker tree's private data and the shared comparison
helpers in :mod:`packaging.markers`.
"""

from __future__ import annotations

__lazy_modules__ = {
    "json",
    "types",
    f"{__spec__.parent}._parser",
    f"{__spec__.parent}.markers",
    f"{__spec__.parent}.requirements",
    f"{__spec__.parent}.utils",
}

import json
from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from enum import Enum
from types import MappingProxyType
from typing import NamedTuple, cast

from ._parser import MarkerAtom, MarkerItem, MarkerList, Variable
from .markers import (
    UndefinedComparison,
    _eval_extra_set,
    _eval_op,
    _normalize,
    _pep440_python_full_version,
    _prepare_extra,
)
from .requirements import Requirement
from .utils import canonicalize_name

__all__ = [
    "AuditDecision",
    "AuditEntry",
    "AuditReport",
    "AuditSnapshot",
    "GroupTrace",
    "MarkerTrace",
    "TraceAtom",
    "audit_batch",
]


def __dir__() -> list[str]:
    return __all__


class AuditDecision(str, Enum):
    """Outcome of evaluating one requirement's marker on one target.

    .. versionadded:: 26.4
    """

    INCLUDED = "included"
    """The marker evaluated to true (or no marker is present); the
    requirement would be installed on this target."""

    EXCLUDED = "excluded"
    """Every condition needed to decide was available and the marker
    evaluated to false."""

    INCONCLUSIVE = "inconclusive"
    """The marker references environment information the target did not
    supply, so its truth cannot be established without guessing."""


# Three-valued logic used while walking a marker tree. ``None`` means the
# value is unknown because a needed environment key was missing.
_Trit = bool | None


class TraceAtom(NamedTuple):
    """The recorded evaluation of one marker comparison.

    :param expression: The serialized comparison, e.g.
        ``'sys_platform == "linux"'``.
    :param result: ``True``/``False`` for a decided comparison, or ``None``
        when a referenced environment key was missing.
    :param environment_key: The marker variable the comparison read, or
        ``None`` when evaluation failed before one could be identified.
    :param missing_key: The environment key that was not supplied, when
        :attr:`result` is ``None`` for that reason.
    :param error: The message of an :class:`~packaging.markers.UndefinedComparison`
        raised by the comparison, if any.
    :param evaluated: ``False`` when short-circuiting skipped this
        comparison, otherwise ``True``.

    .. versionadded:: 26.4
    """

    expression: str
    result: _Trit
    environment_key: str | None
    missing_key: str | None
    error: str | None
    evaluated: bool

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this atom."""
        return {
            "expression": self.expression,
            "result": self.result,
            "environment_key": self.environment_key,
            "missing_key": self.missing_key,
            "error": self.error,
            "evaluated": self.evaluated,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> TraceAtom:
        """Rebuild an atom from :meth:`to_dict` output."""
        result = data["result"]
        return cls(
            expression=cast("str", data["expression"]),
            result=cast("_Trit", result),
            environment_key=cast("str | None", data["environment_key"]),
            missing_key=cast("str | None", data["missing_key"]),
            error=cast("str | None", data["error"]),
            evaluated=cast("bool", data["evaluated"]),
        )


class GroupTrace(NamedTuple):
    """The trace of one ``or`` group inside a marker expression.

    A flat marker list is a disjunction ("or") of conjunction ("and")
    groups. A requirement whose marker holds on a target always names the
    group that made it hold, which lets a report distinguish "one of several
    groups matched" from a single plain comparison.

    :param atoms: The comparisons belonging to this group, including ones
        skipped by short-circuiting.
    :param result: The group's three-valued result.
    :param matched: Whether this is the group that made the whole marker
        evaluate to true.

    .. versionadded:: 26.4
    """

    atoms: tuple[TraceAtom, ...]
    result: _Trit
    matched: bool

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this group."""
        return {
            "atoms": [atom.to_dict() for atom in self.atoms],
            "result": self.result,
            "matched": self.matched,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> GroupTrace:
        """Rebuild a group trace from :meth:`to_dict` output."""
        atoms = tuple(
            TraceAtom.from_dict(cast("Mapping[str, object]", atom))
            for atom in cast("Sequence[object]", data["atoms"])
        )
        return cls(
            atoms=atoms,
            result=cast("_Trit", data["result"]),
            matched=cast("bool", data["matched"]),
        )


class MarkerTrace(NamedTuple):
    """A reviewable record of how one marker was decided.

    :param marker: The serialized marker expression, or ``None`` for a
        requirement without a marker.
    :param decision: The final three-valued result.
    :param groups: One :class:`GroupTrace` per ``or`` group. Empty for a
        marker-less requirement.
    :param missing_keys: Every environment key referenced but not supplied.

    .. versionadded:: 26.4
    """

    marker: str | None
    decision: _Trit
    groups: tuple[GroupTrace, ...]
    missing_keys: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this trace."""
        return {
            "marker": self.marker,
            "decision": self.decision,
            "groups": [group.to_dict() for group in self.groups],
            "missing_keys": list(self.missing_keys),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> MarkerTrace:
        """Rebuild a trace from :meth:`to_dict` output."""
        groups = tuple(
            GroupTrace.from_dict(cast("Mapping[str, object]", group))
            for group in cast("Sequence[object]", data["groups"])
        )
        return cls(
            marker=cast("str | None", data["marker"]),
            decision=cast("_Trit", data["decision"]),
            groups=groups,
            missing_keys=tuple(cast("Sequence[str]", data["missing_keys"])),
        )


class AuditSnapshot:
    """Immutable copy of every input an audit was decided from.

    The snapshot is taken inside :func:`audit_batch` before any marker is
    evaluated. Mappings are copied into plain dicts and exposed through
    read-only proxies; set-valued inputs are canonicalized and frozen.
    Reports keep referencing their snapshot, so a second review reads the
    exact data the first audit used even if the caller later mutates the
    original objects.

    :param targets: The target environments keyed by target name.
    :param extras: The selected extras (canonicalized, frozen).
    :param dependency_groups: The selected dependency group names
        (canonicalized, frozen).
    :param group_sources: The requirement strings of each selected group,
        keyed by canonicalized group name.

    .. versionadded:: 26.4
    """

    __slots__ = (
        "_targets",
        "_extras",
        "_dependency_groups",
        "_group_sources",
    )

    def __init__(
        self,
        targets: Mapping[str, Mapping[str, str | AbstractSet[str]]],
        extras: AbstractSet[str],
        dependency_groups: AbstractSet[str],
        group_sources: Mapping[str, Sequence[str]],
    ) -> None:
        copied_targets: dict[str, Mapping[str, str | AbstractSet[str]]] = {}
        for name, environment in targets.items():
            copied_targets[name] = MappingProxyType(dict(environment))
        self._targets: Mapping[str, Mapping[str, str | AbstractSet[str]]] = (
            MappingProxyType(copied_targets)
        )
        self._extras: frozenset[str] = frozenset(extras)
        self._dependency_groups: frozenset[str] = frozenset(dependency_groups)
        copied_sources: dict[str, tuple[str, ...]] = {}
        for group, requirements in group_sources.items():
            copied_sources[canonicalize_name(group)] = tuple(requirements)
        self._group_sources: Mapping[str, tuple[str, ...]] = MappingProxyType(
            copied_sources
        )

    @property
    def targets(self) -> Mapping[str, Mapping[str, str | AbstractSet[str]]]:
        """The captured target environments, by target name."""
        return self._targets

    @property
    def extras(self) -> frozenset[str]:
        """The captured, canonicalized selected extras."""
        return self._extras

    @property
    def dependency_groups(self) -> frozenset[str]:
        """The captured, canonicalized selected dependency group names."""
        return self._dependency_groups

    @property
    def group_sources(self) -> Mapping[str, tuple[str, ...]]:
        """The captured requirement strings of each selected group."""
        return self._group_sources

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this snapshot."""
        return {
            "targets": {
                name: {key: _set_to_list(value) for key, value in env.items()}
                for name, env in self._targets.items()
            },
            "extras": sorted(self._extras),
            "dependency_groups": sorted(self._dependency_groups),
            "group_sources": {
                group: list(requirements)
                for group, requirements in self._group_sources.items()
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> AuditSnapshot:
        """Rebuild a snapshot from :meth:`to_dict` output."""
        raw_targets = cast("Mapping[str, Mapping[str, object]]", data["targets"])
        targets: dict[str, dict[str, str | AbstractSet[str]]] = {}
        for name, environment in raw_targets.items():
            targets[name] = {
                key: _list_to_set(value) for key, value in environment.items()
            }
        group_sources = {
            group: tuple(requirements)
            for group, requirements in cast(
                "Mapping[str, Sequence[str]]", data["group_sources"]
            ).items()
        }
        return cls(
            targets=targets,
            extras=frozenset(cast("Sequence[str]", data["extras"])),
            dependency_groups=frozenset(
                cast("Sequence[str]", data["dependency_groups"])
            ),
            group_sources=group_sources,
        )


class AuditEntry(NamedTuple):
    """The audit verdict for one requirement on one target.

    :param target: The target environment name.
    :param requirement: The requirement string as captured by the snapshot.
    :param groups: The selected dependency groups that list this
        requirement, by canonicalized name. Empty for extras-only input.
    :param effective_environment: The exact mapping the marker was evaluated
        against: the target's supplied values plus the selected
        ``extra``/``extras``/``dependency_groups``. No host values appear.
    :param decision: Whether the requirement is included, excluded, or
        cannot be decided on this target.
    :param reason: A short, stable explanation of :attr:`decision`.
    :param trace: The per-comparison evaluation record.

    .. versionadded:: 26.4
    """

    target: str
    requirement: str
    groups: tuple[str, ...]
    effective_environment: Mapping[str, str | AbstractSet[str]]
    decision: AuditDecision
    reason: str
    trace: MarkerTrace

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this entry."""
        return {
            "target": self.target,
            "requirement": self.requirement,
            "groups": list(self.groups),
            "effective_environment": {
                key: _set_to_list(value)
                for key, value in self.effective_environment.items()
            },
            "decision": self.decision.value,
            "reason": self.reason,
            "trace": self.trace.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> AuditEntry:
        """Rebuild an entry from :meth:`to_dict` output."""
        effective_environment = {
            key: _list_to_set(value)
            for key, value in cast(
                "Mapping[str, object]", data["effective_environment"]
            ).items()
        }
        return cls(
            target=cast("str", data["target"]),
            requirement=cast("str", data["requirement"]),
            groups=tuple(cast("Sequence[str]", data["groups"])),
            effective_environment=MappingProxyType(effective_environment),
            decision=AuditDecision(cast("str", data["decision"])),
            reason=cast("str", data["reason"]),
            trace=MarkerTrace.from_dict(cast("Mapping[str, object]", data["trace"])),
        )


class AuditReport:
    """A reviewable batch-audit result, decoupled from the caller's data.

    Reports are plain data and survive JSON round-tripping via
    :meth:`to_json`/:meth:`from_json`, which lets a second reviewer reload a
    stored report without access to the original mappings.

    :param snapshot: The immutable inputs the audit was decided from.
    :param entries: One verdict per (target, requirement) pair, in audit
        order.

    .. versionadded:: 26.4
    """

    __slots__ = ("snapshot", "entries")

    def __init__(self, snapshot: AuditSnapshot, entries: Sequence[AuditEntry]) -> None:
        self.snapshot: AuditSnapshot = snapshot
        self.entries: tuple[AuditEntry, ...] = tuple(entries)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation of this report."""
        return {
            "schema_version": 1,
            "snapshot": self.snapshot.to_dict(),
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> AuditReport:
        """Rebuild a report from :meth:`to_dict` output."""
        version = data["schema_version"]
        if version != 1:
            raise ValueError(f"Unsupported audit report schema version: {version!r}")
        snapshot = AuditSnapshot.from_dict(
            cast("Mapping[str, object]", data["snapshot"])
        )
        entries = tuple(
            AuditEntry.from_dict(cast("Mapping[str, object]", entry))
            for entry in cast("Sequence[object]", data["entries"])
        )
        return cls(snapshot=snapshot, entries=entries)

    def to_json(self) -> str:
        """Serialize this report to a JSON string."""
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)

    @classmethod
    def from_json(cls, payload: str) -> AuditReport:
        """Rebuild a report from a :meth:`to_json` string."""
        return cls.from_dict(cast("Mapping[str, object]", json.loads(payload)))

    def entries_for(self, target: str) -> tuple[AuditEntry, ...]:
        """Return all entries recorded for one target name."""
        return tuple(entry for entry in self.entries if entry.target == target)


def audit_batch(
    targets: Mapping[str, Mapping[str, str | AbstractSet[str]]],
    *,
    extras: AbstractSet[str] | Sequence[str] = frozenset(),
    dependency_groups: AbstractSet[str] | Sequence[str] = frozenset(),
    group_sources: Mapping[str, Sequence[str]] | None = None,
    requirements: Sequence[str] | None = None,
) -> AuditReport:
    """Audit a batch of requirements against several target environments.

    The publishing platform supplies ``targets``: a mapping of target names
    to the interpreter/platform information collected for each target. The
    business side separately supplies the selected ``extras`` and
    ``dependency_groups``; the requirements of those groups come from
    ``group_sources`` (the contents of a ``[dependency-groups]`` table).
    Additional requirements can be passed directly via ``requirements`` and
    are audited alongside the group contents without belonging to a group.

    An immutable :class:`AuditSnapshot` of every input is taken before
    evaluation, and nothing is read from the auditing machine's own
    environment. A marker referencing a key a target did not supply yields
    :data:`AuditDecision.INCONCLUSIVE` with the missing key recorded, rather
    than raising or silently using a host default. Markers are evaluated
    with short-circuiting ``and``/``or`` semantics; skipped comparisons are
    recorded as such in the trace.

    :param targets: Target name to the environment mapping the platform
        collected for it. Only the keys present are available to markers.
    :param extras: The selected extra names; canonicalized before use.
    :param dependency_groups: The selected dependency group names;
        canonicalized before use.
    :param group_sources: Mapping of group name to requirement strings, as
        in a ``[dependency-groups]`` table. Every selected group must be
        present here.
    :param requirements: Extra requirement strings audited without group
        membership.
    :raises TypeError: If an input has an unexpected type.
    :raises LookupError: If a selected dependency group is absent from
        ``group_sources``.
    :raises InvalidRequirement: If a requirement string cannot be parsed.
    :returns: A report holding the snapshot and one entry per
        (target, requirement) pair.

    .. versionadded:: 26.4
    """
    selected_extras = _freeze_names(extras, what="extras")
    selected_groups = _freeze_names(dependency_groups, what="dependency_groups")

    if group_sources is None:
        group_sources = {}
    elif not isinstance(group_sources, Mapping):
        raise TypeError("group_sources must be a mapping of group names to sequences")

    sources: dict[str, tuple[str, ...]] = {}
    for group_name, group_requirements in group_sources.items():
        if not isinstance(group_name, str):
            raise TypeError("dependency group names must be strings")
        if isinstance(group_requirements, str) or not isinstance(
            group_requirements, Sequence
        ):
            raise TypeError(
                f"dependency group {group_name!r} must be a sequence of strings"
            )
        sources[canonicalize_name(group_name)] = tuple(group_requirements)

    missing = selected_groups.difference(sources)
    if missing:
        raise LookupError(
            "Selected dependency group(s) absent from group_sources: "
            + ", ".join(sorted(missing))
        )

    direct_requirements: tuple[str, ...] = ()
    if requirements is not None:
        if isinstance(requirements, str) or not isinstance(requirements, Sequence):
            raise TypeError("requirements must be a sequence of strings")
        direct_requirements = tuple(requirements)

    # Snapshot before parsing/evaluating: from here on the audit only reads
    # its own frozen copies, never the caller's mutable objects.
    snapshot = AuditSnapshot(
        targets=targets,
        extras=selected_extras,
        dependency_groups=selected_groups,
        group_sources={group: sources[group] for group in selected_groups},
    )

    candidates = _collect_candidates(snapshot, direct_requirements)
    # Parse once per requirement; the same parsed object is traced for every
    # target, so a malformed requirement fails the batch before any snapshot is
    # stored against an entry.
    parsed_candidates = tuple(
        (requirement_string, memberships, Requirement(requirement_string))
        for requirement_string, memberships in candidates
    )

    entries: list[AuditEntry] = []
    for target_name, target_environment in snapshot.targets.items():
        effective_environment = _build_effective_environment(
            target_environment, snapshot
        )
        for requirement_string, memberships, requirement in parsed_candidates:
            trace = _trace_marker(requirement, effective_environment)
            decision, reason = _decide(trace)
            entries.append(
                AuditEntry(
                    target=target_name,
                    requirement=requirement_string,
                    groups=memberships,
                    effective_environment=MappingProxyType(dict(effective_environment)),
                    decision=decision,
                    reason=reason,
                    trace=trace,
                )
            )

    return AuditReport(snapshot=snapshot, entries=entries)


def _freeze_names(
    value: AbstractSet[str] | Sequence[str], *, what: str
) -> frozenset[str]:
    if isinstance(value, str):
        raise TypeError(f"{what} must be a set or sequence of strings, not a string")
    if not isinstance(value, (AbstractSet, Sequence)):
        raise TypeError(f"{what} must be a set or sequence of strings")
    names = list(value)
    if not all(isinstance(name, str) for name in names):
        raise TypeError(f"{what} must contain only strings")
    return frozenset(canonicalize_name(name) for name in names)


def _collect_candidates(
    snapshot: AuditSnapshot, direct_requirements: Sequence[str]
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Return ordered (requirement string, containing groups) pairs.

    Requirements shared by overlapping groups are audited once but keep the
    full list of groups that selected them.
    """
    seen: dict[str, list[str]] = {}
    order: list[str] = []
    for group in sorted(snapshot.dependency_groups):
        for requirement_string in snapshot.group_sources[group]:
            if requirement_string not in seen:
                seen[requirement_string] = []
                order.append(requirement_string)
            seen[requirement_string].append(group)
    for requirement_string in direct_requirements:
        if requirement_string not in seen:
            seen[requirement_string] = []
            order.append(requirement_string)
    return tuple(
        (requirement_string, tuple(seen[requirement_string]))
        for requirement_string in order
    )


def _build_effective_environment(
    target_environment: Mapping[str, str | AbstractSet[str]], snapshot: AuditSnapshot
) -> dict[str, str | AbstractSet[str]]:
    """Combine a target's supplied values with the selected extras/groups.

    Only keys the target supplied are present; no host defaults are merged.
    """
    environment: dict[str, str | AbstractSet[str]] = dict(target_environment)
    environment["extra"] = _prepare_extra(set(snapshot.extras))
    environment["extras"] = snapshot.extras
    environment["dependency_groups"] = snapshot.dependency_groups
    if "python_full_version" in environment:
        environment["python_full_version"] = _pep440_python_full_version(
            cast("str", environment["python_full_version"])
        )
    return environment


def _trace_marker(
    requirement: Requirement,
    environment: Mapping[str, str | AbstractSet[str]],
) -> MarkerTrace:
    if requirement.marker is None:
        return MarkerTrace(
            marker=None,
            decision=True,
            groups=(),
            missing_keys=(),
        )
    marker = requirement.marker
    groups: list[GroupTrace] = []
    missing: list[str] = []
    for or_group in _split_or_groups(marker._markers):
        atoms, result = _evaluate_and_group(or_group, environment, missing)
        groups.append(GroupTrace(atoms=atoms, result=result, matched=False))

    decision = any(group.result is True for group in groups)
    if not decision and any(group.result is None for group in groups):
        final: _Trit = None
    else:
        final = decision
    if decision:
        for index, group in enumerate(groups):
            if group.result is True:
                groups[index] = GroupTrace(
                    atoms=group.atoms, result=group.result, matched=True
                )
                break
    return MarkerTrace(
        marker=str(marker),
        decision=final,
        groups=tuple(groups),
        missing_keys=tuple(dict.fromkeys(missing)),
    )


def _split_or_groups(markers: MarkerList) -> list[MarkerList]:
    """Split a flat marker list on its top-level ``or`` operators."""
    groups: list[MarkerList] = [[]]
    for item in markers:
        if item == "or":
            groups.append([])
        else:
            groups[-1].append(cast("MarkerAtom", item))
    return groups


def _evaluate_and_group(
    markers: MarkerList,
    environment: Mapping[str, str | AbstractSet[str]],
    missing: list[str],
) -> tuple[tuple[TraceAtom, ...], _Trit]:
    """Evaluate one conjunction group with ``and`` short-circuiting."""
    atoms: list[TraceAtom] = []
    saw_unknown = False
    decided_false = False
    for item in markers:
        if isinstance(item, str):
            continue
        if isinstance(item, list):
            nested_atoms, nested_result = _evaluate_nested(item, environment, missing)
            atoms.extend(nested_atoms)
            trit = nested_result
        else:
            atom, trit = _evaluate_atom(item, environment)
            atoms.append(atom)
            if atom.missing_key is not None and atom.missing_key not in missing:
                missing.append(atom.missing_key)
        if trit is False:
            decided_false = True
            _append_skipped(markers, item, atoms)
            break
        if trit is None:
            saw_unknown = True
    if decided_false:
        result: _Trit = False
    elif saw_unknown:
        result = None
    else:
        result = True
    return tuple(atoms), result


def _append_skipped(
    markers: MarkerList,
    current: MarkerAtom,
    atoms: list[TraceAtom],
) -> None:
    """Record not-evaluated comparisons after an ``and`` short-circuit."""
    pending = markers[markers.index(current) + 1 :]
    for item in pending:
        if isinstance(item, list):
            atoms.extend(
                _skipped_atom(tuple_atom) for tuple_atom in _iter_tuple_atoms(item)
            )
        elif isinstance(item, tuple):
            atoms.append(_skipped_atom(item))


def _iter_tuple_atoms(markers: MarkerList) -> list[MarkerItem]:
    atoms: list[MarkerItem] = []
    for item in markers:
        if isinstance(item, list):
            atoms.extend(_iter_tuple_atoms(item))
        elif isinstance(item, tuple):
            atoms.append(item)
    return atoms


def _evaluate_nested(
    markers: MarkerList,
    environment: Mapping[str, str | AbstractSet[str]],
    missing: list[str],
) -> tuple[list[TraceAtom], _Trit]:
    """Evaluate a parenthesized sub-expression with full short-circuiting."""
    sub_groups = _split_or_groups(markers)
    atoms: list[TraceAtom] = []
    decided_true = False
    saw_unknown = False
    for sub_group in sub_groups:
        if decided_true:
            atoms.extend(
                _skipped_atom(tuple_atom) for tuple_atom in _iter_tuple_atoms(sub_group)
            )
            continue
        _group_atoms, result = _evaluate_and_group(sub_group, environment, missing)
        atoms.extend(_group_atoms)
        if result is True:
            decided_true = True
        elif result is None:
            saw_unknown = True
    if decided_true:
        final: _Trit = True
    elif saw_unknown:
        final = None
    else:
        final = False
    return atoms, final


def _skipped_atom(atom: MarkerItem) -> TraceAtom:
    lhs, op, rhs = atom
    return TraceAtom(
        expression=f"{lhs.serialize()} {op.serialize()} {rhs.serialize()}",
        result=None,
        environment_key=None,
        missing_key=None,
        error=None,
        evaluated=False,
    )


def _evaluate_atom(
    atom: MarkerItem,
    environment: Mapping[str, str | AbstractSet[str]],
) -> tuple[TraceAtom, _Trit]:
    """Evaluate one comparison, turning missing keys into an unknown trit."""
    lhs, op, rhs = atom
    expression = f"{lhs.serialize()} {op.serialize()} {rhs.serialize()}"

    environment_key = lhs.value if isinstance(lhs, Variable) else rhs.value

    try:
        looked_up = environment[environment_key]
    except KeyError:
        return (
            TraceAtom(
                expression=expression,
                result=None,
                environment_key=environment_key,
                missing_key=environment_key,
                error=None,
                evaluated=True,
            ),
            None,
        )

    try:
        result = _compare(atom, looked_up, environment, environment_key)
    except UndefinedComparison as exc:
        return (
            TraceAtom(
                expression=expression,
                result=None,
                environment_key=environment_key,
                missing_key=None,
                error=str(exc),
                evaluated=True,
            ),
            None,
        )
    return (
        TraceAtom(
            expression=expression,
            result=result,
            environment_key=environment_key,
            missing_key=None,
            error=None,
            evaluated=True,
        ),
        result,
    )


def _compare(
    atom: MarkerItem,
    looked_up: str | AbstractSet[str],
    environment: Mapping[str, str | AbstractSet[str]],
    environment_key: str,
) -> bool:
    """Evaluate one comparison using the same semantics as marker evaluation.

    Mirrors the per-comparison branch of
    :func:`packaging.markers._evaluate_markers` so an audit never disagrees
    with a single :meth:`~packaging.markers.Marker.evaluate` call over the
    same effective environment.
    """
    lhs, op, rhs = atom

    rhs_value: str | AbstractSet[str]
    if isinstance(lhs, Variable):
        lhs_value = looked_up
        rhs_value = rhs.value
    else:
        lhs_value = lhs.value
        rhs_value = environment[environment_key]
        if environment_key == "extra" and isinstance(rhs_value, AbstractSet):
            return _eval_extra_set(rhs_value, op, lhs.value)

    # Checks for ``extra`` stay off the common string path.
    if not isinstance(lhs_value, str):
        if environment_key == "extra":
            if isinstance(lhs_value, AbstractSet):
                return _eval_extra_set(lhs_value, op, rhs.value)
            raise UndefinedComparison(
                f"Marker 'extra' must be a string, not {lhs_value!r}."
            )
        raise UndefinedComparison(
            f"Set-valued marker {environment_key!r} can only be used "
            f'with the membership form (e.g. "<name>" in '
            f"{environment_key}); it cannot appear on the left-hand "
            f"side of {op.serialize()!r}."
        )
    lhs_value, rhs_value = _normalize(lhs_value, rhs_value, key=environment_key)
    return _eval_op(lhs_value, op, rhs_value, key=environment_key)


def _decide(trace: MarkerTrace) -> tuple[AuditDecision, str]:
    if trace.marker is None:
        return AuditDecision.INCLUDED, "requirement has no marker"
    if trace.decision is True:
        matched = [index for index, group in enumerate(trace.groups) if group.matched]
        if len(trace.groups) > 1:
            names = ", ".join(str(index + 1) for index in matched)
            return (
                AuditDecision.INCLUDED,
                f"marker matched via or-group(s): {names}",
            )
        return AuditDecision.INCLUDED, "marker evaluated to true"
    if trace.decision is None:
        keys = ", ".join(trace.missing_keys)
        if keys:
            return (
                AuditDecision.INCONCLUSIVE,
                f"missing environment information for key(s): {keys}",
            )
        return (
            AuditDecision.INCONCLUSIVE,
            "marker could not be decided (undefined comparison)",
        )
    return AuditDecision.EXCLUDED, "marker evaluated to false"


def _set_to_list(value: str | AbstractSet[str]) -> str | list[str]:
    if isinstance(value, AbstractSet):
        return sorted(value)
    return value


def _list_to_set(value: object) -> str | AbstractSet[str]:
    if isinstance(value, list):
        return frozenset(cast("list[str]", value))
    return cast("str", value)
