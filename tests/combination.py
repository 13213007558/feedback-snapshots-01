"""
Combination-rule acceptance engine for multi-entry launch checks.

The public verifier in :mod:`service_identity` answers a single, flat
question: do a certificate's patterns satisfy one list of obligatory and
optional IDs?  An internal launch instead splits its entry identities into
*groups* that must each be backed by the same certificate, where:

* one group accepts *any* of a set of managed aliases,
* another group accepts only *one* concrete name, and
* a certificate identity (a SAN pattern) may be shared between groups only
  when every group involved explicitly opts into reuse.

A first-hit / greedy allocation gets such combinations wrong: it hands a
pattern that a strict group uniquely depends on to a permissive group first
and then reports the strict group as unsatisfiable.  The functions here run
an exhaustive, order-independent backtracking search over the *real*
:meth:`ServiceID.verify` results and localize the group and candidate that
cannot be satisfied.
"""

from __future__ import annotations

import enum
from collections.abc import Sequence

import attr
from service_identity.exceptions import VerificationError
from service_identity.hazmat import (
    CertificatePattern,
    ServiceID,
    verify_service_identity,
)


class GroupMode(enum.Enum):
    """
    How a group's candidate IDs may satisfy it.
    """

    #: Any one of the group's managed aliases is sufficient.
    ANY_ALIAS = "any_alias"
    #: Exactly the single declared name is accepted.
    EXACT_NAME = "exact_name"


class BlockReason(enum.Enum):
    """
    Why a candidate cannot be backed by a certificate identity.
    """

    #: The certificate carries no pattern of the candidate's ID type.
    TYPE_MISMATCH = "type_mismatch"
    #: A pattern of the right type exists but its value does not match.
    NO_MATCH = "no_match"
    #: A matching pattern is already held by a non-reusable group.
    OCCUPIED = "occupied"


@attr.s(frozen=True, slots=True)
class IdentityGroup:
    """
    A launch entry group that needs one backing certificate identity.
    """

    #: Human-readable name used to localize failures.
    name: str = attr.ib()
    #: Whether any alias or only the exact name is accepted.
    mode: GroupMode = attr.ib()
    #: Candidate service IDs, declared in the historical configuration.
    candidates: tuple[ServiceID, ...] = attr.ib(converter=tuple)
    #: Whether the group's identity may be shared with another group.
    allow_reuse: bool = attr.ib(default=False)

    def __attrs_post_init__(self) -> None:
        """
        Validate the historical configuration of the group.
        """
        if not self.candidates:
            msg = f"Group {self.name!r} declares no candidate identities."
            raise ValueError(msg)
        if self.mode is GroupMode.EXACT_NAME and len(self.candidates) != 1:
            msg = f"Exact-name group {self.name!r} must declare one name."
            raise ValueError(msg)


@attr.s(frozen=True, slots=True)
class PatternBlock:
    """
    A certificate pattern that fails to back a candidate, and why.
    """

    #: The rejected pattern; ``None`` when no pattern of the type exists.
    pattern: CertificatePattern | None = attr.ib()
    #: The classification of the rejection.
    reason: BlockReason = attr.ib()
    #: For an occupancy conflict, the group currently holding the pattern.
    occupied_by: IdentityGroup | None = attr.ib(default=None)


@attr.s(frozen=True, slots=True)
class CandidateVerdict:
    """
    The evaluation of one candidate ID against the certificate.
    """

    #: The evaluated service ID.
    service_id: ServiceID = attr.ib()
    #: Patterns that currently match and are free to take.
    matches: tuple[CertificatePattern, ...] = attr.ib()
    #: Patterns that cannot back this candidate, with their reason.
    blocks: tuple[PatternBlock, ...] = attr.ib()


@attr.s(frozen=True, slots=True)
class GroupAssignment:
    """
    One resolved mapping of a group to a certificate identity.
    """

    #: The satisfied group.
    group: IdentityGroup = attr.ib()
    #: The candidate ID that matched.
    service_id: ServiceID = attr.ib()
    #: The certificate pattern assigned to the group.
    pattern: CertificatePattern = attr.ib()
    #: Whether the pattern is shared with another group.
    reused: bool = attr.ib()


@attr.s(auto_exc=True, slots=True)
class UnsatisfiableConstraintsError(Exception):
    """
    Raised when no allocation can satisfy every group simultaneously.
    """

    #: The first group that could not be assigned in the canonical order.
    group: IdentityGroup = attr.ib()
    #: Per-candidate evidence explaining why the group is blocked.
    verdicts: tuple[CandidateVerdict, ...] = attr.ib()


def _can_use(
    group: IdentityGroup,
    index: int,
    holders: dict[int, list[IdentityGroup]],
) -> bool:
    """
    Reuse is legal only when the new group and every current holder opt in.
    """
    if index not in holders:
        return True

    return group.allow_reuse and all(
        holder.allow_reuse for holder in holders[index]
    )


def _evaluate(
    group: IdentityGroup,
    service_id: ServiceID,
    patterns: Sequence[CertificatePattern],
    holders: dict[int, list[IdentityGroup]],
) -> CandidateVerdict:
    """
    Produce order-independent evidence for one candidate against the cert.
    """
    pattern_class = service_id.pattern_class
    if not any(isinstance(pattern, pattern_class) for pattern in patterns):
        block = PatternBlock(None, BlockReason.TYPE_MISMATCH)
        return CandidateVerdict(service_id, (), (block,))

    matches: list[CertificatePattern] = []
    blocks: list[PatternBlock] = []
    for index, pattern in enumerate(patterns):
        if not isinstance(pattern, pattern_class):
            continue
        if not service_id.verify(pattern):
            blocks.append(PatternBlock(pattern, BlockReason.NO_MATCH))
        elif _can_use(group, index, holders):
            matches.append(pattern)
        else:
            blocks.append(
                PatternBlock(
                    pattern,
                    BlockReason.OCCUPIED,
                    occupied_by=holders[index][0],
                )
            )

    return CandidateVerdict(service_id, tuple(matches), tuple(blocks))


def solve_combination(
    groups: Sequence[IdentityGroup],
    cert_patterns: Sequence[CertificatePattern],
) -> list[GroupAssignment]:
    """
    Find a reusable-aware allocation for every group via backtracking.

    Groups, candidates and patterns are traversed in a canonical order so the
    result is independent of the order in which the historical configuration
    and the certificate list their entries.

    Raises :class:`UnsatisfiableConstraintsError` for the blocked group if no
    allocation exists.
    """
    ordered_groups = sorted(
        groups,
        key=lambda group: (
            group.mode is GroupMode.ANY_ALIAS,
            group.name,
        ),
    )
    ordered_patterns = sorted(cert_patterns, key=repr)
    pattern_index = {
        id(pattern): i for i, pattern in enumerate(ordered_patterns)
    }
    holders: dict[int, list[IdentityGroup]] = {}
    choices: dict[str, tuple[ServiceID, CertificatePattern]] = {}
    # Captured at the deepest group reached so occupancy evidence survives the
    # backtracking rollback.
    dead_end: tuple[IdentityGroup, tuple[CandidateVerdict, ...]] | None = None

    def assign(index: int) -> bool:
        nonlocal dead_end
        if index == len(ordered_groups):
            return True

        group = ordered_groups[index]
        verdicts = tuple(
            _evaluate(group, service_id, ordered_patterns, holders)
            for service_id in sorted(group.candidates, key=repr)
        )
        dead_end = (group, verdicts)
        for verdict in verdicts:
            for pattern in verdict.matches:
                key = pattern_index[id(pattern)]
                holders.setdefault(key, []).append(group)
                choices[group.name] = (verdict.service_id, pattern)
                if assign(index + 1):
                    return True
                holders[key].pop()
                if not holders[key]:
                    del holders[key]
                del choices[group.name]

        return False

    if not assign(0):
        blocked_group, blocked_verdicts = dead_end  # type: ignore[assignment]
        raise UnsatisfiableConstraintsError(blocked_group, blocked_verdicts)

    def is_reused(pattern: CertificatePattern) -> bool:
        return len(holders[pattern_index[id(pattern)]]) > 1

    return [
        GroupAssignment(
            group=group,
            service_id=choices[group.name][0],
            pattern=choices[group.name][1],
            reused=is_reused(choices[group.name][1]),
        )
        for group in ordered_groups
    ]


def greedy_first_hit(
    groups: Sequence[IdentityGroup],
    cert_patterns: Sequence[CertificatePattern],
) -> tuple[list[GroupAssignment], list[IdentityGroup]]:
    """
    Allocate on the first matching pattern per group, without backtracking.

    This mirrors a verifier that assigns each entry independently.  It returns
    the groups it could not place so tests can demonstrate how first-hit
    allocation misjudges a solvable combination.
    """
    holders: dict[int, list[IdentityGroup]] = {}
    assignments: list[GroupAssignment] = []
    failed: list[IdentityGroup] = []

    for group in groups:
        placed = False
        for service_id in group.candidates:
            for index, pattern in enumerate(cert_patterns):
                if service_id.verify(pattern) and _can_use(
                    group, index, holders
                ):
                    holders.setdefault(index, []).append(group)
                    assignments.append(
                        GroupAssignment(
                            group,
                            service_id,
                            pattern,
                            reused=len(holders[index]) > 1,
                        )
                    )
                    placed = True
                    break
            if placed:
                break
        if not placed:
            failed.append(group)

    return assignments, failed


def pools_are_independent(
    groups: Sequence[IdentityGroup],
    cert_patterns: Sequence[CertificatePattern],
) -> bool:
    """
    Return whether groups draw on pairwise disjoint certificate patterns.

    Only when no pattern is reachable from two groups can the combination be
    reduced to independent single-item verifications; otherwise contention and
    reuse require the backtracking solver.
    """
    seen: set[int] = set()
    for group in groups:
        pool = {
            index
            for service_id in group.candidates
            for index, pattern in enumerate(cert_patterns)
            if service_id.verify(pattern)
        }
        if seen & pool:
            return False
        seen |= pool

    return True


def verify_groups_independently(
    groups: Sequence[IdentityGroup],
    cert_patterns: Sequence[CertificatePattern],
) -> dict[str, bool]:
    """
    Verify each group through the existing single-item verifier.

    This is only sound for independent pools and raises ``ValueError`` as soon
    as two groups could contend for the same certificate identity.
    """
    if not pools_are_independent(groups, cert_patterns):
        msg = "Groups contend for a pattern; use solve_combination()."
        raise ValueError(msg)

    outcome: dict[str, bool] = {}
    for group in groups:
        for service_id in group.candidates:
            try:
                verify_service_identity(cert_patterns, [service_id], [])
            except VerificationError:
                continue
            outcome[group.name] = True
            break
        else:
            mismatch = service_id.error_on_mismatch(mismatched_id=service_id)
            raise VerificationError(errors=[mismatch])

    return outcome
