# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

"""Release-gating rules for maintenance lines.

A release team maintains one or more *maintenance lines* (for example a
``1.x`` and a ``2.x`` line). Each line admits candidates only above a patch
*baseline*. The baseline is expressed as a :class:`~packaging.specifiers.SpecifierSet`
so the existing :pep:`440` machinery decides whether a candidate is in range.

Two lines may share a single :class:`ReleasePolicy`; the policy itself holds no
line-specific state. Per-line *temporary approvals* can admit an otherwise
rejected candidate, but only for:

* an explicit version range (:class:`~packaging.specifiers.SpecifierSet`),
* a bounded time window, and
* the single maintenance line the approval was granted to.

Approvals never replace the ordinary candidate filtering: a candidate still has
to parse as a :pep:`440` version, still has to be the kind of build the policy
admits (prerelease / public / local), and still has to sit above the baseline.
An approval can only relax the *baseline* bound, never the release-kind rules.

An :class:`EmergencyRevocation` takes effect immediately for every later
evaluation, regardless of any approval window.

Every :meth:`ReleasePolicy.evaluate` call returns a :class:`ReleaseDecision`
that captures the exact inputs used. :meth:`ReleaseRecord.freeze` persists those
inputs so an auditor can replay the decision later, even after the live policy,
baseline, or approval set has changed.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable

from ._structures import dict_state_pickle_compat
from .specifiers import SpecifierSet
from .version import Version

__all__ = [
    "CandidateKind",
    "EmergencyRevocation",
    "ReleaseCandidate",
    "ReleaseDecision",
    "ReleasePolicy",
    "ReleaseRecord",
    "TemporaryApproval",
    "classify",
]


class CandidateKind:
    """The :pep:`440` release kind of a candidate.

    A version is classified into exactly one kind, checked in order:

    * :attr:`PRERELEASE` -- carries a prerelease (``a``/``b``/``rc``) or
      development (``dev``) segment;
    * :attr:`LOCAL` -- a public version carrying a ``+local`` suffix;
    * :attr:`PUBLIC` -- everything else (a plain public release).
    """

    PRERELEASE = "prerelease"
    LOCAL = "local"
    PUBLIC = "public"

    ALL = frozenset({PRERELEASE, LOCAL, PUBLIC})


def classify(version: Version) -> str:
    """Return the :pep:`440` release kind of ``version``.

    >>> classify(Version("1.2.3"))
    'public'
    >>> classify(Version("1.2.3+local.1"))
    'local'
    >>> classify(Version("1.2.3rc1"))
    'prerelease'
    """
    if version.is_prerelease or version.is_devrelease:
        return CandidateKind.PRERELEASE
    if version.local is not None:
        return CandidateKind.LOCAL
    return CandidateKind.PUBLIC


def _as_utc(when: datetime) -> datetime:
    if when.tzinfo is None:
        return when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc)


@dict_state_pickle_compat
@dataclass(frozen=True, slots=True)
class ReleaseCandidate:
    """A version offered to a maintenance line for inclusion."""

    version: Version
    line: str
    kind: str = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.version, Version):
            msg = f"version must be a Version, got {type(self.version).__name__}"
            raise TypeError(msg)
        if not isinstance(self.line, str) or not self.line:
            msg = "line must be a non-empty string"
            raise ValueError(msg)
        object.__setattr__(self, "kind", classify(self.version))


@dict_state_pickle_compat
@dataclass(frozen=True, slots=True)
class TemporaryApproval:
    """A time-bounded, line-scoped relaxation of the baseline.

    The approval only matches candidates on ``line`` whose version is contained
    in ``versions`` and whose evaluation time is within the half-open window
    ``[valid_from, valid_until)``.
    """

    line: str
    versions: SpecifierSet
    valid_from: datetime
    valid_until: datetime
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.line, str) or not self.line:
            msg = "line must be a non-empty string"
            raise ValueError(msg)
        if not isinstance(self.versions, SpecifierSet):
            msg = (
                "versions must be a SpecifierSet, got "
                f"{type(self.versions).__name__}"
            )
            raise TypeError(msg)
        start = _as_utc(self.valid_from)
        end = _as_utc(self.valid_until)
        if not start < end:
            msg = "valid_until must be later than valid_from"
            raise ValueError(msg)
        object.__setattr__(self, "valid_from", start)
        object.__setattr__(self, "valid_until", end)

    def matches(self, candidate: ReleaseCandidate, when: datetime) -> bool:
        """Whether this approval covers ``candidate`` at ``when``."""
        moment = _as_utc(when)
        if candidate.line != self.line:
            return False
        if not (self.valid_from <= moment < self.valid_until):
            return False
        return self.versions.contains(candidate.version, prereleases=True)


@dict_state_pickle_compat
@dataclass(frozen=True, slots=True)
class EmergencyRevocation:
    """An immediate, line-scoped block on an explicit version range."""

    line: str
    versions: SpecifierSet
    effective_from: datetime
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.line, str) or not self.line:
            msg = "line must be a non-empty string"
            raise ValueError(msg)
        if not isinstance(self.versions, SpecifierSet):
            msg = (
                "versions must be a SpecifierSet, got "
                f"{type(self.versions).__name__}"
            )
            raise TypeError(msg)
        object.__setattr__(self, "effective_from", _as_utc(self.effective_from))

    def matches(self, candidate: ReleaseCandidate, when: datetime) -> bool:
        """Whether this revocation blocks ``candidate`` at ``when``."""
        moment = _as_utc(when)
        if candidate.line != self.line:
            return False
        if moment < self.effective_from:
            return False
        return self.versions.contains(candidate.version, prereleases=True)


@dict_state_pickle_compat
@dataclass(frozen=True, slots=True)
class ReleaseDecision:
    """The outcome of evaluating one candidate against a policy."""

    candidate: ReleaseCandidate
    accepted: bool
    reasons: tuple[str, ...]
    baseline: SpecifierSet
    matched_approval: TemporaryApproval | None
    matched_revocation: EmergencyRevocation | None
    evaluated_at: datetime


@dict_state_pickle_compat
@dataclass(frozen=True, slots=True)
class ReleaseRecord:
    """An immutable snapshot letting an auditor replay a past decision.

    It stores the exact policy inputs (baseline, admitted kinds, approvals and
    revocations) together with the decision that was reached. Re-evaluating the
    record reconstructs the policy from those stored inputs, so later changes to
    the live policy cannot alter the historical verdict.
    """

    decision: ReleaseDecision
    baseline: SpecifierSet
    admitted_kinds: frozenset[str]
    allow_prereleases: bool
    approvals: tuple[TemporaryApproval, ...]
    revocations: tuple[EmergencyRevocation, ...]

    def replay(self) -> ReleaseDecision:
        """Re-evaluate the stored candidate against the stored policy inputs."""
        policy = ReleasePolicy(
            baseline=self.baseline,
            admitted_kinds=self.admitted_kinds,
            allow_prereleases=self.allow_prereleases,
            approvals=self.approvals,
            revocations=self.revocations,
        )
        return policy.evaluate(self.decision.candidate, self.decision.evaluated_at)


class ReleasePolicy:
    """Shared gating rules for one or more maintenance lines.

    A policy is immutable in spirit: mutating the baseline or approval set does
    not change any decision already frozen in a :class:`ReleaseRecord`.

    :param baseline:
        Minimum-version requirement every candidate must satisfy unless a
        matching temporary approval applies.
    :param admitted_kinds:
        The :pep:`440` candidate kinds the policy admits. Defaults to public and
        local builds only; prereleases are opt-in.
    :param allow_prereleases:
        When ``False`` (the default), prerelease and dev-release candidates are
        filtered out before any baseline or approval check. Approvals cannot
        override this: an approval range is never a substitute for candidate
        filtering.
    :param approvals:
        Line-scoped, time-bounded baseline relaxations.
    :param revocations:
        Line-scoped emergency blocks that win over every approval once active.
    :param enabled:
        When ``False`` the policy performs no gating of its own and defers to
        the existing :class:`~packaging.specifiers.SpecifierSet` behaviour:
        candidates are tested directly against the baseline specifier set with
        its normal prerelease semantics.
    """

    def __init__(
        self,
        baseline: SpecifierSet | str = "",
        *,
        admitted_kinds: Iterable[str] = (CandidateKind.PUBLIC, CandidateKind.LOCAL),
        allow_prereleases: bool = False,
        approvals: Iterable[TemporaryApproval] = (),
        revocations: Iterable[EmergencyRevocation] = (),
        enabled: bool = True,
    ) -> None:
        self._baseline = (
            baseline if isinstance(baseline, SpecifierSet) else SpecifierSet(baseline)
        )
        kinds = frozenset(admitted_kinds)
        unknown = kinds - CandidateKind.ALL
        if unknown:
            msg = f"unknown candidate kinds: {sorted(unknown)}"
            raise ValueError(msg)
        self._admitted_kinds = kinds
        self._allow_prereleases = bool(allow_prereleases)
        self._approvals = tuple(approvals)
        self._revocations = tuple(revocations)
        self._enabled = bool(enabled)

    @property
    def baseline(self) -> SpecifierSet:
        return self._baseline

    @property
    def admitted_kinds(self) -> frozenset[str]:
        return self._admitted_kinds

    @property
    def allow_prereleases(self) -> bool:
        return self._allow_prereleases

    @property
    def approvals(self) -> tuple[TemporaryApproval, ...]:
        return self._approvals

    @property
    def revocations(self) -> tuple[EmergencyRevocation, ...]:
        return self._revocations

    @property
    def enabled(self) -> bool:
        return self._enabled

    def with_baseline(self, baseline: SpecifierSet | str) -> ReleasePolicy:
        """Return a copy of this policy with a raised (or replaced) baseline."""
        return self._replace(baseline=baseline)

    def with_approvals(self, approvals: Iterable[TemporaryApproval]) -> ReleasePolicy:
        """Return a copy of this policy with a replaced approval set."""
        return self._replace(approvals=tuple(approvals))

    def with_revocations(
        self, revocations: Iterable[EmergencyRevocation]
    ) -> ReleasePolicy:
        """Return a copy of this policy with a replaced revocation set."""
        return self._replace(revocations=tuple(revocations))

    def disabled(self) -> ReleasePolicy:
        """Return a copy that defers to raw ``SpecifierSet`` behaviour."""
        return self._replace(enabled=False)

    def _replace(self, **changes: object) -> ReleasePolicy:
        data: dict[str, object] = {
            "baseline": self._baseline,
            "admitted_kinds": self._admitted_kinds,
            "allow_prereleases": self._allow_prereleases,
            "approvals": self._approvals,
            "revocations": self._revocations,
            "enabled": self._enabled,
        }
        data.update(changes)
        return ReleasePolicy(**data)  # type: ignore[arg-type]

    def _find_approval(
        self, candidate: ReleaseCandidate, when: datetime
    ) -> TemporaryApproval | None:
        for approval in self._approvals:
            if approval.matches(candidate, when):
                return approval
        return None

    def _find_revocation(
        self, candidate: ReleaseCandidate, when: datetime
    ) -> EmergencyRevocation | None:
        for revocation in self._revocations:
            if revocation.matches(candidate, when):
                return revocation
        return None

    def evaluate(
        self, candidate: ReleaseCandidate, when: datetime
    ) -> ReleaseDecision:
        """Decide whether ``candidate`` is admissible at ``when``."""
        moment = _as_utc(when)

        if not self._enabled:
            accepted = self._baseline.contains(candidate.version)
            reason = (
                "accepted by raw baseline specifier set"
                if accepted
                else "rejected by raw baseline specifier set"
            )
            return ReleaseDecision(
                candidate=candidate,
                accepted=accepted,
                reasons=(reason,),
                baseline=self._baseline,
                matched_approval=None,
                matched_revocation=None,
                evaluated_at=moment,
            )

        reasons: list[str] = []

        # Candidate filtering always runs first and can never be bypassed by an
        # approval range.
        if (
            candidate.kind == CandidateKind.PRERELEASE
            and not self._allow_prereleases
        ):
            reasons.append("prerelease candidates are not admitted")
            return self._reject(candidate, moment, reasons, None, None)

        if candidate.kind not in self._admitted_kinds:
            reasons.append(f"{candidate.kind} candidates are not admitted")
            return self._reject(candidate, moment, reasons, None, None)

        # An active revocation immediately vetoes everything below it.
        revocation = self._find_revocation(candidate, moment)
        if revocation is not None:
            reasons.append("blocked by an active emergency revocation")
            return self._reject(candidate, moment, reasons, None, revocation)

        approval = self._find_approval(candidate, moment)
        above_baseline = self._baseline.contains(
            candidate.version, prereleases=True
        )

        if above_baseline:
            reasons.append("above the patch baseline")
            matched = approval
            if approval is not None:
                reasons.append("within a temporary approval window")
            return self._accept(candidate, moment, reasons, matched, None)

        if approval is not None:
            reasons.append(
                "below the patch baseline but covered by a temporary approval"
            )
            return self._accept(candidate, moment, reasons, approval, None)

        reasons.append("below the patch baseline with no matching approval")
        return self._reject(candidate, moment, reasons, None, None)

    def _accept(
        self,
        candidate: ReleaseCandidate,
        moment: datetime,
        reasons: list[str],
        approval: TemporaryApproval | None,
        revocation: EmergencyRevocation | None,
    ) -> ReleaseDecision:
        return ReleaseDecision(
            candidate=candidate,
            accepted=True,
            reasons=tuple(reasons),
            baseline=self._baseline,
            matched_approval=approval,
            matched_revocation=revocation,
            evaluated_at=moment,
        )

    def _reject(
        self,
        candidate: ReleaseCandidate,
        moment: datetime,
        reasons: list[str],
        approval: TemporaryApproval | None,
        revocation: EmergencyRevocation | None,
    ) -> ReleaseDecision:
        return ReleaseDecision(
            candidate=candidate,
            accepted=False,
            reasons=tuple(reasons),
            baseline=self._baseline,
            matched_approval=approval,
            matched_revocation=revocation,
            evaluated_at=moment,
        )

    def freeze(self, decision: ReleaseDecision) -> ReleaseRecord:
        """Persist the inputs behind ``decision`` for later replay."""
        if decision.baseline != self._baseline:
            msg = "decision was produced by a different baseline"
            raise ValueError(msg)
        return ReleaseRecord(
            decision=decision,
            baseline=self._baseline,
            admitted_kinds=self._admitted_kinds,
            allow_prereleases=self._allow_prereleases,
            approvals=self._approvals,
            revocations=self._revocations,
        )
