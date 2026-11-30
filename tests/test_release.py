# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import copy
import pickle
from datetime import datetime, timedelta, timezone

import pytest

from packaging.release import (
    CandidateKind,
    EmergencyRevocation,
    ReleaseCandidate,
    ReleasePolicy,
    TemporaryApproval,
    classify,
)
from packaging.specifiers import SpecifierSet
from packaging.version import Version

UTC = timezone.utc

# A single input candidate set shared by both maintenance lines. It interleaves
# one public release, one local build and one prerelease, exercising the three
# PEP 440 kinds the policy must keep distinct.
SHARED_VERSIONS = ("1.6.0", "1.6.0+build.4", "1.7.0rc1")

# Fixed points on the timeline used by every scenario.
T_BASELINE = datetime(2026, 1, 1, tzinfo=UTC)
T_APPROVED = datetime(2026, 2, 1, tzinfo=UTC)
T_RAISED = datetime(2026, 3, 1, tzinfo=UTC)
T_EXPIRED = datetime(2026, 5, 1, tzinfo=UTC)
T_REVOKED = datetime(2026, 6, 1, tzinfo=UTC)

WINDOW_START = datetime(2026, 1, 15, tzinfo=UTC)
WINDOW_END = datetime(2026, 4, 15, tzinfo=UTC)
RAISED_FROM = datetime(2026, 2, 20, tzinfo=UTC)
REVOKE_FROM = datetime(2026, 5, 20, tzinfo=UTC)


def candidates(line: str) -> list[ReleaseCandidate]:
    return [ReleaseCandidate(Version(v), line) for v in SHARED_VERSIONS]


def make_policy() -> ReleasePolicy:
    # The two maintenance lines share this single policy instance.
    baseline = SpecifierSet(">=1.5.0")
    approval = TemporaryApproval(
        line="1.x",
        versions=SpecifierSet(">=1.4.0,<1.5.0"),
        valid_from=WINDOW_START,
        valid_until=WINDOW_END,
        reason="carry the 1.4.x security fix",
    )
    return ReleasePolicy(
        baseline,
        admitted_kinds=CandidateKind.ALL,
        allow_prereleases=True,
        approvals=[approval],
    )


# --------------------------------------------------------------------------- #
# PEP 440 classification
# --------------------------------------------------------------------------- #


class TestClassify:
    @pytest.mark.parametrize(
        ("text", "kind"),
        [
            ("1.2.3", CandidateKind.PUBLIC),
            ("1.2.3.post1", CandidateKind.PUBLIC),
            ("1.2.3+local.1", CandidateKind.LOCAL),
            ("1.2.3rc1", CandidateKind.PRERELEASE),
            ("1.2.3a1", CandidateKind.PRERELEASE),
            ("1.2.3.dev1", CandidateKind.PRERELEASE),
            # A prerelease wins over the local suffix when both are present.
            ("1.2.3rc1+local", CandidateKind.PRERELEASE),
        ],
    )
    def test_classify(self, text: str, kind: str) -> None:
        assert classify(Version(text)) == kind

    def test_candidate_records_kind(self) -> None:
        kinds = {str(c.version): c.kind for c in candidates("1.x")}
        assert kinds == {
            "1.6.0": CandidateKind.PUBLIC,
            "1.6.0+build.4": CandidateKind.LOCAL,
            "1.7.0rc1": CandidateKind.PRERELEASE,
        }

    def test_invalid_candidate_inputs(self) -> None:
        with pytest.raises(TypeError):
            ReleaseCandidate("1.6.0", "1.x")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            ReleaseCandidate(Version("1.6.0"), "")


# --------------------------------------------------------------------------- #
# Approval validation
# --------------------------------------------------------------------------- #


class TestApprovalValidation:
    def test_window_must_be_ordered(self) -> None:
        with pytest.raises(ValueError):
            TemporaryApproval(
                line="1.x",
                versions=SpecifierSet(">=1.0"),
                valid_from=WINDOW_END,
                valid_until=WINDOW_START,
            )

    def test_versions_must_be_specifier_set(self) -> None:
        with pytest.raises(TypeError):
            TemporaryApproval(
                line="1.x",
                versions=">=1.0",  # type: ignore[arg-type]
                valid_from=WINDOW_START,
                valid_until=WINDOW_END,
            )

    def test_naive_datetimes_are_assumed_utc(self) -> None:
        naive_start = WINDOW_START.replace(tzinfo=None)
        aware = TemporaryApproval(
            line="1.x",
            versions=SpecifierSet(">=1.0"),
            valid_from=naive_start,
            valid_until=WINDOW_END,
        )
        assert aware.valid_from.tzinfo is not None
        assert aware.valid_from == WINDOW_START

    def test_half_open_window_end_is_excluded(self) -> None:
        approval = make_policy().approvals[0]
        candidate = ReleaseCandidate(Version("1.4.2"), "1.x")
        assert not approval.matches(candidate, WINDOW_START - timedelta(seconds=1))
        assert approval.matches(candidate, WINDOW_START)
        assert approval.matches(candidate, WINDOW_END - timedelta(seconds=1))
        assert not approval.matches(candidate, WINDOW_END)


# --------------------------------------------------------------------------- #
# The shared acceptance scenario, run identically against both lines.
# --------------------------------------------------------------------------- #


def evaluate_all(policy: ReleasePolicy, line: str, when: datetime) -> dict[str, bool]:
    return {
        str(c.version): policy.evaluate(c, when).accepted
        for c in candidates(line)
    }


class TestSharedMaintenanceLines:
    def test_both_lines_share_one_policy_and_candidate_set(self) -> None:
        policy = make_policy()
        line_one = candidates("1.x")
        line_two = candidates("2.x")
        assert [str(c.version) for c in line_one] == [
            str(c.version) for c in line_two
        ]
        # Same verdict on both lines at the same instant because the policy is
        # shared; only the approval is line scoped.
        for when in (T_BASELINE, T_APPROVED, T_RAISED, T_EXPIRED, T_REVOKED):
            assert evaluate_all(policy, "1.x", when) == evaluate_all(
                policy, "2.x", when
            )

    def test_approval_is_scoped_to_one_line(self) -> None:
        policy = make_policy()
        # 1.4.2 is inside the approval range but below the 1.5.0 baseline.
        patched = ReleaseCandidate(Version("1.4.2"), "1.x")
        other_line = ReleaseCandidate(Version("1.4.2"), "2.x")
        assert policy.evaluate(patched, T_APPROVED).accepted
        assert not policy.evaluate(other_line, T_APPROVED).accepted

    def test_approval_takes_effect_inside_window(self) -> None:
        policy = make_policy()
        verdict = evaluate_all(policy, "1.x", T_APPROVED)
        # All three shared kinds are above the baseline, so all pass.
        assert verdict == {
            "1.6.0": True,
            "1.6.0+build.4": True,
            "1.7.0rc1": True,
        }
        patched = ReleaseCandidate(Version("1.4.2"), "1.x")
        decision = policy.evaluate(patched, T_APPROVED)
        assert decision.accepted
        assert decision.matched_approval is policy.approvals[0]

    def test_baseline_raise_rechecks_existing_candidates(self) -> None:
        policy = make_policy().with_baseline(SpecifierSet(">=1.6.5"))
        verdict = evaluate_all(policy, "1.x", T_RAISED)
        # The public 1.6.0 and its local build now fall below the raised
        # baseline; the prerelease 1.7.0rc1 is above it.
        assert verdict == {
            "1.6.0": False,
            "1.6.0+build.4": False,
            "1.7.0rc1": True,
        }

    def test_window_end_stops_the_approval(self) -> None:
        policy = make_policy()
        patched = ReleaseCandidate(Version("1.4.2"), "1.x")
        assert policy.evaluate(patched, T_APPROVED).accepted
        # After the window closes the same candidate is rejected even though the
        # baseline has not moved.
        decision = policy.evaluate(patched, T_EXPIRED)
        assert not decision.accepted
        assert decision.matched_approval is None

    def test_immediate_revocation_overrides_approval_and_baseline(self) -> None:
        policy = make_policy().with_revocations(
            [
                EmergencyRevocation(
                    line="1.x",
                    versions=SpecifierSet("==1.6.0"),
                    effective_from=REVOKE_FROM,
                    reason="regression",
                )
            ]
        )
        public = ReleaseCandidate(Version("1.6.0"), "1.x")
        # Before the revocation timestamp the build is still admissible.
        assert policy.evaluate(public, T_RAISED).accepted
        decision = policy.evaluate(public, T_REVOKED)
        assert not decision.accepted
        assert decision.matched_revocation is not None
        # The revocation is line scoped: the 2.x line is untouched.
        assert policy.evaluate(
            ReleaseCandidate(Version("1.6.0"), "2.x"), T_REVOKED
        ).accepted

    def test_full_timeline_matrix_for_both_lines(self) -> None:
        policy = make_policy().with_revocations(
            [
                EmergencyRevocation(
                    line="1.x",
                    versions=SpecifierSet("==1.6.0"),
                    effective_from=REVOKE_FROM,
                )
            ]
        )
        # The three shared candidates are all above the 1.5.0 baseline, so the
        # shared policy admits each kind until a revocation or baseline raise.
        shared = {
            "1.6.0": True,
            "1.6.0+build.4": True,
            "1.7.0rc1": True,
        }
        expected = {
            # Approval is live but irrelevant for these above-baseline builds.
            T_APPROVED: dict(shared),
            # Same shared inputs at the baseline-raise checkpoint.
            T_RAISED: dict(shared),
            # Window closed; above-baseline builds are unaffected.
            T_EXPIRED: dict(shared),
            # The 1.x public build and its local build are revoked: under PEP
            # 440 the specifier ``==1.6.0`` also matches ``1.6.0+build.4``
            # because the local segment is stripped on comparison. Only the
            # prerelease survives.
            T_REVOKED: {
                "1.6.0": False,
                "1.6.0+build.4": False,
                "1.7.0rc1": True,
            },
        }
        for when, want in expected.items():
            assert evaluate_all(policy, "1.x", when) == want
            # The 2.x line never sees the 1.x revocation.
            assert evaluate_all(policy, "2.x", when) == shared

    def test_revocation_keeps_specifier_set_local_semantics(self) -> None:
        # The revocation delegates to SpecifierSet, so PEP 440 local-segment
        # stripping is preserved: ==1.6.0 also blocks 1.6.0+build.4.
        policy = make_policy().with_revocations(
            [
                EmergencyRevocation(
                    line="1.x",
                    versions=SpecifierSet("==1.6.0"),
                    effective_from=REVOKE_FROM,
                )
            ]
        )
        local = ReleaseCandidate(Version("1.6.0+build.4"), "1.x")
        assert policy.evaluate(local, T_RAISED).accepted
        decision = policy.evaluate(local, T_REVOKED)
        assert not decision.accepted
        assert decision.matched_revocation is not None

    def test_stale_application_never_intersects_the_baseline(self) -> None:
        # An approval whose range sits entirely below every live candidate and
        # whose window has already passed can never admit anything.
        stale = TemporaryApproval(
            line="1.x",
            versions=SpecifierSet(">=0.9.0,<1.0.0"),
            valid_from=datetime(2025, 1, 1, tzinfo=UTC),
            valid_until=datetime(2025, 6, 1, tzinfo=UTC),
        )
        policy = make_policy().with_approvals([stale])
        for candidate in candidates("1.x"):
            decision = policy.evaluate(candidate, T_REVOKED)
            assert decision.matched_approval is None
            assert decision.accepted == (
                policy.baseline.contains(candidate.version, prereleases=True)
            )
        # A 0.9.x build would match the range in principle, but the window is
        # long over, so it is rejected rather than rescued.
        old = ReleaseCandidate(Version("0.9.5"), "1.x")
        assert not policy.evaluate(old, T_REVOKED).accepted


# --------------------------------------------------------------------------- #
# Approvals never replace candidate filtering.
# --------------------------------------------------------------------------- #


class TestCandidateFiltering:
    def test_prerelease_filtered_even_with_covering_approval(self) -> None:
        policy = ReleasePolicy(
            SpecifierSet(">=2.0.0"),
            admitted_kinds=(CandidateKind.PUBLIC, CandidateKind.LOCAL),
            allow_prereleases=False,
            approvals=[
                TemporaryApproval(
                    line="1.x",
                    versions=SpecifierSet(">=1.0.0"),
                    valid_from=WINDOW_START,
                    valid_until=WINDOW_END,
                )
            ],
        )
        prerelease = ReleaseCandidate(Version("1.5.0rc1"), "1.x")
        decision = policy.evaluate(prerelease, T_APPROVED)
        assert not decision.accepted
        assert decision.matched_approval is None
        assert "prerelease" in decision.reasons[0]

    def test_local_build_excluded_when_kind_not_admitted(self) -> None:
        policy = ReleasePolicy(
            SpecifierSet(">=1.0.0"),
            admitted_kinds=(CandidateKind.PUBLIC,),
            allow_prereleases=True,
        )
        local = ReleaseCandidate(Version("1.6.0+build.4"), "1.x")
        decision = policy.evaluate(local, T_APPROVED)
        assert not decision.accepted
        assert decision.reasons[0].startswith("local")

    def test_unknown_kind_rejected_at_construction(self) -> None:
        with pytest.raises(ValueError):
            ReleasePolicy(admitted_kinds=frozenset({"snapshot"}))


# --------------------------------------------------------------------------- #
# Frozen records, replay and disabled-policy SpecifierSet behaviour.
# --------------------------------------------------------------------------- #


class TestRecordsAndReplay:
    def test_frozen_decision_survives_later_baseline_change(self) -> None:
        policy = make_policy()
        patched = ReleaseCandidate(Version("1.4.2"), "1.x")
        decision = policy.evaluate(patched, T_APPROVED)
        record = policy.freeze(decision)

        # The live policy moves on, raises the baseline above the approval
        # range and drops the approval; it would now reject the candidate.
        later = policy.with_baseline(SpecifierSet(">=1.6.0")).with_approvals([])
        assert not later.evaluate(patched, T_APPROVED).accepted

        # The stored decision is unchanged and replays to the same verdict using
        # the inputs captured at release time.
        replayed = record.replay()
        assert replayed.accepted == decision.accepted
        assert replayed.reasons == decision.reasons
        assert str(replayed.baseline) == str(decision.baseline)
        assert replayed.matched_approval == decision.matched_approval

    def test_frozen_revocation_verdict_is_stable(self) -> None:
        revoked = make_policy().with_revocations(
            [
                EmergencyRevocation(
                    line="1.x",
                    versions=SpecifierSet("==1.6.0"),
                    effective_from=REVOKE_FROM,
                )
            ]
        )
        candidate = ReleaseCandidate(Version("1.6.0"), "1.x")
        decision = revoked.evaluate(candidate, T_REVOKED)
        record = revoked.freeze(decision)

        # Dropping the revocation on the live policy must not rewrite history.
        relaxed = revoked.with_revocations([])
        assert relaxed.evaluate(candidate, T_REVOKED).accepted
        assert not record.replay().accepted
        assert record.decision.matched_revocation is not None

    def test_replay_is_independent_of_live_approval_set(self) -> None:
        policy = make_policy()
        decision = policy.evaluate(
            ReleaseCandidate(Version("1.4.2"), "1.x"), T_APPROVED
        )
        record = policy.freeze(decision)

        # Remove every approval on the live policy.
        stripped = policy.with_approvals([])
        assert not stripped.evaluate(
            ReleaseCandidate(Version("1.4.2"), "1.x"), T_APPROVED
        ).accepted
        # The snapshot still carries the original approval and verdict.
        assert len(record.approvals) == 1
        assert record.replay().accepted

    def test_freeze_rejects_foreign_decision(self) -> None:
        policy = make_policy()
        other = policy.with_baseline(SpecifierSet(">=9.0.0"))
        foreign = other.evaluate(
            ReleaseCandidate(Version("1.6.0"), "1.x"), T_APPROVED
        )
        with pytest.raises(ValueError):
            policy.freeze(foreign)

    def test_records_are_picklable(self) -> None:
        policy = make_policy()
        decision = policy.evaluate(
            ReleaseCandidate(Version("1.4.2"), "1.x"), T_APPROVED
        )
        record = policy.freeze(decision)
        restored = pickle.loads(pickle.dumps(record))
        assert restored.replay().accepted == record.replay().accepted
        assert restored.decision.reasons == record.decision.reasons

    def test_disabled_policy_defers_to_specifier_set(self) -> None:
        baseline = SpecifierSet(">=1.5.0")
        policy = ReleasePolicy(
            baseline,
            admitted_kinds=CandidateKind.ALL,
            allow_prereleases=True,
            approvals=[
                TemporaryApproval(
                    line="1.x",
                    versions=SpecifierSet(">=1.0.0"),
                    valid_from=WINDOW_START,
                    valid_until=WINDOW_END,
                )
            ],
        ).disabled()
        assert not policy.enabled

        below = ReleaseCandidate(Version("1.4.2"), "1.x")
        above = ReleaseCandidate(Version("1.6.0"), "1.x")
        # The approval and the release-kind gates are ignored: only the raw
        # SpecifierSet result matters.
        assert not policy.evaluate(below, T_APPROVED).accepted
        assert policy.evaluate(above, T_APPROVED).accepted

    def test_disabled_policy_preserves_prerelease_semantics(self) -> None:
        # Default SpecifierSet prerelease handling is left untouched when the
        # policy is disabled.
        baseline = SpecifierSet(">=1.5.0")
        policy = ReleasePolicy(baseline).disabled()
        prerelease = ReleaseCandidate(Version("1.7.0rc1"), "1.x")
        expected = baseline.contains(Version("1.7.0rc1"))
        assert policy.evaluate(prerelease, T_APPROVED).accepted == expected

    def test_policy_copies_are_independent(self) -> None:
        policy = make_policy()
        raised = policy.with_baseline(SpecifierSet(">=1.9.0"))
        assert str(policy.baseline) == ">=1.5.0"
        assert str(raised.baseline) == ">=1.9.0"
        assert raised.approvals == policy.approvals
        # Deep-copying stays equal and remains a separate object graph.
        clone = copy.deepcopy(policy)
        assert clone.baseline == policy.baseline
        assert clone.approvals == policy.approvals
