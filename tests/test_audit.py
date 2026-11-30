# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

from typing import TYPE_CHECKING, cast

import pytest
from packaging.audit import (
    AuditDecision,
    AuditEntry,
    AuditReport,
    AuditSnapshot,
    GroupTrace,
    MarkerTrace,
    TraceAtom,
    audit_batch,
)
from packaging.requirements import InvalidRequirement

if TYPE_CHECKING:
    from pathlib import Path

    from packaging._parser import MarkerItem

FULL_TARGET = {
    "python_version": "3.12",
    "python_full_version": "3.12.1",
    "sys_platform": "linux",
    "os_name": "posix",
    "platform_system": "Linux",
    "platform_machine": "x86_64",
}

# A target that only carries part of the interpreter/platform data.
PARTIAL_TARGET = {
    "python_version": "3.11",
    "platform_system": "Linux",
}

GROUPS = {
    "dev": [
        'pytest; python_version < "3.13" and os_name == "posix"',
        'win-only; sys_platform == "win32" or sys_platform == "cygwin"',
        'mystery; platform_machine == "x86_64"',
        'combo; (sys_platform == "linux" and os_name == "posix") '
        'or platform_system == "Darwin"',
        'short-circuit; sys_platform == "win32" and os_name == "nt"',
    ],
    "test": [
        # Overlaps with dev: the same requirement string is selected twice.
        'pytest; python_version < "3.13" and os_name == "posix"',
        'coverage; "cov" in extras',
    ],
}


def _entry(report: AuditReport, target: str, requirement_prefix: str) -> AuditEntry:
    matches = [
        entry
        for entry in report.entries_for(target)
        if entry.requirement.startswith(requirement_prefix)
    ]
    assert len(matches) == 1
    return matches[0]


class TestAuditSnapshot:
    def test_snapshot_copies_and_freezes_inputs(self) -> None:
        targets = {"t1": dict(FULL_TARGET)}
        extras = {"Cov", "Docs"}
        groups = ["Dev", "Test"]
        sources = {
            "Dev": ['foo; os_name == "posix"'],
            "Test": ["bar"],
        }
        report = audit_batch(
            targets,
            extras=extras,
            dependency_groups=groups,
            group_sources=sources,
        )
        snapshot = report.snapshot

        # Names are canonicalized and frozen.
        assert snapshot.extras == frozenset({"cov", "docs"})
        assert snapshot.dependency_groups == frozenset({"dev", "test"})
        assert isinstance(snapshot.extras, frozenset)
        assert snapshot.group_sources["dev"] == ('foo; os_name == "posix"',)

        # Mappings are exposed read-only.
        with pytest.raises(TypeError):
            snapshot.targets["t1"] = {}  # type: ignore[index]
        with pytest.raises(TypeError):
            snapshot.targets["t1"]["os_name"] = "nt"  # type: ignore[index]
        with pytest.raises(TypeError):
            snapshot.group_sources["dev"] = ()  # type: ignore[index]

    def test_mutating_caller_data_does_not_change_report(self) -> None:
        targets = {"t1": dict(FULL_TARGET)}
        extras = {"cov"}
        sources = {"dev": ['foo; os_name == "posix"']}
        report = audit_batch(
            targets,
            extras=extras,
            dependency_groups=["dev"],
            group_sources=sources,
        )

        targets["t1"]["os_name"] = "nt"
        targets["t2"] = {"os_name": "nt"}
        extras.add("docs")
        sources["dev"].append('bar; os_name == "nt"')
        sources["other"] = ["baz"]

        assert set(report.snapshot.targets) == {"t1"}
        assert report.snapshot.targets["t1"]["os_name"] == "posix"
        assert report.snapshot.extras == frozenset({"cov"})
        assert report.snapshot.group_sources["dev"] == ('foo; os_name == "posix"',)
        # The stored entry keeps the effective environment it was decided on.
        entry = _entry(report, "t1", "foo")
        assert entry.effective_environment["os_name"] == "posix"
        assert len(report.entries) == 1

    def test_snapshot_never_uses_host_defaults(self) -> None:
        # The marker reads a key the target mapping does not supply. The audit
        # must not fill it in from default_environment() of the audit machine.
        report = audit_batch(
            {"partial": dict(PARTIAL_TARGET)},
            group_sources={"g": ['foo; sys_platform == "linux"']},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.INCONCLUSIVE
        assert "sys_platform" not in entry.effective_environment
        assert entry.trace.missing_keys == ("sys_platform",)


class TestDecisions:
    @pytest.fixture(scope="class")
    def report(self) -> AuditReport:
        return audit_batch(
            {"full": dict(FULL_TARGET), "partial": dict(PARTIAL_TARGET)},
            extras={"cov"},
            dependency_groups={"dev", "test"},
            group_sources=GROUPS,
        )

    def test_included_with_reason_and_trace(self, report: AuditReport) -> None:
        entry = _entry(report, "full", "pytest")
        assert entry.decision is AuditDecision.INCLUDED
        assert entry.reason == "marker evaluated to true"
        assert entry.trace.decision is True
        assert entry.trace.marker == ('python_version < "3.13" and os_name == "posix"')
        assert [atom.result for atom in entry.trace.groups[0].atoms] == [True, True]

    def test_excluded_when_condition_is_false(self, report: AuditReport) -> None:
        entry = _entry(report, "full", "win-only")
        assert entry.decision is AuditDecision.EXCLUDED
        assert entry.reason == "marker evaluated to false"
        assert len(entry.trace.groups) == 2
        assert all(group.result is False for group in entry.trace.groups)
        assert all(
            atom.result is False for group in entry.trace.groups for atom in group.atoms
        )

    def test_inconclusive_names_missing_information(self, report: AuditReport) -> None:
        entry = _entry(report, "partial", "mystery")
        assert entry.decision is AuditDecision.INCONCLUSIVE
        assert entry.trace.missing_keys == ("platform_machine",)
        assert "platform_machine" in entry.reason
        atom = entry.trace.groups[0].atoms[0]
        assert atom.result is None
        assert atom.missing_key == "platform_machine"
        assert atom.evaluated is True

    def test_inconclusive_does_not_shadow_a_false_disjunct(
        self, report: AuditReport
    ) -> None:
        # One or-group lacks data, the other is plainly false: still
        # inconclusive, and the false group is recorded as such.
        entry = _entry(report, "partial", "combo")
        assert entry.decision is AuditDecision.INCONCLUSIVE
        first, second = entry.trace.groups
        assert first.result is None
        assert second.result is False

    def test_one_or_group_matching_is_flagged(self, report: AuditReport) -> None:
        entry = _entry(report, "full", "combo")
        assert entry.decision is AuditDecision.INCLUDED
        first, second = entry.trace.groups
        assert first.matched is True
        assert first.result is True
        assert second.matched is False
        assert second.result is False
        assert "or-group(s): 1" in entry.reason

    def test_overlapping_groups_recorded_once_with_both_memberships(
        self, report: AuditReport
    ) -> None:
        pytest_entries = [
            entry
            for entry in report.entries_for("full")
            if entry.requirement.startswith("pytest")
        ]
        assert len(pytest_entries) == 1
        assert pytest_entries[0].groups == ("dev", "test")
        coverage = _entry(report, "full", "coverage")
        assert coverage.groups == ("test",)
        assert coverage.decision is AuditDecision.INCLUDED

    def test_marker_less_requirement_is_always_included(
        self, report: AuditReport
    ) -> None:
        plain = audit_batch(
            {"full": dict(FULL_TARGET)}, requirements=["flask==3.0"]
        ).entries[0]
        assert plain.decision is AuditDecision.INCLUDED
        assert plain.reason == "requirement has no marker"
        assert plain.trace == MarkerTrace(
            marker=None, decision=True, groups=(), missing_keys=()
        )


class TestShortCircuit:
    def test_and_short_circuit_records_skipped_atom(self) -> None:
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            group_sources={"g": GROUPS["dev"][4:5]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.requirement.startswith("short-circuit")
        assert entry.decision is AuditDecision.EXCLUDED
        first, second = entry.trace.groups[0].atoms
        assert first.expression == 'sys_platform == "win32"'
        assert first.result is False
        assert first.evaluated is True
        # The second conjunct is never evaluated once the first is false.
        assert second.expression == 'os_name == "nt"'
        assert second.evaluated is False
        assert second.result is None

    def test_or_short_circuit_skips_doubly_nested_alternatives(self) -> None:
        # The first top-level or-group is false; its nested or-group atoms are
        # still recorded, exercising the recursive atom iterator.
        requirement = (
            'foo; (sys_platform == "win32" '
            'and (os_name == "nt" or os_name == "posix")) '
            'or platform_system == "Darwin"'
        )
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.EXCLUDED
        expressions = {
            atom.expression for group in entry.trace.groups for atom in group.atoms
        }
        assert 'os_name == "nt"' in expressions
        assert 'os_name == "posix"' in expressions

    def test_nested_or_short_circuit_skips_later_alternative(self) -> None:
        # Inside a parenthesized or-group that already holds, the remaining
        # alternative (itself nested) is never evaluated.
        requirement = (
            'foo; (os_name == "posix" or (sys_platform == "linux" '
            'and platform_system == "Linux")) and python_version == "3.12"'
        )
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.INCLUDED
        by_expr = {
            atom.expression: atom
            for group in entry.trace.groups
            for atom in group.atoms
        }
        assert by_expr['os_name == "posix"'].result is True
        assert by_expr['sys_platform == "linux"'].evaluated is False
        assert by_expr['platform_system == "Linux"'].evaluated is False

    def test_unknown_then_false_still_excludes(self) -> None:
        # Unknown is not false: the second conjunct is still evaluated and its
        # definite false decides the group.
        requirement = (
            'foo; platform_machine == "aarch64" and platform_system == "Windows"'
        )
        report = audit_batch(
            {"partial": dict(PARTIAL_TARGET)},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.EXCLUDED
        first, second = entry.trace.groups[0].atoms
        assert first.result is None
        assert first.evaluated is True
        assert second.result is False
        assert second.evaluated is True

    def test_unknown_then_unknown_is_inconclusive(self) -> None:
        requirement = 'foo; platform_machine == "aarch64" and sys_platform == "win32"'
        report = audit_batch(
            {"partial": dict(PARTIAL_TARGET)},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.INCONCLUSIVE
        assert entry.trace.missing_keys == ("platform_machine", "sys_platform")

    def test_and_short_circuit_skips_following_nested_group(self) -> None:
        requirement = (
            'foo; sys_platform == "win32" '
            'and (os_name == "nt" and platform_system == "Windows")'
        )
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.EXCLUDED
        atoms = entry.trace.groups[0].atoms
        assert atoms[0].evaluated is True
        assert atoms[0].result is False
        # Every comparison inside the following parenthesized group is skipped.
        assert all(not atom.evaluated for atom in atoms[1:])
        assert {atom.expression for atom in atoms[1:]} == {
            'os_name == "nt"',
            'platform_system == "Windows"',
        }


class TestSetValuedMarkers:
    def test_extras_membership_uses_snapshot_selection(self) -> None:
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            extras={"COV"},
            group_sources={"g": ['coverage; "cov" in extras']},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.INCLUDED
        assert entry.effective_environment["extras"] == frozenset({"cov"})

    def test_dependency_groups_membership(self) -> None:
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            dependency_groups=["Dev", "Test"],
            group_sources={
                "dev": ['tool; "test" in dependency_groups'],
                "test": [],
            },
        )
        assert report.entries[0].decision is AuditDecision.INCLUDED

    def test_extra_equality_against_selected_set(self) -> None:
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            extras={"gpu", "docs"},
            group_sources={"g": ['x; extra == "gpu"']},
            dependency_groups=["g"],
        )
        assert report.entries[0].decision is AuditDecision.INCLUDED

    def test_undefined_comparison_is_inconclusive_with_error(self) -> None:
        # An operator that is undefined for an extra set raises
        # UndefinedComparison in a single evaluate(); the batch audit records
        # it on the atom instead of aborting the whole batch.
        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            extras={"gpu"},
            group_sources={"g": ['x; extra >= "gpu"']},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        assert entry.decision is AuditDecision.INCONCLUSIVE
        atom = entry.trace.groups[0].atoms[0]
        assert atom.error is not None
        assert "Undefined" in atom.error


class TestAgreementWithMarkerEvaluate:
    @pytest.mark.parametrize(
        "requirement",
        [req for group in GROUPS.values() for req in group],
    )
    def test_audit_matches_evaluate_on_complete_environment(
        self, requirement: str
    ) -> None:
        from packaging.requirements import Requirement

        report = audit_batch(
            {"full": dict(FULL_TARGET)},
            extras={"cov"},
            group_sources={"g": [requirement]},
            dependency_groups=["g"],
        )
        entry = report.entries[0]
        marker = Requirement(requirement).marker
        assert marker is not None
        expected = marker.evaluate_prepared(dict(entry.effective_environment))
        assert (entry.decision is AuditDecision.INCLUDED) is expected


class TestValidation:
    def test_missing_group_raises_lookup_error(self) -> None:
        with pytest.raises(LookupError, match="absent from group_sources"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                dependency_groups=["ghost"],
                group_sources={},
            )

    def test_group_sources_wrong_type(self) -> None:
        with pytest.raises(TypeError, match="group_sources"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                dependency_groups=["g"],
                group_sources=[("g", [])],  # type: ignore[arg-type]
            )

    def test_group_must_be_sequence(self) -> None:
        with pytest.raises(TypeError, match="sequence of strings"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                dependency_groups=["g"],
                group_sources={"g": "not-a-sequence"},
            )

    def test_group_name_must_be_string(self) -> None:
        with pytest.raises(TypeError, match="group names must be strings"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                dependency_groups=["g"],
                group_sources={1: ["foo"]},  # type: ignore[dict-item]
            )

    def test_extras_reject_non_iterable_container(self) -> None:
        with pytest.raises(TypeError, match="extras"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                extras=1,  # type: ignore[arg-type]
            )

    def test_extras_reject_string(self) -> None:
        with pytest.raises(TypeError, match="extras"):
            audit_batch({"t": dict(FULL_TARGET)}, extras="cov")

    def test_extras_reject_non_string_members(self) -> None:
        with pytest.raises(TypeError, match="extras"):
            audit_batch(
                {"t": dict(FULL_TARGET)},
                extras={"cov", 1},  # type: ignore[arg-type]
            )

    def test_requirements_reject_string(self) -> None:
        with pytest.raises(TypeError, match="requirements"):
            audit_batch({"t": dict(FULL_TARGET)}, requirements="foo")

    def test_invalid_requirement_raises(self) -> None:
        with pytest.raises(InvalidRequirement):
            audit_batch({"t": dict(FULL_TARGET)}, requirements=["not valid!!"])

    def test_empty_inputs_produce_empty_report(self) -> None:
        report = audit_batch({"t": dict(FULL_TARGET)})
        assert report.entries == ()
        assert report.snapshot.extras == frozenset()


class TestSerialization:
    def test_json_roundtrip_preserves_everything(self) -> None:
        report = audit_batch(
            {"full": dict(FULL_TARGET), "partial": dict(PARTIAL_TARGET)},
            extras={"cov"},
            dependency_groups={"dev", "test"},
            group_sources=GROUPS,
        )
        restored = AuditReport.from_json(report.to_json())

        assert restored.snapshot.to_dict() == report.snapshot.to_dict()
        assert len(restored.entries) == len(report.entries)
        for original, loaded in zip(report.entries, restored.entries, strict=True):
            assert loaded.to_dict() == original.to_dict()
            assert isinstance(loaded.effective_environment["extras"], frozenset)

    def test_unknown_schema_version_rejected(self) -> None:
        payload = AuditReport(
            AuditSnapshot({}, frozenset(), frozenset(), {}), []
        ).to_json()
        import json

        data = json.loads(payload)
        data["schema_version"] = 99
        with pytest.raises(ValueError, match="schema version"):
            AuditReport.from_dict(data)

    def test_trace_atom_and_group_roundtrip(self) -> None:
        atom = TraceAtom(
            expression='os_name == "posix"',
            result=None,
            environment_key="os_name",
            missing_key="os_name",
            error=None,
            evaluated=True,
        )
        assert TraceAtom.from_dict(atom.to_dict()) == atom
        group = GroupTrace(atoms=(atom,), result=None, matched=False)
        assert GroupTrace.from_dict(group.to_dict()) == group


class TestTwoPassReview:
    """The end-to-end scenario: same manifest, two targets, two overlapping
    groups, consumed twice with the source data mutated in between."""

    def test_second_review_keeps_first_report_while_reflecting_new_inputs(
        self, tmp_path: Path
    ) -> None:
        targets = {
            "full": dict(FULL_TARGET),
            "partial": dict(PARTIAL_TARGET),
        }
        extras = {"cov"}
        selected_groups = {"dev", "test"}
        sources = {key: list(value) for key, value in GROUPS.items()}

        # First generation.
        first = audit_batch(
            targets,
            extras=extras,
            dependency_groups=selected_groups,
            group_sources=sources,
        )
        report_path = tmp_path / "audit-report.json"
        report_path.write_text(first.to_json(), encoding="utf-8")

        # The caller mutates the source mapping and the extras afterwards.
        extras.add("docs")
        sources["dev"].append('late-extra; extra == "docs"')
        sources["test"].remove('coverage; "cov" in extras')
        targets["full"]["os_name"] = "nt"

        # Second audit against the mutated inputs.
        second = audit_batch(
            targets,
            extras=extras,
            dependency_groups=selected_groups,
            group_sources=sources,
        )

        # Reload the old report from disk for the independent review.
        reloaded = AuditReport.from_json(report_path.read_text(encoding="utf-8"))

        # The old report is untouched by the later mutation.
        old_pytest = _entry(reloaded, "full", "pytest")
        assert old_pytest.decision is AuditDecision.INCLUDED
        assert old_pytest.effective_environment["os_name"] == "posix"
        assert reloaded.snapshot.extras == frozenset({"cov"})
        assert all(
            not entry.requirement.startswith("late-extra") for entry in reloaded.entries
        )

        # The new report reflects the mutated platform data.
        new_pytest = _entry(second, "full", "pytest")
        assert new_pytest.decision is AuditDecision.EXCLUDED
        assert new_pytest.effective_environment["os_name"] == "nt"
        assert second.snapshot.extras == frozenset({"cov", "docs"})

        # The newly added requirement only exists in the second report.
        late = _entry(second, "full", "late-extra")
        assert late.decision is AuditDecision.INCLUDED
        assert late.groups == ("dev",)

        # The removed requirement disappeared from the second report but the
        # old one still carries its verdict.
        assert not any(
            entry.requirement.startswith("coverage")
            for entry in second.entries_for("full")
        )
        old_coverage = _entry(reloaded, "full", "coverage")
        assert old_coverage.decision is AuditDecision.INCLUDED

        # Both reports still distinguish short-circuit (full target) and
        # missing information (partial target).
        for report in (reloaded, second):
            shorted = _entry(report, "full", "short-circuit")
            assert shorted.decision is AuditDecision.EXCLUDED
            assert shorted.trace.groups[0].atoms[1].evaluated is False

            missing = _entry(report, "partial", "mystery")
            assert missing.decision is AuditDecision.INCONCLUSIVE
            assert missing.trace.missing_keys == ("platform_machine",)

        # The first report shows the "one of several or-groups matched"
        # situation; mutating os_name to "nt" makes it false in the second.
        old_combo = _entry(reloaded, "full", "combo")
        matched = [group for group in old_combo.trace.groups if group.matched]
        assert len(matched) == 1
        new_combo = _entry(second, "full", "combo")
        assert new_combo.decision is AuditDecision.EXCLUDED
        assert not any(group.matched for group in new_combo.trace.groups)

        # On the partial target the short-circuit marker cannot even start
        # evaluating, so it is inconclusive rather than excluded.
        partial_shorted = _entry(reloaded, "partial", "short-circuit")
        assert partial_shorted.decision is AuditDecision.INCONCLUSIVE
        assert partial_shorted.trace.missing_keys == ("sys_platform", "os_name")

    def test_reloaded_report_entries_are_independent_of_originals(self) -> None:
        first = audit_batch(
            {"full": dict(FULL_TARGET)},
            extras={"cov"},
            dependency_groups={"dev", "test"},
            group_sources=GROUPS,
        )
        reloaded = AuditReport.from_json(first.to_json())
        for original, loaded in zip(first.entries, reloaded.entries, strict=True):
            assert loaded is not original
            assert loaded.trace is not original.trace
            assert loaded.trace.groups[0] is not original.trace.groups[0]
            assert loaded.decision is original.decision
            assert loaded.reason == original.reason


class TestCompareDefensiveBranches:
    """Direct coverage for comparison shapes that the marker grammar rarely
    emits but :func:`packaging.markers._evaluate_markers` also handles."""

    @staticmethod
    def _atom(requirement_string: str) -> MarkerItem:
        from packaging.requirements import Requirement

        marker = Requirement(requirement_string).marker
        assert marker is not None
        return cast("MarkerItem", marker._markers[0])

    def test_extra_set_on_right_hand_side(self) -> None:
        from packaging.audit import _compare

        atom = self._atom('x; "gpu" == extra')
        assert (
            _compare(atom, frozenset({"gpu"}), {"extra": frozenset({"gpu"})}, "extra")
            is True
        )
        assert (
            _compare(atom, frozenset({"cpu"}), {"extra": frozenset({"cpu"})}, "extra")
            is False
        )

    def test_extra_set_with_undefined_operator(self) -> None:
        from packaging.audit import _compare
        from packaging.markers import UndefinedComparison

        atom = self._atom('x; extra >= "gpu"')
        with pytest.raises(UndefinedComparison, match="Undefined"):
            _compare(atom, frozenset({"gpu"}), {"extra": frozenset({"gpu"})}, "extra")

    def test_set_valued_marker_on_left_hand_side_rejected(self) -> None:
        from packaging.audit import _compare
        from packaging.markers import UndefinedComparison

        atom = self._atom('x; extras == "foo"')
        with pytest.raises(UndefinedComparison, match="Set-valued marker"):
            _compare(atom, frozenset(), {"extras": frozenset()}, "extras")

    def test_extra_value_that_is_neither_string_nor_set_rejected(self) -> None:
        from packaging.audit import _compare
        from packaging.markers import UndefinedComparison

        atom = self._atom('x; extra == "gpu"')
        with pytest.raises(UndefinedComparison, match="must be a string"):
            _compare(
                atom,
                1,  # type: ignore[arg-type]
                {"extra": 1},  # type: ignore[dict-item]
                "extra",
            )

    def test_missing_key_is_reported_without_host_lookup(self) -> None:
        from packaging.audit import _evaluate_atom

        atom = self._atom('x; sys_platform == "linux"')
        trace_atom, trit = _evaluate_atom(atom, {})
        assert trit is None
        assert trace_atom.missing_key == "sys_platform"
        assert trace_atom.result is None
        assert trace_atom.evaluated is True
