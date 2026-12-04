"""Release review gate behavior for overlay-driven security changes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

WORKSPACE = Path(__file__).resolve().parents[3]
EXAMPLE = WORKSPACE / "examples" / "release-security-review"
TOOLING = EXAMPLE / "tooling"
INPUTS = EXAMPLE / "inputs"

sys.path.insert(0, str(TOOLING))

from review import (  # noqa: E402
    DECISION_EXPLICIT_PUBLIC,
    DECISION_INHERITED,
    DECISION_UNDETERMINED,
    EXIT_BLOCKED,
    EXIT_NEEDS_REVIEW,
    EXIT_OK,
    VERDICT_APPROVED,
    VERDICT_BLOCKED,
    VERDICT_NEEDS_REVIEW,
    run_review,
)

OVERLAYS = {
    "inherited": "overlay-inherited.yaml",
    "explicit-public": "overlay-explicit-public.yaml",
    "removed-undetermined": "overlay-removed-undetermined.yaml",
}


def _report(case: str):
    return run_review(
        INPUTS / "openapi.yaml",
        INPUTS / OVERLAYS[case],
        INPUTS / "sign-offs.json",
        WORKSPACE,
    )


def _finding(report, operation_id: str):
    return next(
        item
        for item in report.operations
        if item.operation_id == operation_id
    )


def test_baseline_input_is_the_only_signed_off_input() -> None:
    report = _report("inherited")
    assert report.baseline not in report.unsigned_inputs
    assert report.overlay in report.unsigned_inputs


def test_all_final_documents_remain_structurally_valid() -> None:
    for case in OVERLAYS:
        assert _report(case).spec_validation_passed is True


def test_inherited_requirement_is_approved_from_baseline() -> None:
    report = _report("inherited")
    finding = _finding(report, "getHealth")

    assert report.gate_verdict == VERDICT_APPROVED
    assert finding.decision == DECISION_INHERITED
    assert finding.effective_security == [{"bearerAuth": []}]
    assert finding.basis_input.endswith("openapi.yaml")
    assert finding.basis_pointer == "/security"
    assert finding.basis_signed_off is True
    assert finding.verdict == VERDICT_APPROVED


def test_explicit_public_needs_human_review_of_unsigned_overlay() -> None:
    report = _report("explicit-public")
    finding = _finding(report, "createAccountReport")

    assert report.gate_verdict == VERDICT_NEEDS_REVIEW
    assert finding.decision == DECISION_EXPLICIT_PUBLIC
    assert finding.effective_security == []
    assert finding.basis_input.endswith("overlay-explicit-public.yaml")
    assert finding.basis_pointer.endswith("/post/security")
    assert finding.basis_signed_off is False
    assert finding.verdict == VERDICT_NEEDS_REVIEW


def test_removed_requirement_is_blocked_as_undetermined() -> None:
    report = _report("removed-undetermined")
    finding = _finding(report, "createAccountReport")

    assert report.gate_verdict == VERDICT_BLOCKED
    assert finding.decision == DECISION_UNDETERMINED
    assert finding.effective_security == []
    assert finding.basis_input.endswith(
        "overlay-removed-undetermined.yaml"
    )
    assert finding.basis_pointer.endswith("/post/security (removed)")
    assert finding.verdict == VERDICT_BLOCKED


def test_undetermined_operation_cites_removed_root_claim() -> None:
    report = _report("removed-undetermined")
    finding = _finding(report, "getHealth")

    assert finding.decision == DECISION_UNDETERMINED
    assert finding.basis_pointer == (
        "/security (removed); no remaining security claim"
    )


@pytest.mark.parametrize(
    ("case", "expected_exit"),
    [
        ("inherited", EXIT_OK),
        ("explicit-public", EXIT_NEEDS_REVIEW),
        ("removed-undetermined", EXIT_BLOCKED),
    ],
)
def test_gate_exit_codes(case: str, expected_exit: int) -> None:
    from review import main

    exit_code = main(
        [
            str(INPUTS / "openapi.yaml"),
            str(INPUTS / OVERLAYS[case]),
            str(INPUTS / "sign-offs.json"),
            "--workspace",
            str(WORKSPACE),
        ]
    )
    assert exit_code == expected_exit


def test_review_json_is_serializable() -> None:
    from review import _to_jsonable

    json.dumps(_to_jsonable(_report("explicit-public")))
