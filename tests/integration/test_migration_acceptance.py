import json
from pathlib import Path

import pytest

from tools.migration_acceptance.run import build_report
from tools.migration_acceptance.run import canonical

GOLDEN_PATH = (
    Path(__file__).resolve().parents[2]
    / "tools"
    / "migration_acceptance"
    / "report.golden.json"
)


@pytest.fixture(scope="module")
def report():
    return build_report()


def test_matches_golden_baseline(report):
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    assert canonical(report) == golden


def test_two_nullable_forms_share_intent(report):
    by_key = {(row["fixture"], row["entry"]): row for row in report["matrix"]}
    legacy = by_key[("nullable_legacy_3_0", "detect")]
    modern = by_key[("nullable_modern_3_1", "3.1")]
    assert legacy["constraint"] == modern["constraint"] == "null-accepted"
    assert legacy["constraint_probe"]["verified"] is True
    assert modern["constraint_probe"]["verified"] is True
    assert legacy["semantics_fingerprint"] == "OpenAPIV3.0|OAS30"
    assert modern["semantics_fingerprint"] == "OpenAPIV3.1|OAS31"


def test_new_only_case_requires_new_semantics(report):
    rows = {
        row["entry"]: row
        for row in report["matrix"]
        if row["fixture"] == "query_operation_3_2"
    }
    assert rows["detect"]["constraint_probe"]["verified"] is True
    assert rows["3.2"]["constraint_probe"]["verified"] is True
    assert rows["3.1"]["decision"] == "FAIL"
    assert rows["3.1"]["constraint_probe"]["verified"] is False


def test_discovery_override_is_recorded(report):
    bumped = next(
        row
        for row in report["matrix"]
        if row["fixture"] == "nullable_legacy_3_1_header_only"
        and row["entry"] == "3.0"
    )
    assert bumped["input_version"] == "3.1.0"
    assert bumped["discovered_version"] == "OpenAPIV3.1"
    assert bumped["adopted_version"] == "OpenAPIV3.0"
    assert bumped["discovery_override"] is True
    assert bumped["decision"] == "FAIL"


def test_prior_approval_never_survives_a_lost_constraint(report):
    approval = next(a for a in report["approvals"] if a["id"] == "AP-004")
    assert approval["approved_decision"] == "PASS"
    assert approval["status"] == "LAPSED-CONSTRAINT"


def test_alias_approval_lapses_when_alias_moves(report):
    approval = next(a for a in report["approvals"] if a["id"] == "AP-005")
    assert approval["approved_semantics"] == "OpenAPIV3.1|OAS31"
    assert approval["current_semantics"] == "OpenAPIV3.2|OAS32"
    assert approval["status"] == "LAPSED-ENTRY"


def test_unchanged_approval_is_carried_only_with_probe(report):
    carried = [
        a for a in report["approvals"] if a["status"] == "CARRIED"
    ]
    assert carried
    for approval in carried:
        assert approval["current_basis"] == "constraint-probe"
        assert approval["approved_semantics"] == approval["current_semantics"]


def test_legacy_swagger_document_survives_upgrade(report):
    row = next(
        row
        for row in report["matrix"]
        if row["fixture"] == "legacy_swagger_2_0" and row["entry"] == "detect"
    )
    assert row["adopted_version"] == "OpenAPIV2.0"
    assert row["decision"] == "PASS"


def test_release_gate_blocks_on_lapsed_approval(report):
    lapsed = [
        a for a in report["approvals"] if a["status"].startswith("LAPSED")
    ]
    assert lapsed
    assert report["summary"]["approvals_lapsed"] == len(lapsed)
