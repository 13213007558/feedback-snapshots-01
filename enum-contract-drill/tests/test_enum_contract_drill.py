"""枚举契约编排演练的 pytest 自检：在临时证据目录里完整跑 9 次真实生成与全部断言。"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

DRILL_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DRILL_DIR))

import enum_contract_drill as drill  # noqa: E402


def test_full_enum_contract_orchestration(tmp_path: Path) -> None:
    report = drill.run_verification(evidence_dir=tmp_path / "evidence")

    summary = report["summary"]
    assert summary["overall_pass"] is True, [c for c in report["checks"] if not c["ok"]]
    assert summary["checks_passed"] == summary["checks_total"]
    assert summary["runs_total"] == 9

    check_ids = {c["id"] for c in report["checks"]}
    required = {
        "h-v1-a-component-set",
        "order-swap-v1-deep-equal",
        "order-swap-v2public-deep-equal",
        "shared-public-enum-single-component",
        "shared-public-enum-two-fields-same-ref",
        "overlap-enums-remain-distinct",
        "legacy-field-deprecated-and-note",
        "deprecation-not-on-enum-component",
        "clean-generation-h-v1-a",
        "clean-generation-h-v2public-a",
        "v2-public-new-value-added",
        "diff-attribution-public",
        "internal-mutation-partner-client-unchanged",
        "diff-attribution-internal",
        "contrast-native-duplicates",
        "contrast-override-hash-collision",
    }
    assert required <= check_ids

    evidence = tmp_path / "evidence"
    assert (evidence / "evidence.json").exists()
    assert (evidence / "DRILL_REPORT.md").exists()
    assert (evidence / "schema-h-v1-a.yaml").exists()
    assert (evidence / "schema-h-v2public-a.yaml").exists()

    attribution = report["attribution"]
    assert attribution["v1_to_v2_public"]["component"] == "FulfillmentModeEnum"
    assert attribution["v1_to_v2_public"]["operations"] == ["GET /orders/"]
    assert attribution["v1_to_v2_internal"]["component"] == "LegacyFulfillmentModeEnum"
    assert attribution["v1_to_v2_internal"]["operations"] == ["GET /legacy-orders/"]

    fps = report["surface_fingerprints"]
    assert fps["partner_v1"] == fps["partner_v2_internal"]
    assert fps["partner_v1"] != fps["partner_v2_public"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v", "-o", "addopts="]))
