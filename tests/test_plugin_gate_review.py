"""Acceptance tests for the signed manifest / entry-point re-verification gate.

These tests reproduce the task scenario with a throwaway distribution:
two initial entry points, a single-pointer update for one of them, then a
plan-vs-live reconciliation that proves the unchanged entry keeps relying on
its signed fingerprint while the repointed entry is flagged for re-review.

The simulated plugin modules return only local markers.
"""

from __future__ import annotations

import json
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from plugin_gate import (  # noqa: E402
    ALPHA_V2_MARKER,
    BETA_MARKER,
    DEFAULT_GROUP,
    AuditLog,
    ManifestLine,
    apply_alpha_pointer_update,
    build_manifest,
    build_receipt,
    build_initial_distribution,
    discover_registered,
    new_admin_key,
    review_receipt,
    verify_receipt,
)
from plugin_gate.model import (  # noqa: E402
    VERDICT_DRIFT,
    VERDICT_MATCH,
    registration_fingerprint,
)

DEMO_SCRIPT = ROOT / "demo_plugin_gate.py"


@pytest.fixture()
def initial_scenario(tmp_path: Path):
    """Fresh v1 distribution with two entries and a signed plan v1."""

    site = tmp_path / "site"
    package = f"gate_demo_{uuid.uuid4().hex[:10]}"
    fixture = build_initial_distribution(site, package=package)
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(audit_path)

    initial = discover_registered(DEFAULT_GROUP, [site])
    records_v1 = {item.record.name: item.record for item in initial}

    manifest_v1 = build_manifest(
        manifest_id="manifest-test-v1",
        title="test manifest v1",
        group=DEFAULT_GROUP,
        lines=[
            ManifestLine("alpha", "demo-plugins", f"{package}.alpha:activate"),
            ManifestLine("beta", "demo-plugins", f"{package}.beta:activate"),
        ],
    )
    key = new_admin_key()
    receipt_v1 = build_receipt(
        plan_id="plan-test-v1",
        manifest=manifest_v1,
        approver="test-admin",
        signed_at="2026-12-04T00:00:00Z",
        key=key,
        key_id="test-key",
        records_by_name=records_v1,
    )
    return {
        "tmp_path": tmp_path,
        "site": site,
        "package": package,
        "fixture": fixture,
        "audit": audit,
        "audit_path": audit_path,
        "key": key,
        "receipt_v1": receipt_v1,
        "records_v1": records_v1,
    }


@pytest.fixture()
def scenario(initial_scenario):
    """The same scenario after the single alpha pointer update is applied."""

    data = dict(initial_scenario)
    data["update"] = apply_alpha_pointer_update(initial_scenario["fixture"])
    return data


def test_initial_distribution_registers_two_entries(initial_scenario):
    records = discover_registered(DEFAULT_GROUP, [initial_scenario["site"]])
    by_name = {item.record.name: item.record for item in records}
    assert set(by_name) == {"alpha", "beta"}
    assert by_name["alpha"].value == f"{initial_scenario['package']}.alpha:activate"
    assert by_name["beta"].value == f"{initial_scenario['package']}.beta:activate"
    assert by_name["alpha"].distribution == "demo-plugins"
    assert by_name["alpha"].distribution_version == "1.0.0"


def test_cache_crossing_sees_single_pointer_update(initial_scenario):
    # Discovery before the update populates the metadata discovery caches.
    before = {
        item.record.name: item.record.value
        for item in discover_registered(DEFAULT_GROUP, [initial_scenario["site"]])
    }
    assert before["alpha"].endswith(".alpha:activate")
    assert before["beta"].endswith(".beta:activate")

    apply_alpha_pointer_update(initial_scenario["fixture"])

    # Re-discovery invalidates caches and observes only the alpha pointer change.
    after = {
        item.record.name: item.record
        for item in discover_registered(DEFAULT_GROUP, [initial_scenario["site"]])
    }
    assert after["alpha"].value == f"{initial_scenario['package']}.alpha_v2:activate"
    assert after["beta"].value == f"{initial_scenario['package']}.beta:activate"
    v1_alpha_fp = next(e["fingerprint"] for e in initial_scenario["receipt_v1"]["entries"]
                       if e["name"] == "alpha")
    assert after["alpha"].fingerprint() != v1_alpha_fp
    v1_beta_fp = next(e["fingerprint"] for e in initial_scenario["receipt_v1"]["entries"]
                      if e["name"] == "beta")
    assert after["beta"].fingerprint() == v1_beta_fp


def test_old_plan_distinguishes_valid_unchanged_and_drifted(scenario):
    report = review_receipt(
        scenario["receipt_v1"],
        scenario["key"],
        group=DEFAULT_GROUP,
        paths=[scenario["site"]],
        audit=scenario["audit"],
        label="test-old-plan",
        enable_matches=True,
        probe_drift=True,
    )
    by_name = {review.name: review for review in report.reviews}

    assert report.receipt_valid is True
    assert by_name["beta"].verdict == VERDICT_MATCH
    assert by_name["beta"].proof_continues is True
    assert by_name["alpha"].verdict == VERDICT_DRIFT
    assert by_name["alpha"].proof_continues is False

    # The unchanged entry is really imported and returns its local marker.
    beta_load = by_name["beta"].authorized_load
    assert beta_load is not None
    assert beta_load.marker == BETA_MARKER
    assert beta_load.authorized is True
    assert beta_load.in_sys_modules is True
    assert beta_load.module_file is not None
    assert beta_load.module_file.endswith("beta.py")
    assert scenario["package"] + ".beta" in sys.modules

    # The drifted entry is NOT enabled under the old receipt.
    assert by_name["alpha"].authorized_load is None
    # The explicit unauthorized diagnostic probe proves the new target loads
    # the new module and returns the v2 local marker.
    probe = by_name["alpha"].diagnostic_probe
    assert probe is not None
    assert probe.authorized is False
    assert probe.marker == ALPHA_V2_MARKER
    assert probe.module_file is not None
    assert probe.module_file.endswith("alpha_v2.py")
    assert scenario["package"] + ".alpha_v2" in sys.modules

    summary = report.summary()
    assert summary[VERDICT_MATCH] == 1
    assert summary[VERDICT_DRIFT] == 1
    assert summary["authorized_loaded"] == 1
    assert summary["diagnostic_probes"] == 1

    events = scenario["audit"].read_events()
    kinds = {event["event"] for event in events}
    assert {"review_started", "receipt_verified", "discovery_performed",
            "entry_reviewed", "entry_enabled", "drift_probe_loaded",
            "review_finished"} <= kinds
    enabled = [e for e in events if e["event"] == "entry_enabled"]
    assert [(e["name"], e["marker"]) for e in enabled] == [("beta", BETA_MARKER)]
    probes = [e for e in events if e["event"] == "drift_probe_loaded"]
    assert len(probes) == 1 and probes[0]["name"] == "alpha" and probes[0]["authorized"] is False


def test_tampered_receipt_fails_closed_without_loading(scenario):
    tampered = json.loads(json.dumps(scenario["receipt_v1"]))
    tampered["entries"][1]["target"] = f"{scenario['package']}.beta:evil"
    assert verify_receipt(scenario["receipt_v1"], scenario["key"]) is True
    assert verify_receipt(tampered, scenario["key"]) is False

    report = review_receipt(
        tampered,
        scenario["key"],
        group=DEFAULT_GROUP,
        paths=[scenario["site"]],
        label="tampered",
        enable_matches=True,
    )
    assert report.receipt_valid is False
    assert all(review.verdict == "SIGNATURE_INVALID" for review in report.reviews)
    assert all(review.authorized_load is None for review in report.reviews)


def test_resigned_plan_v2_enables_repointed_alpha(scenario):
    # Re-review the updated registry and sign a fresh plan.
    current = discover_registered(DEFAULT_GROUP, [scenario["site"]])
    records_v2 = {item.record.name: item.record for item in current}
    manifest_v2 = build_manifest(
        manifest_id="manifest-test-v2",
        title="test manifest v2",
        group=DEFAULT_GROUP,
        lines=[
            ManifestLine("alpha", "demo-plugins", records_v2["alpha"].value),
            ManifestLine("beta", "demo-plugins", records_v2["beta"].value),
        ],
    )
    receipt_v2 = build_receipt(
        plan_id="plan-test-v2",
        manifest=manifest_v2,
        approver="test-admin",
        signed_at="2026-12-04T00:01:00Z",
        key=scenario["key"],
        key_id="test-key",
        records_by_name=records_v2,
    )

    report = review_receipt(
        receipt_v2,
        scenario["key"],
        group=DEFAULT_GROUP,
        paths=[scenario["site"]],
        label="test-plan-v2",
        enable_matches=True,
    )
    by_name = {review.name: review for review in report.reviews}
    assert all(review.verdict == VERDICT_MATCH for review in report.reviews)

    alpha_load = by_name["alpha"].authorized_load
    beta_load = by_name["beta"].authorized_load
    assert alpha_load is not None and alpha_load.marker == ALPHA_V2_MARKER
    assert alpha_load.module_file is not None and alpha_load.module_file.endswith("alpha_v2.py")
    assert beta_load is not None and beta_load.marker == BETA_MARKER
    assert beta_load.module_file is not None and beta_load.module_file.endswith("beta.py")

    # The unchanged entry's proof is literally the same fingerprint in both
    # signed plans and in the live registry.
    beta_fp_v1 = next(e["fingerprint"] for e in scenario["receipt_v1"]["entries"]
                      if e["name"] == "beta")
    beta_fp_v2 = next(e["fingerprint"] for e in receipt_v2["entries"]
                      if e["name"] == "beta")
    assert beta_fp_v1 == beta_fp_v2 == records_v2["beta"].fingerprint()
    alpha_fp_v1 = next(e["fingerprint"] for e in scenario["receipt_v1"]["entries"]
                       if e["name"] == "alpha")
    assert alpha_fp_v1 != records_v2["alpha"].fingerprint()


def test_fingerprint_binds_version_and_record_text():
    base = dict(
        distribution="demo-plugins",
        distribution_version="1.0.0",
        group=DEFAULT_GROUP,
        name="beta",
        value="pkg.beta:activate",
    )
    assert registration_fingerprint(**base) == registration_fingerprint(**base)
    changed_target = {**base, "value": "pkg.beta_v2:activate"}
    changed_version = {**base, "distribution_version": "1.0.1"}
    changed_name = {**base, "name": "beta-display"}
    assert registration_fingerprint(**base) != registration_fingerprint(**changed_target)
    assert registration_fingerprint(**base) != registration_fingerprint(**changed_version)
    assert registration_fingerprint(**base) != registration_fingerprint(**changed_name)


def test_demo_script_end_to_end(tmp_path: Path):
    output_dir = tmp_path / "demo-output"
    temp_root = tmp_path / "temp-dist"
    completed = subprocess.run(
        [
            sys.executable,
            str(DEMO_SCRIPT),
            "--output-dir",
            str(output_dir),
            "--temp-root",
            str(temp_root),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, (
        f"demo failed:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )
    assert "DEMO_OK" in completed.stdout
    assert "OLD_PLAN_STILL_VALID" in completed.stdout
    assert "NEEDS_RE_REVIEW" in completed.stdout
    assert ALPHA_V2_MARKER in completed.stdout
    assert BETA_MARKER in completed.stdout

    for artifact in (
        "report.md",
        "comparison.json",
        "plan-v1.json",
        "plan-v2.json",
        "review-old-plan.json",
        "review-new-plan.json",
        "audit.jsonl",
        "update-alpha-pointer.json",
        "admin-key.json",
    ):
        assert (output_dir / artifact).is_file(), f"missing artifact {artifact}"

    comparison = json.loads((output_dir / "comparison.json").read_text(encoding="utf-8"))
    entries = {entry["name"]: entry for entry in comparison["entries"]}
    assert entries["alpha"]["old_plan_review"]["verdict"] == VERDICT_DRIFT
    assert entries["beta"]["old_plan_review"]["verdict"] == VERDICT_MATCH
    assert entries["beta"]["proof_continuity"]["fingerprint_unchanged_across_update"] is True
    assert entries["alpha"]["proof_continuity"]["fingerprint_unchanged_across_update"] is False

    audit_lines = (output_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in audit_lines if line.strip()]
    assert any(event["event"] == "demo_completed" and event["passed"] is True for event in events)

    report_text = (output_dir / "report.md").read_text(encoding="utf-8")
    assert "local-marker-alpha-v2" in report_text
    assert "local-marker-beta-v1" in report_text
    assert "OLD_PLAN_STILL_VALID" in report_text
    assert "NEEDS_RE_REVIEW" in report_text
    assert (output_dir / "fixture-site" / "demoplugins" / "alpha_v2.py").is_file()
    assert (output_dir / "fixture-site" / "demoplugins" / "beta.py").is_file()


def test_worker_cli_reviews_existing_plan(tmp_path: Path):
    # The end-to-end demo already exercised the worker twice; this directly
    # checks the standalone worker entry point and its JSON report.
    output_dir = tmp_path / "worker-out"
    temp_root = tmp_path / "temp"
    demo = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT), "--output-dir", str(output_dir),
         "--temp-root", str(temp_root)],
        cwd=str(ROOT), capture_output=True, text=True, timeout=180, check=False,
    )
    assert demo.returncode == 0, demo.stderr

    # Locate the preserved fixture copy's site: the demo keeps a copy under
    # output/fixture-site, whose layout is the same site root.
    site = output_dir / "fixture-site"
    worker_report = tmp_path / "worker-review.json"
    audit = tmp_path / "worker-audit.jsonl"
    worker = subprocess.run(
        [
            sys.executable, str(DEMO_SCRIPT), "worker",
            "--plan", str(output_dir / "plan-v1.json"),
            "--key", str(output_dir / "admin-key.json"),
            "--site", str(site),
            "--group", DEFAULT_GROUP,
            "--audit", str(audit),
            "--report", str(worker_report),
            "--label", "standalone-worker",
            "--probe-drift",
        ],
        cwd=str(ROOT), capture_output=True, text=True, timeout=120, check=False,
    )
    assert worker.returncode == 0, worker.stderr
    report = json.loads(worker_report.read_text(encoding="utf-8"))
    by_name = {review["name"]: review for review in report["reviews"]}
    assert by_name["beta"]["verdict"] == VERDICT_MATCH
    assert by_name["alpha"]["verdict"] == VERDICT_DRIFT
    assert audit.is_file() and audit.read_text(encoding="utf-8").strip()
