"""Pytest acceptance suite for the email fragment-cache scenario.

Run from the repository root:

    .venv/bin/python -m pytest -q -o addopts= \
        examples/email_fragment_service/test_email_fragment_cache.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from email_fragment.backend import RecordingMemoryStore  # noqa: E402
from email_fragment.keys import (  # noqa: E402
    PURPOSE_PUBLIC,
    ProviderVersionIndex,
    build_key,
    parse_key,
)
from email_fragment.scenario import run_full_scenario  # noqa: E402


@pytest.fixture(scope="module")
def scenario(tmp_path_factory):
    workdir = tmp_path_factory.mktemp("email-run")
    report_dir = tmp_path_factory.mktemp("email-report")
    return run_full_scenario(workdir=workdir, report_dir=report_dir)


def test_all_acceptance_checks_pass(scenario):
    failed = [check for check in scenario.checks if not check.ok]
    assert not failed, "\n".join(
        f"{check.name}: {check.detail}" for check in failed
    )


def test_reports_written_and_parseable(scenario, tmp_path):
    assert scenario.json_report_path is not None
    data = json.loads(scenario.json_report_path.read_text(encoding="utf-8"))
    assert data["all_passed"] is True
    assert len(data["entry_audit"]) >= 5
    assert scenario.markdown_report_path.exists()
    assert "缓存条目台账" in scenario.markdown_report


def test_final_bodies_match_expected_rules(scenario):
    public = scenario.bodies["final-verify:public"]
    internal = scenario.bodies["final-verify:internal"]
    assert "public-direct-rule-v2" in public
    assert "public-direct-rule-v1" not in public
    assert "internal-direct-rule-v1" in internal
    assert "public-direct-rule" not in internal.replace(
        "internal-direct-rule-v1", ""
    )
    assert "shared-footer-rule-v1" in public
    assert "shared-footer-rule-v1" in internal


def test_entry_audit_hit_recovery_invalidation_locations(scenario):
    audit = scenario.entry_audit
    by_coord = {
        (row["purpose"], row["fragment"], row["provider"], row["revision"]): row
        for row in audit
    }
    pub_direct_rows = [
        row for row in audit
        if row["purpose"] == PURPOSE_PUBLIC and row["fragment"] == "direct_banner"
    ]
    assert len(pub_direct_rows) == 2  # v1 invalidated generation + v2 live
    old, new = sorted(pub_direct_rows, key=lambda row: row["created_event_seq"])
    assert old["invalidated"] is True
    assert "rules.py" in old["invalidation_location"]
    assert old["recovery_location"].startswith("public_email.mako:")
    assert old["hit_steps"] == ["warmup:public#2"]
    assert new["live_at_end"] is True
    assert new["recovery_location"].startswith("public_email.mako:")
    assert new["hit_steps"] == ["rerender:public#2", "final-verify:public"]

    pub_footer = next(
        row for row in audit
        if row["purpose"] == PURPOSE_PUBLIC and row["fragment"] == "shared_footer"
    )
    assert pub_footer["provider"] == "email_base.mako"
    assert pub_footer["invalidated"] is False
    assert pub_footer["hit_steps"] == [
        "warmup:public#2",
        "rerender:public#1",
        "rerender:public#2",
        "final-verify:public",
    ]

    int_footer = next(
        row for row in audit
        if row["purpose"] == "mail.internal" and row["fragment"] == "shared_footer"
    )
    assert int_footer["hit_steps"] == [
        "warmup:internal#2",
        "rerender:internal#1",
        "final-verify:internal",
    ]


def test_stale_writeback_quarantined(scenario):
    ledger = scenario.service.store.ledger()
    stale = [e for e in ledger["events"] if e["kind"] == "late_write_rejected_stale"]
    assert len(stale) == 1
    assert len(ledger["quarantine"]) == 1
    old_key = stale[0]["key"]
    assert old_key not in ledger["entries"]
    assert ledger["fences"]["mail.public|direct_banner|public_email.mako"] == 1


def test_purpose_guard_rejects_cross_purpose_read():
    store = RecordingMemoryStore()
    key = build_key(PURPOSE_PUBLIC, "frag", "t.mako", "sha256:abc")

    def creator():
        return "content"

    with store.step_scope("test-step", "mail.internal"):
        with pytest.raises(PermissionError):
            store.get_or_create(key, creator)

    with store.step_scope("test-step", PURPOSE_PUBLIC):
        assert store.get_or_create(key, creator) == "content"


def test_provider_version_follows_actual_template(tmp_path):
    templates = tmp_path / "templates"
    templates.mkdir()
    parent = templates / "base.mako"
    child = templates / "child.mako"
    parent.write_text("<%! RULE = \"parent-v1\" %>\n", encoding="utf-8")
    child.write_text("<%! RULE = \"child-v1\" %>\n", encoding="utf-8")

    index = ProviderVersionIndex(templates)
    parent_rev_1 = index.revision_for("base.mako")
    child_rev_1 = index.revision_for("child.mako")

    child.write_text("<%! RULE = \"child-v2\" %>\n", encoding="utf-8")
    assert index.revision_for("child.mako") != child_rev_1
    assert index.revision_for("base.mako") == parent_rev_1


def test_key_roundtrip_and_legacy_keys():
    key = build_key("mail.public", "shared_footer", "email_base.mako", "sha256:0123")
    parsed = parse_key(key)
    assert parsed == {
        "purpose": "mail.public",
        "fragment": "shared_footer",
        "provider": "email_base.mako",
        "rev": "sha256:0123",
    }
    assert parse_key("render_plain_fragment") is None


def test_cli_entrypoint_runs_and_passes(tmp_path):
    report_dir = tmp_path / "reports"
    workdir = tmp_path / "run"
    proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "run_scenario.py"),
            "--workdir",
            str(workdir),
            "--report-dir",
            str(report_dir),
        ],
        capture_output=True,
        text=True,
        cwd=str(HERE.parent.parent),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "全部断言通过" in proc.stdout
    assert (report_dir / "acceptance-report.json").exists()
    assert (report_dir / "acceptance-report.md").exists()
