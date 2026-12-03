"""Tests for the schema-bound migration rehearsal/sign-off workflow."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from sqlite_utils import Database
from sqlite_utils import migration_signoff as ms

STEP_001_SQL = (
    "-- short migration 1/2\n"
    "ALTER TABLE work_orders ADD COLUMN priority TEXT NOT NULL DEFAULT 'normal';\n"
)
STEP_002_SQL = (
    "-- short migration 2/2\n"
    "ALTER TABLE work_orders ADD COLUMN assignee TEXT;\n"
    "CREATE INDEX idx_work_orders_status ON work_orders(status);\n"
)
EXTERNAL_CHANGE_SQL = (
    "ALTER TABLE work_orders ADD COLUMN source TEXT NOT NULL DEFAULT 'ingest';\n"
    "CREATE INDEX idx_work_orders_source ON work_orders(source);\n"
)
EXPECTED_ORDER = ["001_add_priority", "002_add_assignee"]


@pytest.fixture
def drill(tmp_path):
    scripts = tmp_path / "migrations"
    scripts.mkdir()
    (scripts / "001_add_priority.sql").write_text(STEP_001_SQL, encoding="utf-8")
    (scripts / "002_add_assignee.sql").write_text(STEP_002_SQL, encoding="utf-8")
    records = tmp_path / "records"
    records.mkdir()
    db_path = tmp_path / "app.db"
    db = Database(str(db_path))
    db.execute(
        "CREATE TABLE work_orders ("
        "id INTEGER PRIMARY KEY, title TEXT NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL)"
    )
    db.execute(
        "INSERT INTO work_orders (title, status, created_at) VALUES (?, ?, ?)",
        ("login timeout", "open", "2026-12-03T08:00:00+00:00"),
    )
    db.close()
    return SimpleNamespace(
        tmp=tmp_path, scripts=scripts, records=records, db_path=db_path
    )


def _sign_off(drill, *, plan_name="plan.json", signoff_name="signoff-v1.json",
              approver="maintainer", replaces=None):
    plan = ms.rehearse(
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        records_dir=drill.records,
        created_by="drill-maintainer",
        plan_filename=plan_name,
    )
    signoff = ms.approve(
        plan_path=drill.records / plan_name,
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        signoff_path=drill.records / signoff_name,
        approver=approver,
        replaces_signoff_path=replaces,
    )
    return plan, signoff


def _schema(db_path):
    db = Database(str(db_path))
    try:
        return db.schema
    finally:
        db.close()


def test_discover_scripts_is_ordered_hashed_and_validates_dir(drill):
    manifest = ms.discover_scripts(drill.scripts)
    assert [step["name"] for step in manifest] == EXPECTED_ORDER
    assert manifest[0]["sha256"] == ms.sha256_bytes(
        (drill.scripts / "001_add_priority.sql").read_bytes()
    )
    with pytest.raises(ms.SignoffError) as exc:
        ms.discover_scripts(drill.tmp / "missing")
    assert exc.value.code == "SCRIPTS_DIR_MISSING"


def test_rehearse_writes_plan_and_runs_on_copy_only(drill):
    plan = ms.rehearse(
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        records_dir=drill.records,
        created_by="maintainer",
    )
    ms.verify_record_integrity(plan, "plan_sha256", "plan")
    assert plan["record_type"] == ms.PLAN_RECORD_TYPE
    assert plan["scripts_manifest_sha256"] == ms.manifest_digest(plan["scripts"])
    assert (drill.records / "plan.json").exists()
    assert (drill.records / plan["baseline_schema"]["ddl_file"]).exists()
    assert (drill.records / plan["rehearsal"]["expected_schema"]["ddl_file"]).exists()

    # The real target database is untouched by rehearsal.
    target_schema = _schema(drill.db_path)
    assert "priority" not in target_schema
    assert "assignee" not in target_schema

    rehearsal_db = drill.records / plan["rehearsal"]["rehearsed_database"]
    assert rehearsal_db.exists()
    rehearsal = Database(str(rehearsal_db))
    try:
        rehearsal_schema = rehearsal.schema
        applied = [row["name"] for row in ms.ledger_rows(rehearsal)]
    finally:
        rehearsal.close()
    assert "priority" in rehearsal_schema
    assert "assignee" in rehearsal_schema
    assert "idx_work_orders_status" in rehearsal_schema
    assert applied == EXPECTED_ORDER

    # A second rehearsal to the same plan filename must not overwrite the plan.
    with pytest.raises(ms.SignoffError) as exc:
        ms.rehearse(
            db_path=drill.db_path,
            scripts_dir=drill.scripts,
            records_dir=drill.records,
            plan_filename="plan.json",
        )
    assert exc.value.code == "PLAN_ALREADY_EXISTS"


def test_approve_binds_current_schema_fingerprint_and_script_order(drill):
    plan, signoff = _sign_off(drill)
    ms.verify_record_integrity(signoff, "signoff_sha256", "sign-off")
    db = Database(str(drill.db_path))
    try:
        current_fp = ms.fingerprint_schema(db)["sha256"]
    finally:
        db.close()
    binding = signoff["approval_binding"]
    assert binding["schema_fingerprint"] == current_fp
    assert binding["schema_fingerprint"] == plan["baseline_schema"]["fingerprint"]
    assert binding["script_order"] == EXPECTED_ORDER
    assert binding["scripts_manifest_sha256"] == plan["scripts_manifest_sha256"]
    assert [step["sha256"] for step in binding["scripts"]] == [
        ms.sha256_bytes((drill.scripts / step["filename"]).read_bytes())
        for step in binding["scripts"]
    ]


def test_approve_refuses_when_schema_changed_since_rehearsal(drill):
    plan = ms.rehearse(
        db_path=drill.db_path, scripts_dir=drill.scripts, records_dir=drill.records
    )
    db = Database(str(drill.db_path))
    try:
        db.executescript(EXTERNAL_CHANGE_SQL)
    finally:
        db.close()
    with pytest.raises(ms.SignoffError) as exc:
        ms.approve(
            plan_path=drill.records / "plan.json",
            db_path=drill.db_path,
            scripts_dir=drill.scripts,
            signoff_path=drill.records / "signoff.json",
            approver="boss",
        )
    assert exc.value.code == "SCHEMA_CHANGED_SINCE_REHEARSAL"
    assert "source" in exc.value.details["schema_diff"]
    assert not (drill.records / "signoff.json").exists()


def test_happy_path_execute_applies_order_and_is_idempotent(drill):
    plan, signoff = _sign_off(drill)
    outcome = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
        executor="executor",
    )
    assert outcome.ok is True
    assert outcome.status == "completed"
    assert outcome.committed == EXPECTED_ORDER
    assert outcome.applied_this_run == EXPECTED_ORDER

    status = ms.get_status(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    assert status["all_applied"] is True
    assert status["drift"] is False
    assert (
        status["current_schema_fingerprint"]
        == plan["rehearsal"]["expected_schema"]["fingerprint"]
    )

    # Re-running with the same approved sign-off applies nothing new.
    again = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    assert again.ok is True
    assert again.applied_this_run == []
    assert again.committed == EXPECTED_ORDER


def test_drift_after_approval_dispositions_old_signoff_and_blocks(drill):
    _plan, signoff = _sign_off(drill)
    db = Database(str(drill.db_path))
    try:
        db.executescript(EXTERNAL_CHANGE_SQL)
    finally:
        db.close()

    with pytest.raises(ms.SignoffDriftError) as exc_info:
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )
    error = exc_info.value
    disposition = error.disposition["record"]
    assert error.code == "SCHEMA_DRIFT_REQUIRES_REVIEW"
    assert disposition["verdict"] == "DRIFTED_REQUIRES_REVIEW"
    assert disposition["disposition"] == "OLD_SIGNOFF_INVALIDATED_EXECUTION_BLOCKED"
    assert disposition["signoff_id"] == signoff["signoff_id"]
    assert disposition["phase"] == "pre_execution_baseline"
    assert Path(error.disposition["path"]).exists()
    assert (drill.records / disposition["schema_diff_file"]).exists()
    assert "idx_work_orders_source" in (
        drill.records / disposition["schema_diff_file"]
    ).read_text(encoding="utf-8")

    # Blocked before any migration step: no ledger rows, no migration columns.
    schema = _schema(drill.db_path)
    assert "source" in schema
    assert "priority" not in schema
    assert "assignee" not in schema
    db = Database(str(drill.db_path))
    try:
        assert ms.ledger_rows(db) == []
    finally:
        db.close()

    # The original sign-off file remains intact and verifiable.
    reloaded = ms.load_json(drill.records / "signoff-v1.json")
    ms.verify_record_integrity(reloaded, "signoff_sha256", "sign-off")

    # A second attempt with the same stale approval is blocked again and
    # writes another disposition record rather than silently proceeding.
    with pytest.raises(ms.SignoffDriftError):
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )
    assert len(list((drill.records / "dispositions").glob("*.json"))) == 2


def test_script_content_tamper_blocks_execution(drill):
    _plan, _signoff = _sign_off(drill)
    with (drill.scripts / "002_add_assignee.sql").open("a", encoding="utf-8") as handle:
        handle.write("-- undocumented last-minute edit\n")
    with pytest.raises(ms.ScriptManifestError) as exc:
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )
    assert exc.value.code == "SCRIPT_MANIFEST_MISMATCH"


def test_extra_script_changes_order_manifest_and_blocks(drill):
    _plan, _signoff = _sign_off(drill)
    (drill.scripts / "003_extra.sql").write_text(
        "CREATE INDEX idx_work_orders_status ON work_orders(status);\n",
        encoding="utf-8",
    )
    with pytest.raises(ms.ScriptManifestError):
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )


def test_tampered_signoff_record_fails_integrity(drill):
    _plan, _signoff = _sign_off(drill)
    signoff_path = drill.records / "signoff-v1.json"
    record = json.loads(signoff_path.read_text(encoding="utf-8"))
    record["approver"] = "impostor"
    signoff_path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ms.SignoffIntegrityError):
        ms.execute(
            db_path=drill.db_path,
            signoff_path=signoff_path,
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )


def test_failure_then_resume_uses_same_plan_and_only_pending_step(drill):
    plan, signoff = _sign_off(drill)
    plan_bytes_before = (drill.records / "plan.json").read_bytes()

    failed = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
        fault={"at": "002_add_assignee", "phase": "after_sql"},
    )
    assert failed.ok is False
    assert failed.status == "failed"
    assert failed.failed_step == "002_add_assignee"
    assert failed.committed == ["001_add_priority"]
    assert failed.error_type == "SimulatedStepFailure"

    partial_status = ms.get_status(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    assert partial_status["applied_names"] == ["001_add_priority"]
    assert partial_status["pending"] == ["002_add_assignee"]
    assert partial_status["drift"] is False

    # Step 002's SQL ran inside the failed transaction and was rolled back.
    partial_schema = _schema(drill.db_path)
    assert "priority" in partial_schema
    assert "assignee" not in partial_schema
    assert "idx_work_orders_status" not in partial_schema

    # Resume with the unchanged approval/plan applies only step 002.
    resumed = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
        executor="executor-resume",
    )
    assert resumed.ok is True
    assert resumed.applied_this_run == ["002_add_assignee"]
    assert resumed.committed == EXPECTED_ORDER

    final_status = ms.get_status(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    assert final_status["all_applied"] is True
    assert (
        final_status["current_schema_fingerprint"]
        == plan["rehearsal"]["expected_schema"]["fingerprint"]
    )

    # The original plan file was never rewritten.
    assert (drill.records / "plan.json").read_bytes() == plan_bytes_before
    ms.verify_record_integrity(
        ms.load_json(drill.records / "plan.json"), "plan_sha256", "plan"
    )

    events = ms.read_log(drill.records / "logs" / ms.LOG_FILENAME)
    failed_events = [e for e in events if e.get("event") == "step_failed"]
    committed = [e for e in events if e.get("event") == "step_committed"]
    assert len(failed_events) == 1
    assert failed_events[0]["step"] == "002_add_assignee"
    assert sum(1 for e in committed if e["step"] == "001_add_priority") == 1
    assert sum(1 for e in committed if e["step"] == "002_add_assignee") == 1
    failed_run = failed_events[0]["run_id"]
    commit_002_runs = [
        e["run_id"] for e in committed if e["step"] == "002_add_assignee"
    ]
    assert commit_002_runs != [failed_run]


def test_resume_detects_external_drift_after_partial_failure(drill):
    _plan, _signoff = _sign_off(drill)
    failed = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
        fault={"at": "002_add_assignee", "phase": "before_sql"},
    )
    assert failed.committed == ["001_add_priority"]

    # Another source changes the table while the recovery is pending.
    db = Database(str(drill.db_path))
    try:
        db.executescript("ALTER TABLE work_orders ADD COLUMN hotfix_note TEXT;")
    finally:
        db.close()

    with pytest.raises(ms.SignoffDriftError) as exc_info:
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )
    assert exc_info.value.disposition["record"]["phase"] == "resume_committed_prefix"
    db = Database(str(drill.db_path))
    try:
        assert [row["name"] for row in ms.ledger_rows(db)] == ["001_add_priority"]
    finally:
        db.close()


def test_re_rehearse_reapprove_and_reconcile_full_drift_loop(drill):
    plan_v1, signoff_v1 = _sign_off(drill)
    db = Database(str(drill.db_path))
    try:
        db.executescript(EXTERNAL_CHANGE_SQL)
    finally:
        db.close()
    with pytest.raises(ms.SignoffDriftError) as exc_info:
        ms.execute(
            db_path=drill.db_path,
            signoff_path=drill.records / "signoff-v1.json",
            plan_path=drill.records / "plan.json",
            records_dir=drill.records,
            scripts_dir=drill.scripts,
        )
    disposition_path = Path(exc_info.value.disposition["path"])

    plan_v2 = ms.rehearse(
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        records_dir=drill.records,
        created_by="reviewer",
        plan_filename="plan-rereview.json",
    )
    signoff_v2 = ms.approve(
        plan_path=drill.records / "plan-rereview.json",
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        signoff_path=drill.records / "signoff-v2.json",
        approver="reviewer-boss",
        replaces_signoff_path=drill.records / "signoff-v1.json",
    )
    assert signoff_v2["replaces_signoff_id"] == signoff_v1["signoff_id"]
    ms.resolve_disposition(
        disposition_path,
        new_signoff_id=signoff_v2["signoff_id"],
        note="re-reviewed against the external change",
    )

    outcome = ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v2.json",
        plan_path=drill.records / "plan-rereview.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    assert outcome.ok is True
    assert outcome.committed == EXPECTED_ORDER

    report = ms.reconcile_scenario(
        records_dir=drill.records,
        plan_path=drill.records / "plan-rereview.json",
        signoff_path=drill.records / "signoff-v2.json",
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        expect_disposition_signoff_id=signoff_v1["signoff_id"],
        resolved_disposition_id=json.loads(
            disposition_path.read_text(encoding="utf-8")
        )["disposition_id"],
    )
    failed_checks = [c for c in report["checks"] if not c["ok"]]
    assert report["overall_ok"] is True, failed_checks
    assert plan_v1["plan_id"] != plan_v2["plan_id"]


def test_reconcile_accepts_failure_recovery_evidence(drill):
    _plan, _signoff = _sign_off(drill)
    ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
        fault={"at": "002_add_assignee", "phase": "before_sql"},
    )
    ms.execute(
        db_path=drill.db_path,
        signoff_path=drill.records / "signoff-v1.json",
        plan_path=drill.records / "plan.json",
        records_dir=drill.records,
        scripts_dir=drill.scripts,
    )
    report = ms.reconcile_scenario(
        records_dir=drill.records,
        plan_path=drill.records / "plan.json",
        signoff_path=drill.records / "signoff-v1.json",
        db_path=drill.db_path,
        scripts_dir=drill.scripts,
        expect_failure_recovery=True,
    )
    failed_checks = [c for c in report["checks"] if not c["ok"]]
    assert report["overall_ok"] is True, failed_checks


def test_cli_full_happy_path_and_drift_exit_code(drill, capsys):
    rc = ms.main(
        [
            "rehearse", "--db", str(drill.db_path),
            "--scripts", str(drill.scripts), "--records", str(drill.records),
            "--by", "cli-maintainer",
        ]
    )
    assert rc == 0
    rehearse_output = json.loads(capsys.readouterr().out)
    assert rehearse_output["ok"] is True

    rc = ms.main(
        [
            "approve", "--plan", str(drill.records / "plan.json"),
            "--db", str(drill.db_path), "--scripts", str(drill.scripts),
            "--signoff", str(drill.records / "signoff.json"),
            "--approver", "cli-boss",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    rc = ms.main(
        [
            "execute", "--db", str(drill.db_path),
            "--signoff", str(drill.records / "signoff.json"),
            "--plan", str(drill.records / "plan.json"),
            "--records", str(drill.records),
            "--scripts", str(drill.scripts),
        ]
    )
    assert rc == 0
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["ok"] is True

    # Drift on a second database with its own records to exercise exit code 2.
    db2 = drill.tmp / "app2.db"
    Database(str(db2)).close()
    db = Database(str(db2))
    db.execute(
        "CREATE TABLE work_orders (id INTEGER PRIMARY KEY, title TEXT NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL)"
    )
    db.close()
    records2 = drill.tmp / "records2"
    records2.mkdir()
    rc = ms.main(
        [
            "rehearse", "--db", str(db2), "--scripts", str(drill.scripts),
            "--records", str(records2),
        ]
    )
    assert rc == 0
    capsys.readouterr()
    rc = ms.main(
        [
            "approve", "--plan", str(records2 / "plan.json"),
            "--db", str(db2), "--scripts", str(drill.scripts),
            "--signoff", str(records2 / "signoff.json"), "--approver", "b",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    db = Database(str(db2))
    db.executescript(EXTERNAL_CHANGE_SQL)
    db.close()
    rc = ms.main(
        [
            "execute", "--db", str(db2),
            "--signoff", str(records2 / "signoff.json"),
            "--plan", str(records2 / "plan.json"),
            "--records", str(records2), "--scripts", str(drill.scripts),
        ]
    )
    assert rc == ms.EXIT_DRIFT_BLOCKED
    err = capsys.readouterr().err
    assert "SCHEMA_DRIFT_REQUIRES_REVIEW" in err


def test_cli_fault_failure_returns_exit_code_1(drill, capsys):
    _sign_off(drill)
    rc = ms.main(
        [
            "execute", "--db", str(drill.db_path),
            "--signoff", str(drill.records / "signoff-v1.json"),
            "--plan", str(drill.records / "plan.json"),
            "--records", str(drill.records), "--scripts", str(drill.scripts),
            "--fault-at", "002_add_assignee", "--fault-phase", "after_sql",
        ]
    )
    assert rc == ms.EXIT_STEP_FAILED
    outcome = json.loads(capsys.readouterr().out)
    assert outcome["ok"] is False
    assert outcome["failed_step"] == "002_add_assignee"
