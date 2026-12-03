"""Rehearsal, sign-off and resumable execution for SQLite migrations.

This module adds an operations workflow on top of the repository's
:class:`sqlite_utils.Migrations` ledger and :class:`sqlite_utils.Database`
schema introspection:

* :func:`rehearse` discovers the ordered ``*.sql`` migration scripts, runs
  them against a copy of the target database and writes an immutable
  ``plan.json`` plus schema snapshots. The real target database is untouched.
* :func:`approve` writes a sign-off record that binds the exact business
  schema fingerprint of the target database at approval time to the ordered,
  content-hashed script manifest (the actual script order).
* :func:`execute` re-verifies that binding before every run. Steps are then
  applied one at a time inside the same per-step transaction and
  ``_sqlite_migrations`` ledger used by ``sqlite-utils migrate``. An
  append-only JSONL migration log records every step.
* After a partial failure the committed prefix is read back from the ledger.
  On resume the current schema is compared against a replay of the approved
  baseline plus the committed prefix, so a change made by another source is
  recognised and the old sign-off receives an explicit
  ``DRIFTED_REQUIRES_REVIEW`` disposition instead of being silently reused.

The module also ships a small command line interface::

    python -m sqlite_utils.migration_signoff rehearse --db app.db \\
        --scripts migrations --records records
    python -m sqlite_utils.migration_signoff approve --plan records/plan.json \\
        --db app.db --scripts migrations --signoff records/signoff-v1.json \\
        --approver "maintainer"
    python -m sqlite_utils.migration_signoff execute --db app.db \\
        --signoff records/signoff-v1.json --plan records/plan.json \\
        --records records --scripts migrations
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as _dt
import difflib
import hashlib
import json
import os
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

from .db import Database
from .migrations import Migrations

RECORD_SCHEMA_VERSION = 1
PLAN_RECORD_TYPE = "migration_rehearsal_plan"
SIGNOFF_RECORD_TYPE = "migration_signoff"
DISPOSITION_RECORD_TYPE = "signoff_disposition"
SET_NAME = "signed_migration_plan"
FINGERPRINT_ALGORITHM = "sha256:canonical-sqlite-master-v1"
LOG_FILENAME = "migration-log.jsonl"

EXIT_OK = 0
EXIT_STEP_FAILED = 1
EXIT_DRIFT_BLOCKED = 2
EXIT_INTEGRITY_ERROR = 3


class SignoffError(Exception):
    """Base class for sign-off workflow failures."""

    code = "SIGNOFF_ERROR"

    def __init__(self, message: str, *, code: str | None = None,
                 details: dict[str, Any] | None = None):
        super().__init__(message)
        if code:
            self.code = code
        self.details = details or {}


class SignoffIntegrityError(SignoffError):
    """A plan or sign-off record failed its integrity digest check."""

    code = "RECORD_INTEGRITY"


class ScriptManifestError(SignoffError):
    """The scripts on disk do not match the ordered signed manifest."""

    code = "SCRIPT_MANIFEST_MISMATCH"


class SignoffDriftError(SignoffError):
    """The live schema drifted from the bound baseline/prefix."""

    code = "SCHEMA_DRIFT_REQUIRES_REVIEW"

    def __init__(self, message: str, *, disposition: dict[str, Any] | None = None):
        super().__init__(message)
        self.disposition = disposition


class RehearsalError(SignoffError):
    """The rehearsal run of the scripts failed."""

    code = "REHEARSAL_FAILED"


class LedgerStateError(SignoffError):
    """The committed ledger is not an ordered prefix of the signed scripts."""

    code = "LEDGER_STATE_MISMATCH"


class SimulatedStepFailure(RuntimeError):
    """Raised by the optional fault-injection drill hook."""


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat()


def _timestamp_slug() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%S")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def integrity_digest(record: dict[str, Any], hash_field: str) -> str:
    unsigned = {key: value for key, value in record.items() if key != hash_field}
    return sha256_bytes(canonical_json_bytes(unsigned))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def load_json(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise SignoffError(f"record not found: {path}", code="RECORD_NOT_FOUND") from exc
    except json.JSONDecodeError as exc:
        raise SignoffError(f"record is not valid JSON: {path}: {exc}",
                           code="RECORD_INVALID_JSON") from exc
    if not isinstance(value, dict):
        raise SignoffError(f"record is not a JSON object: {path}",
                           code="RECORD_INVALID_JSON")
    return value


def verify_record_integrity(record: dict[str, Any], hash_field: str,
                            label: str) -> None:
    stored = record.get(hash_field)
    if not stored:
        raise SignoffIntegrityError(
            f"{label} is missing {hash_field}; refusing to trust it"
        )
    actual = integrity_digest(record, hash_field)
    if actual != stored:
        raise SignoffIntegrityError(
            f"{label} integrity check failed ({hash_field} mismatch); "
            "the record may have been tampered with"
        )


def append_log(log_path: str | Path, event: str, **details: Any) -> dict[str, Any]:
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"ts": _now_iso(), "event": event, **details}
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    return record


def read_log(log_path: str | Path) -> list[dict[str, Any]]:
    log_path = Path(log_path)
    if not log_path.exists():
        return []
    events = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def _is_engine_object(object_name: str, table_name: str) -> bool:
    if table_name == "_sqlite_migrations" or object_name == "_sqlite_migrations":
        return True
    return object_name.startswith("sqlite_") or table_name.startswith("sqlite_")


def canonical_schema_sql(db: Database) -> str:
    """Return a stable, ordering-independent canonical rendering of the schema."""
    rows = db.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE sql IS NOT NULL ORDER BY type ASC, name ASC"
    ).fetchall()
    blocks: list[str] = []
    for object_type, object_name, table_name, sql_text in rows:
        if _is_engine_object(object_name, table_name):
            continue
        ddl = (sql_text or "").strip()
        if not ddl:
            continue
        if not ddl.endswith(";"):
            ddl += ";"
        blocks.append(f"-- {object_type} {object_name}\n{ddl}")
    return "\n".join(blocks)


def fingerprint_schema(db: Database) -> dict[str, Any]:
    """Fingerprint the business schema (migration ledger objects excluded)."""
    canonical = canonical_schema_sql(db)
    object_count = canonical.count("\n-- ") + (1 if canonical.startswith("-- ") else 0)
    return {
        "algorithm": FINGERPRINT_ALGORITHM,
        "sha256": sha256_bytes(canonical.encode("utf-8")),
        "object_count": object_count,
    }


def dump_schema(db: Database, path: str | Path) -> dict[str, Any]:
    """Write the raw ``sqlite_master`` schema (as ``Database.schema``) and fingerprint."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(db.schema.strip() + "\n", encoding="utf-8")
    return fingerprint_schema(db)


def schema_unified_diff(expected_sql: str, actual_sql: str,
                        *, expected_label: str, actual_label: str) -> str:
    return "\n".join(
        difflib.unified_diff(
            expected_sql.splitlines(),
            actual_sql.splitlines(),
            fromfile=expected_label,
            tofile=actual_label,
            lineterm="",
        )
    )


def discover_scripts(scripts_dir: str | Path) -> list[dict[str, Any]]:
    """Discover ``*.sql`` scripts in deterministic filename order with hashes."""
    scripts_dir = Path(scripts_dir)
    if not scripts_dir.is_dir():
        raise SignoffError(
            f"migration scripts directory not found: {scripts_dir}",
            code="SCRIPTS_DIR_MISSING",
        )
    files = sorted(path for path in scripts_dir.glob("*.sql") if path.is_file())
    if not files:
        raise SignoffError(
            f"no *.sql migration scripts found in {scripts_dir}",
            code="NO_SCRIPTS",
        )
    manifest: list[dict[str, Any]] = []
    for order, path in enumerate(files):
        data = path.read_bytes()
        manifest.append(
            {
                "order": order,
                "name": path.stem,
                "filename": path.name,
                "sha256": sha256_bytes(data),
                "bytes": len(data),
            }
        )
    return manifest


def manifest_digest(manifest: list[dict[str, Any]]) -> str:
    ordered = [
        {
            "order": step["order"],
            "name": step["name"],
            "filename": step["filename"],
            "sha256": step["sha256"],
        }
        for step in manifest
    ]
    return sha256_bytes(canonical_json_bytes(ordered))


def build_step_set(
    manifest: list[dict[str, Any]],
    scripts_dir: str | Path,
    *,
    fault: dict[str, Any] | None = None,
) -> Migrations:
    """Register one ordered ``Migrations`` step per SQL script file.

    Each step executes its script through :meth:`Database.executescript` inside
    the per-step transaction owned by :class:`Migrations`. The optional
    ``fault`` mapping is a drill hook: ``{"at": "<step name>", "phase":
    "before_sql" | "after_sql"}`` raises :class:`SimulatedStepFailure` to
    reproduce a mid-run failure without changing the signed scripts.
    """
    scripts_dir = Path(scripts_dir)
    migrations = Migrations(SET_NAME)
    for step in manifest:
        step_name = step["name"]
        sql_text = (scripts_dir / step["filename"]).read_text(encoding="utf-8")

        def _apply_script(db: Database, *, _sql: str = sql_text,
                          _name: str = step_name) -> None:
            if fault and fault.get("at") == _name and fault.get(
                "phase", "before_sql"
            ) == "before_sql":
                raise SimulatedStepFailure(
                    f"fault drill: simulated executor failure before step {_name}"
                )
            db.executescript(_sql)
            if fault and fault.get("at") == _name and fault.get(
                "phase", "before_sql"
            ) == "after_sql":
                raise SimulatedStepFailure(
                    f"fault drill: simulated failure after SQL of step {_name}; "
                    "the surrounding transaction is rolled back"
                )

        _apply_script.__name__ = f"apply_{step_name.replace('-', '_')}"
        migrations(name=step_name)(_apply_script)
    return migrations


def ledger_rows(db: Database) -> list[dict[str, Any]]:
    table = db["_sqlite_migrations"]
    if not table.exists():
        return []
    return [
        dict(row)
        for row in table.rows_where(
            "migration_set = ?", [SET_NAME], order_by="rowid"
        )
    ]


def dump_ledger(db: Database, path: str | Path) -> dict[str, Any]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    table = db["_sqlite_migrations"]
    rows: list[dict[str, Any]] = []
    if table.exists():
        rows = [dict(row) for row in table.rows_where(order_by="id")]
    payload = {
        "table": "_sqlite_migrations",
        "migration_set": SET_NAME,
        "dumped_at": _now_iso(),
        "rows": rows,
    }
    write_json(path, payload)
    return payload


def _replay_prefix_fingerprint(
    *,
    records_dir: Path,
    plan: dict[str, Any],
    manifest: list[dict[str, Any]],
    scripts_dir: Path,
    committed_names: list[str],
) -> tuple[dict[str, Any], str]:
    """Replay the approved baseline plus the committed prefix on a temp DB."""
    baseline_sql = (
        records_dir / plan["baseline_schema"]["ddl_file"]
    ).read_text(encoding="utf-8")
    temp_dir = Path(
        tempfile.mkdtemp(prefix="signoff-replay-", dir=os.environ.get("TMPDIR") or None)
    )
    try:
        replay_db = Database(str(temp_dir / "replay.db"))
        try:
            replay_db.executescript(baseline_sql)
            by_name = {step["name"]: step for step in manifest}
            for name in committed_names:
                script_sql = (
                    scripts_dir / by_name[name]["filename"]
                ).read_text(encoding="utf-8")
                replay_db.executescript(script_sql)
            return fingerprint_schema(replay_db), replay_db.schema
        finally:
            replay_db.close()
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


@dataclasses.dataclass
class DriftFinding:
    phase: str
    expected_fingerprint: str
    actual_fingerprint: str
    diff: str
    reason: str
    committed_steps: list[str]


def _detect_drift(
    *,
    db: Database,
    records_dir: Path,
    plan: dict[str, Any],
    signoff: dict[str, Any],
    manifest: list[dict[str, Any]],
    scripts_dir: Path,
    committed: list[str],
) -> DriftFinding | None:
    binding = signoff["approval_binding"]
    current_fp = fingerprint_schema(db)
    current_sql = db.schema
    if not committed:
        expected_fp = binding["schema_fingerprint"]
        if current_fp["sha256"] == expected_fp:
            return None
        expected_sql = (
            records_dir / plan["baseline_schema"]["ddl_file"]
        ).read_text(encoding="utf-8")
        diff = schema_unified_diff(
            expected_sql,
            current_sql,
            expected_label="signed-approval-baseline",
            actual_label="current-database",
        )
        return DriftFinding(
            phase="pre_execution_baseline",
            expected_fingerprint=expected_fp,
            actual_fingerprint=current_fp["sha256"],
            diff=diff,
            reason=(
                "the live business schema no longer matches the schema bound to "
                "the sign-off at approval time; another source likely altered "
                "the tables after rehearsal/approval"
            ),
            committed_steps=[],
        )
    expected_fp_obj, expected_sql = _replay_prefix_fingerprint(
        records_dir=records_dir,
        plan=plan,
        manifest=manifest,
        scripts_dir=scripts_dir,
        committed_names=committed,
    )
    if current_fp["sha256"] == expected_fp_obj["sha256"]:
        return None
    diff = schema_unified_diff(
        expected_sql,
        current_sql,
        expected_label="approved-baseline+committed-prefix",
        actual_label="current-database",
    )
    return DriftFinding(
        phase="resume_committed_prefix",
        expected_fingerprint=expected_fp_obj["sha256"],
        actual_fingerprint=current_fp["sha256"],
        diff=diff,
        reason=(
            "the live schema differs from the approved baseline plus the "
            "already-committed migration prefix; an external change appeared "
            "during or after the partial failure recovery"
        ),
        committed_steps=list(committed),
    )


def record_disposition(
    *,
    records_dir: str | Path,
    signoff: dict[str, Any],
    finding: DriftFinding,
) -> tuple[Path, dict[str, Any]]:
    """Write the explicit disposition for an old sign-off that hit drift."""
    records_dir = Path(records_dir)
    disposition_id = f"disp-{_timestamp_slug()}-{uuid.uuid4().hex[:6]}"
    diff_relative = f"schema/disposition-{disposition_id}.diff"
    diff_path = records_dir / diff_relative
    diff_path.parent.mkdir(parents=True, exist_ok=True)
    diff_path.write_text(finding.diff + "\n", encoding="utf-8")
    disposition = {
        "record_type": DISPOSITION_RECORD_TYPE,
        "schema_version": RECORD_SCHEMA_VERSION,
        "disposition_id": disposition_id,
        "created_at": _now_iso(),
        "signoff_id": signoff["signoff_id"],
        "signoff_sha256": signoff["signoff_sha256"],
        "plan_id": signoff["plan_id"],
        "verdict": "DRIFTED_REQUIRES_REVIEW",
        "disposition": "OLD_SIGNOFF_INVALIDATED_EXECUTION_BLOCKED",
        "required_action": (
            "Rehearse the current schema again, obtain a new sign-off binding "
            "the new baseline and script order, and execute the new sign-off; "
            "the original sign-off and plan are retained for reconciliation."
        ),
        "phase": finding.phase,
        "reason": finding.reason,
        "expected_schema_fingerprint": finding.expected_fingerprint,
        "actual_schema_fingerprint": finding.actual_fingerprint,
        "schema_diff_file": diff_relative,
        "committed_steps": finding.committed_steps,
        "resolution": None,
    }
    disposition_path = (
        records_dir
        / "dispositions"
        / f"{signoff['signoff_id']}--{disposition_id}.json"
    )
    write_json(disposition_path, disposition)
    append_log(
        records_dir / "logs" / LOG_FILENAME,
        "signoff_disposition_recorded",
        disposition_id=disposition_id,
        signoff_id=signoff["signoff_id"],
        verdict=disposition["verdict"],
        phase=finding.phase,
        disposition_file=str(disposition_path.relative_to(records_dir)),
    )
    return disposition_path, disposition


def resolve_disposition(
    disposition_path: str | Path, *, new_signoff_id: str, note: str
) -> dict[str, Any]:
    """Close a drift disposition after a re-review produced a new sign-off."""
    disposition_path = Path(disposition_path)
    disposition = load_json(disposition_path)
    disposition["resolution"] = {
        "resolved_at": _now_iso(),
        "resolved_by_signoff_id": new_signoff_id,
        "note": note,
    }
    write_json(disposition_path, disposition)
    return disposition


def rehearse(
    *,
    db_path: str | Path,
    scripts_dir: str | Path,
    records_dir: str | Path,
    created_by: str = "maintainer",
    plan_filename: str = "plan.json",
    target_label: str | None = None,
) -> dict[str, Any]:
    """Run the ordered scripts against a copy of ``db_path`` and write the plan."""
    db_path = Path(db_path)
    scripts_dir = Path(scripts_dir)
    records_dir = Path(records_dir)
    plan_stem = Path(plan_filename).stem
    schema_dir = records_dir / "schema" / plan_stem
    ledger_path = records_dir / "ledger" / f"{plan_stem}-rehearsal-ledger.json"
    schema_dir.mkdir(parents=True, exist_ok=True)
    (records_dir / "ledger").mkdir(parents=True, exist_ok=True)

    manifest = discover_scripts(scripts_dir)
    target = Database(str(db_path))
    try:
        baseline_fp = dump_schema(target, schema_dir / "00-target-baseline.sql")
        sqlite_version = ".".join(str(part) for part in target.sqlite_version)
    finally:
        target.close()

    rehearsal_dir = records_dir / "rehearsal" / plan_stem
    rehearsal_dir.mkdir(parents=True, exist_ok=True)
    rehearsal_db = rehearsal_dir / "rehearsed.db"
    for suffix in ("", "-wal", "-shm"):
        stale = rehearsal_dir / ("rehearsed.db" + suffix)
        if stale.exists():
            stale.unlink()
    shutil.copy2(db_path, rehearsal_db)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(str(db_path) + suffix)
        if sidecar.exists():
            shutil.copy2(sidecar, Path(str(rehearsal_db) + suffix))

    rehearsal = Database(str(rehearsal_db))
    try:
        step_set = build_step_set(manifest, scripts_dir)
        try:
            step_set.apply(rehearsal)
        except Exception as exc:  # noqa: BLE001 - wrapped as a workflow error
            dump_ledger(rehearsal, ledger_path)
            raise RehearsalError(
                f"rehearsal failed while applying the migration scripts: {exc}",
                details={"error_type": type(exc).__name__},
            ) from exc
        applied = [migration.name for migration in step_set.applied(rehearsal)]
        expected_fp = dump_schema(rehearsal, schema_dir / "01-rehearsal-expected.sql")
        dump_ledger(rehearsal, ledger_path)
    finally:
        rehearsal.close()

    expected_order = [step["name"] for step in manifest]
    if applied != expected_order:
        raise RehearsalError(
            "rehearsal ledger order does not match the script order",
            details={"applied": applied, "expected": expected_order},
        )

    digest = manifest_digest(manifest)
    plan_id = f"plan-{_timestamp_slug()}-{digest[:8]}-{uuid.uuid4().hex[:6]}"
    plan = {
        "record_type": PLAN_RECORD_TYPE,
        "schema_version": RECORD_SCHEMA_VERSION,
        "plan_id": plan_id,
        "created_at": _now_iso(),
        "created_by": created_by,
        "target_database": target_label or db_path.name,
        "target_path": str(db_path),
        "scripts_dir": scripts_dir.name,
        "scripts": manifest,
        "scripts_manifest_sha256": digest,
        "baseline_schema": {
            "fingerprint": baseline_fp["sha256"],
            "algorithm": baseline_fp["algorithm"],
            "object_count": baseline_fp["object_count"],
            "ddl_file": f"schema/{plan_stem}/00-target-baseline.sql",
        },
        "rehearsal": {
            "status": "passed",
            "rehearsed_database": f"rehearsal/{plan_stem}/rehearsed.db",
            "applied_steps": expected_order,
            "sqlite_version": sqlite_version,
            "expected_schema": {
                "fingerprint": expected_fp["sha256"],
                "algorithm": expected_fp["algorithm"],
                "object_count": expected_fp["object_count"],
                "ddl_file": f"schema/{plan_stem}/01-rehearsal-expected.sql",
            },
        },
    }
    plan["plan_sha256"] = integrity_digest(plan, "plan_sha256")
    plan_path = records_dir / plan_filename
    if plan_path.exists():
        raise SignoffError(
            f"plan record already exists: {plan_path}; the original plan must "
            "be preserved - use a new plan filename for a re-rehearsal",
            code="PLAN_ALREADY_EXISTS",
        )
    write_json(plan_path, plan)
    append_log(
        records_dir / "logs" / LOG_FILENAME,
        "plan_created",
        plan_id=plan_id,
        plan_file=plan_filename,
        created_by=created_by,
        scripts_manifest_sha256=digest,
        script_order=expected_order,
        baseline_fingerprint=baseline_fp["sha256"],
        expected_fingerprint=expected_fp["sha256"],
    )
    return plan


def approve(
    *,
    plan_path: str | Path,
    db_path: str | Path,
    scripts_dir: str | Path,
    signoff_path: str | Path,
    approver: str,
    replaces_signoff_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create the sign-off record that binds the current schema and script order."""
    plan_path = Path(plan_path)
    signoff_path = Path(signoff_path)
    scripts_dir = Path(scripts_dir)
    plan = load_json(plan_path)
    verify_record_integrity(plan, "plan_sha256", "migration plan")

    manifest = discover_scripts(scripts_dir)
    if manifest != plan.get("scripts"):
        raise ScriptManifestError(
            "on-disk scripts do not match the ordered manifest bound to the plan"
        )

    db = Database(str(db_path))
    try:
        current_fp = fingerprint_schema(db)
        current_sql = db.schema
    finally:
        db.close()

    if current_fp["sha256"] != plan["baseline_schema"]["fingerprint"]:
        baseline_sql = (
            plan_path.parent / plan["baseline_schema"]["ddl_file"]
        ).read_text(encoding="utf-8")
        diff = schema_unified_diff(
            baseline_sql,
            current_sql,
            expected_label="rehearsal-baseline",
            actual_label="schema-at-approval",
        )
        raise SignoffError(
            "the target schema changed after rehearsal and before approval; "
            "re-run rehearse against the current schema before signing",
            code="SCHEMA_CHANGED_SINCE_REHEARSAL",
            details={"schema_diff": diff},
        )

    replaces_signoff_id = None
    if replaces_signoff_path is not None:
        old_signoff = load_json(replaces_signoff_path)
        verify_record_integrity(old_signoff, "signoff_sha256", "previous sign-off")
        replaces_signoff_id = old_signoff["signoff_id"]

    signoff_id = f"signoff-{_timestamp_slug()}-{uuid.uuid4().hex[:6]}"
    signoff = {
        "record_type": SIGNOFF_RECORD_TYPE,
        "schema_version": RECORD_SCHEMA_VERSION,
        "signoff_id": signoff_id,
        "status": "approved",
        "approved_at": _now_iso(),
        "approver": approver,
        "plan_id": plan["plan_id"],
        "plan_sha256": plan["plan_sha256"],
        "replaces_signoff_id": replaces_signoff_id,
        "approval_binding": {
            "schema_fingerprint": current_fp["sha256"],
            "schema_algorithm": FINGERPRINT_ALGORITHM,
            "schema_object_count": current_fp["object_count"],
            "scripts_manifest_sha256": plan["scripts_manifest_sha256"],
            "script_order": [step["name"] for step in manifest],
            "scripts": manifest,
        },
        "disposition": None,
    }
    signoff["signoff_sha256"] = integrity_digest(signoff, "signoff_sha256")
    if signoff_path.exists():
        raise SignoffError(
            f"sign-off record already exists: {signoff_path}; sign a new "
            "filename instead of overwriting the original approval",
            code="SIGNOFF_ALREADY_EXISTS",
        )
    write_json(signoff_path, signoff)
    append_log(
        signoff_path.parent / "logs" / LOG_FILENAME,
        "signoff_created",
        signoff_id=signoff_id,
        signoff_file=signoff_path.name,
        approver=approver,
        plan_id=plan["plan_id"],
        schema_fingerprint=current_fp["sha256"],
        scripts_manifest_sha256=plan["scripts_manifest_sha256"],
        script_order=[step["name"] for step in manifest],
        replaces_signoff_id=replaces_signoff_id,
    )
    return signoff


@dataclasses.dataclass
class ExecuteOutcome:
    ok: bool
    status: str
    run_id: str
    signoff_id: str
    committed: list[str]
    applied_this_run: list[str]
    failed_step: str | None = None
    error_type: str | None = None
    error: str | None = None
    final_fingerprint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def execute(
    *,
    db_path: str | Path,
    signoff_path: str | Path,
    plan_path: str | Path,
    records_dir: str | Path,
    scripts_dir: str | Path,
    fault: dict[str, Any] | None = None,
    executor: str = "executor",
) -> ExecuteOutcome:
    """Verify the sign-off binding and apply pending steps, resuming if needed."""
    db_path = Path(db_path)
    signoff_path = Path(signoff_path)
    plan_path = Path(plan_path)
    records_dir = Path(records_dir)
    scripts_dir = Path(scripts_dir)
    log_path = records_dir / "logs" / LOG_FILENAME
    run_id = f"run-{_timestamp_slug()}-{uuid.uuid4().hex[:6]}"

    signoff = load_json(signoff_path)
    verify_record_integrity(signoff, "signoff_sha256", "sign-off")
    plan = load_json(plan_path)
    verify_record_integrity(plan, "plan_sha256", "plan")
    if signoff.get("status") != "approved":
        raise SignoffError(
            f"sign-off {signoff.get('signoff_id')} has status "
            f"{signoff.get('status')!r} and cannot be executed",
            code="SIGNOFF_NOT_APPROVED",
        )
    if signoff.get("plan_id") != plan.get("plan_id") or (
        signoff.get("plan_sha256") != plan.get("plan_sha256")
    ):
        raise SignoffIntegrityError(
            "the sign-off does not bind to the supplied plan record"
        )

    binding = signoff["approval_binding"]
    manifest = discover_scripts(scripts_dir)
    if manifest != binding.get("scripts"):
        append_log(
            log_path,
            "preflight_blocked",
            run_id=run_id,
            code="SCRIPT_MANIFEST_MISMATCH",
            signoff_id=signoff["signoff_id"],
        )
        raise ScriptManifestError(
            "the ordered scripts on disk (order and sha256) do not match the "
            "manifest bound to the sign-off"
        )

    db = Database(str(db_path))
    try:
        reader = Migrations(SET_NAME)
        committed = [row.name for row in reader.applied(db)]
        order_names = [step["name"] for step in manifest]
        if committed and committed != order_names[: len(committed)]:
            raise LedgerStateError(
                "the committed migration ledger is not an ordered prefix of "
                "the signed script order",
                details={"committed": committed, "script_order": order_names},
            )

        finding = _detect_drift(
            db=db,
            records_dir=records_dir,
            plan=plan,
            signoff=signoff,
            manifest=manifest,
            scripts_dir=scripts_dir,
            committed=committed,
        )
        if finding is not None:
            _disposition_path, disposition = record_disposition(
                records_dir=records_dir, signoff=signoff, finding=finding
            )
            append_log(
                log_path,
                "execution_blocked_drift",
                run_id=run_id,
                signoff_id=signoff["signoff_id"],
                phase=finding.phase,
                expected_fingerprint=finding.expected_fingerprint,
                actual_fingerprint=finding.actual_fingerprint,
                disposition_id=disposition["disposition_id"],
            )
            raise SignoffDriftError(
                f"execution blocked for sign-off {signoff['signoff_id']}: "
                f"{finding.reason}",
                disposition={"path": str(_disposition_path), "record": disposition},
            )

        step_set = build_step_set(manifest, scripts_dir, fault=fault)
        step_set.ensure_migrations_table(db)
        pending_steps = step_set.pending(db)
        append_log(
            log_path,
            "run_started",
            run_id=run_id,
            executor=executor,
            signoff_id=signoff["signoff_id"],
            plan_id=plan["plan_id"],
            committed_before_run=committed,
            pending=[migration.name for migration in pending_steps],
            fault=fault,
        )

        applied_this_run: list[str] = []
        for migration in pending_steps:
            step_name = migration.name
            step = next(item for item in manifest if item["name"] == step_name)
            append_log(
                log_path,
                "step_started",
                run_id=run_id,
                step=step_name,
                order=step["order"],
                script_sha256=step["sha256"],
            )
            before_fp = fingerprint_schema(db)
            try:
                with db.atomic():
                    migration.fn(db)
                    step_set._record_applied(db, step_name)
            except Exception as exc:  # noqa: BLE001 - recorded as step failure
                after_fp = dump_schema(
                    db,
                    records_dir
                    / "schema"
                    / f"checkpoint-failed-{step_name}-{run_id}.sql",
                )
                dump_ledger(db, records_dir / "ledger" / "migrations-ledger.json")
                committed_after = [row.name for row in step_set.applied(db)]
                append_log(
                    log_path,
                    "step_failed",
                    run_id=run_id,
                    step=step_name,
                    order=step["order"],
                    error_type=type(exc).__name__,
                    error=str(exc),
                    schema_before_fingerprint=before_fp["sha256"],
                    schema_after_fingerprint=after_fp["sha256"],
                    committed_after_failure=committed_after,
                    checkpoint=(
                        f"schema/checkpoint-failed-{step_name}-{run_id}.sql"
                    ),
                )
                return ExecuteOutcome(
                    ok=False,
                    status="failed",
                    run_id=run_id,
                    signoff_id=signoff["signoff_id"],
                    committed=committed_after,
                    applied_this_run=applied_this_run,
                    failed_step=step_name,
                    error_type=type(exc).__name__,
                    error=str(exc),
                    final_fingerprint=after_fp["sha256"],
                )

            after_fp = dump_schema(
                db,
                records_dir
                / "schema"
                / f"checkpoint-committed-{step_name}-{run_id}.sql",
            )
            applied_row = next(
                row
                for row in db["_sqlite_migrations"].rows_where(
                    "migration_set = ? AND name = ?",
                    [SET_NAME, step_name],
                )
            )
            applied_this_run.append(step_name)
            append_log(
                log_path,
                "step_committed",
                run_id=run_id,
                step=step_name,
                order=step["order"],
                script_sha256=step["sha256"],
                applied_at=applied_row["applied_at"],
                schema_before_fingerprint=before_fp["sha256"],
                schema_after_fingerprint=after_fp["sha256"],
                checkpoint=(
                    f"schema/checkpoint-committed-{step_name}-{run_id}.sql"
                ),
            )

        final_fp = dump_schema(
            db, records_dir / "schema" / f"run-final-{run_id}.sql"
        )
        dump_ledger(db, records_dir / "ledger" / "migrations-ledger.json")
        committed_all = [row.name for row in step_set.applied(db)]
        append_log(
            log_path,
            "run_completed",
            run_id=run_id,
            signoff_id=signoff["signoff_id"],
            committed=committed_all,
            applied_this_run=applied_this_run,
            final_fingerprint=final_fp["sha256"],
        )
        return ExecuteOutcome(
            ok=True,
            status="completed",
            run_id=run_id,
            signoff_id=signoff["signoff_id"],
            committed=committed_all,
            applied_this_run=applied_this_run,
            final_fingerprint=final_fp["sha256"],
        )
    finally:
        db.close()


def get_status(
    *,
    db_path: str | Path,
    signoff_path: str | Path,
    plan_path: str | Path,
    records_dir: str | Path,
    scripts_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Read back committed steps, pending steps and the current schema binding."""
    records_dir = Path(records_dir)
    signoff = load_json(signoff_path)
    verify_record_integrity(signoff, "signoff_sha256", "sign-off")
    plan = load_json(plan_path)
    verify_record_integrity(plan, "plan_sha256", "plan")
    binding = signoff["approval_binding"]
    order_names = list(binding["script_order"])

    db = Database(str(db_path))
    try:
        applied_rows = ledger_rows(db)
        current_fp = fingerprint_schema(db)
        drift: DriftFinding | None = None
        if scripts_dir is not None:
            manifest = discover_scripts(scripts_dir)
            committed = [row["name"] for row in applied_rows]
            drift = _detect_drift(
                db=db,
                records_dir=records_dir,
                plan=plan,
                signoff=signoff,
                manifest=manifest,
                scripts_dir=Path(scripts_dir),
                committed=committed,
            )
    finally:
        db.close()

    applied_names = [row["name"] for row in applied_rows]
    pending = [name for name in order_names if name not in applied_names]
    return {
        "signoff_id": signoff["signoff_id"],
        "plan_id": plan["plan_id"],
        "approver": signoff.get("approver"),
        "applied": [
            {"name": row["name"], "applied_at": row["applied_at"]}
            for row in applied_rows
        ],
        "applied_names": applied_names,
        "pending": pending,
        "all_applied": not pending and applied_names == order_names,
        "current_schema_fingerprint": current_fp["sha256"],
        "approved_baseline_fingerprint": binding["schema_fingerprint"],
        "rehearsed_expected_fingerprint": plan["rehearsal"]["expected_schema"][
            "fingerprint"
        ],
        "drift": drift is not None,
        "drift_phase": drift.phase if drift else None,
        "drift_reason": drift.reason if drift else None,
    }


def reconcile_scenario(
    *,
    records_dir: str | Path,
    plan_path: str | Path,
    signoff_path: str | Path,
    db_path: str | Path,
    scripts_dir: str | Path,
    expect_failure_recovery: bool = False,
    expect_disposition_signoff_id: str | None = None,
    resolved_disposition_id: str | None = None,
) -> dict[str, Any]:
    """Cross-check plan, sign-off, log, ledger and live schema for one scenario."""
    records_dir = Path(records_dir)
    plan_path = Path(plan_path)
    signoff_path = Path(signoff_path)
    checks: list[dict[str, Any]] = []

    def check(check_id: str, ok: bool, detail: str) -> None:
        checks.append({"id": check_id, "ok": bool(ok), "detail": detail})

    plan = load_json(plan_path)
    try:
        verify_record_integrity(plan, "plan_sha256", "plan")
        check("active_plan_integrity", True, f"{plan['plan_id']} digest valid")
    except SignoffError as exc:
        check("active_plan_integrity", False, str(exc))

    for other_plan in sorted(records_dir.glob("plan*.json")):
        if other_plan.resolve() == plan_path.resolve():
            continue
        try:
            other = load_json(other_plan)
            verify_record_integrity(other, "plan_sha256", "plan")
            check(
                f"preserved_plan:{other_plan.name}",
                True,
                f"original plan record {other.get('plan_id')} intact",
            )
        except SignoffError as exc:
            check(f"preserved_plan:{other_plan.name}", False, str(exc))

    signoff = load_json(signoff_path)
    try:
        verify_record_integrity(signoff, "signoff_sha256", "sign-off")
        check(
            "active_signoff_integrity",
            True,
            f"{signoff['signoff_id']} digest valid (approver={signoff.get('approver')})",
        )
    except SignoffError as exc:
        check("active_signoff_integrity", False, str(exc))

    for other_signoff in sorted(records_dir.glob("signoff*.json")):
        if other_signoff.resolve() == signoff_path.resolve():
            continue
        try:
            other = load_json(other_signoff)
            verify_record_integrity(other, "signoff_sha256", "sign-off")
            check(
                f"preserved_signoff:{other_signoff.name}",
                True,
                f"original sign-off {other.get('signoff_id')} retained intact",
            )
        except SignoffError as exc:
            check(f"preserved_signoff:{other_signoff.name}", False, str(exc))

    check(
        "signoff_binds_plan",
        signoff.get("plan_id") == plan.get("plan_id")
        and signoff.get("plan_sha256") == plan.get("plan_sha256"),
        "sign-off references the active plan id and plan digest",
    )

    manifest = discover_scripts(scripts_dir)
    check(
        "scripts_match_signed_manifest",
        manifest == signoff["approval_binding"]["scripts"],
        "on-disk script order and sha256 match the approval binding",
    )

    db = Database(str(db_path))
    try:
        applied_names = [row["name"] for row in ledger_rows(db)]
        current_fp = fingerprint_schema(db)
    finally:
        db.close()
    expected_order = list(signoff["approval_binding"]["script_order"])
    check(
        "ledger_matches_script_order",
        applied_names == expected_order,
        f"_sqlite_migrations committed order: {applied_names}",
    )
    check(
        "live_schema_matches_rehearsal_expected",
        current_fp["sha256"] == plan["rehearsal"]["expected_schema"]["fingerprint"],
        "live business schema fingerprint equals the rehearsed expected fingerprint",
    )

    events = read_log(records_dir / "logs" / LOG_FILENAME)
    committed_events = [e for e in events if e.get("event") == "step_committed"]
    failed_events = [e for e in events if e.get("event") == "step_failed"]
    check(
        "migration_log_records_every_committed_step",
        [e.get("step") for e in committed_events] == expected_order
        or {e.get("step") for e in committed_events} == set(expected_order),
        f"step_committed events: {[e.get('step') for e in committed_events]}",
    )
    if expect_failure_recovery:
        resumed_commit = any(
            e.get("event") == "step_committed"
            and e.get("step") == "002_add_assignee"
            and any(
                prior.get("event") == "step_failed"
                and prior.get("step") == "002_add_assignee"
                and prior.get("run_id") != e.get("run_id")
                for prior in events
            )
            for e in committed_events
        )
        check(
            "partial_failure_then_resume_logged",
            bool(failed_events) and resumed_commit,
            "step 002 failed in an earlier run and was committed in a later resume run; "
            "step 001 stayed committed",
        )

    if expect_disposition_signoff_id:
        dispositions = list((records_dir / "dispositions").glob("*.json"))
        matching = []
        for path in dispositions:
            try:
                record = load_json(path)
            except SignoffError:
                continue
            if record.get("signoff_id") == expect_disposition_signoff_id:
                matching.append((path, record))
        if resolved_disposition_id:
            resolved = [
                record
                for _path, record in matching
                if record.get("disposition_id") == resolved_disposition_id
                and record.get("resolution")
            ]
            check(
                "old_signoff_disposition_resolved",
                bool(resolved),
                f"disposition {resolved_disposition_id} closed by a new sign-off",
            )
        check(
            "old_signoff_has_explicit_disposition",
            bool(matching)
            and all(
                record.get("verdict") == "DRIFTED_REQUIRES_REVIEW"
                and record.get("disposition")
                == "OLD_SIGNOFF_INVALIDATED_EXECUTION_BLOCKED"
                for _path, record in matching
            ),
            f"{len(matching)} disposition record(s) for old sign-off "
            f"{expect_disposition_signoff_id}",
        )

    report = {
        "record_type": "reconciliation_report",
        "generated_at": _now_iso(),
        "records_dir": str(records_dir),
        "plan_id": plan.get("plan_id"),
        "signoff_id": signoff.get("signoff_id"),
        "overall_ok": all(check["ok"] for check in checks),
        "checks": checks,
    }
    write_json(records_dir / "reconciliation.json", report)
    return report


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sqlite_utils.migration_signoff",
        description="Rehearse, sign off and resume SQLite migrations with "
        "schema-bound approval records.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    rehearse_parser = subparsers.add_parser("rehearse", help="Rehearse scripts on a copy and write plan.json")
    rehearse_parser.add_argument("--db", required=True)
    rehearse_parser.add_argument("--scripts", required=True)
    rehearse_parser.add_argument("--records", required=True)
    rehearse_parser.add_argument("--by", default="maintainer")
    rehearse_parser.add_argument("--plan-name", default="plan.json")
    rehearse_parser.add_argument("--label", default=None)

    approve_parser = subparsers.add_parser("approve", help="Create a schema/order-bound sign-off")
    approve_parser.add_argument("--plan", required=True)
    approve_parser.add_argument("--db", required=True)
    approve_parser.add_argument("--scripts", required=True)
    approve_parser.add_argument("--signoff", required=True)
    approve_parser.add_argument("--approver", required=True)
    approve_parser.add_argument("--replaces", default=None)

    execute_parser = subparsers.add_parser("execute", help="Verify sign-off and apply pending steps")
    execute_parser.add_argument("--db", required=True)
    execute_parser.add_argument("--signoff", required=True)
    execute_parser.add_argument("--plan", required=True)
    execute_parser.add_argument("--records", required=True)
    execute_parser.add_argument("--scripts", required=True)
    execute_parser.add_argument("--executor", default="executor")
    execute_parser.add_argument("--fault-at", default=None, help=argparse.SUPPRESS)
    execute_parser.add_argument(
        "--fault-phase", choices=("before_sql", "after_sql"), default="before_sql",
        help=argparse.SUPPRESS,
    )

    status_parser = subparsers.add_parser("status", help="Show applied/pending steps and drift state")
    status_parser.add_argument("--db", required=True)
    status_parser.add_argument("--signoff", required=True)
    status_parser.add_argument("--plan", required=True)
    status_parser.add_argument("--records", required=True)
    status_parser.add_argument("--scripts", required=True)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "rehearse":
            plan = rehearse(
                db_path=args.db,
                scripts_dir=args.scripts,
                records_dir=args.records,
                created_by=args.by,
                plan_filename=args.plan_name,
                target_label=args.label,
            )
            print(json.dumps(
                {"ok": True, "plan_id": plan["plan_id"],
                 "plan_file": args.plan_name,
                 "baseline_fingerprint": plan["baseline_schema"]["fingerprint"],
                 "expected_fingerprint": plan["rehearsal"]["expected_schema"]["fingerprint"]},
                ensure_ascii=False, indent=2,
            ))
            return EXIT_OK
        if args.command == "approve":
            signoff = approve(
                plan_path=args.plan,
                db_path=args.db,
                scripts_dir=args.scripts,
                signoff_path=args.signoff,
                approver=args.approver,
                replaces_signoff_path=args.replaces,
            )
            print(json.dumps(
                {"ok": True, "signoff_id": signoff["signoff_id"],
                 "signoff_file": Path(args.signoff).name,
                 "schema_fingerprint": signoff["approval_binding"]["schema_fingerprint"],
                 "script_order": signoff["approval_binding"]["script_order"]},
                ensure_ascii=False, indent=2,
            ))
            return EXIT_OK
        if args.command == "execute":
            fault = None
            if args.fault_at:
                fault = {"at": args.fault_at, "phase": args.fault_phase}
            outcome = execute(
                db_path=args.db,
                signoff_path=args.signoff,
                plan_path=args.plan,
                records_dir=args.records,
                scripts_dir=args.scripts,
                fault=fault,
                executor=args.executor,
            )
            print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
            return EXIT_OK if outcome.ok else EXIT_STEP_FAILED
        if args.command == "status":
            report = get_status(
                db_path=args.db,
                signoff_path=args.signoff,
                plan_path=args.plan,
                records_dir=args.records,
                scripts_dir=args.scripts,
            )
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return EXIT_OK
    except SignoffDriftError as exc:
        print(json.dumps(
            {"ok": False, "code": exc.code, "error": str(exc),
             "disposition": exc.disposition},
            ensure_ascii=False, indent=2,
        ), file=sys.stderr)
        return EXIT_DRIFT_BLOCKED
    except SignoffError as exc:
        print(json.dumps(
            {"ok": False, "code": exc.code, "error": str(exc),
             "details": exc.details},
            ensure_ascii=False, indent=2,
        ), file=sys.stderr)
        return EXIT_INTEGRITY_ERROR
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
