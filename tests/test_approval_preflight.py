"""Tests for the approval-gated multi-branch preflight planner.

These tests build minimal temporary Alembic migration graphs (two branches
that merge at the next revision) and exercise the planner/CLI against a
real SQLite file database.  They use only the stdlib ``unittest`` runner so
the proof runs in the task's locked environment (pytest is not installed
there) while remaining collectable by pytest as well.

Run::

    .venv/bin/python -m unittest tests.test_approval_preflight -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from alembic import approval

REPO_ROOT = Path(__file__).resolve().parents[1]

BASE_SCRIPT = '''\
"""base baseline table."""
revision = "0001_base"
down_revision = None

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.create_table(
        "base_info",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("label", sa.String(length=64), nullable=False),
    )


def downgrade():
    op.drop_table("base_info")
'''

ALPHA1_SCRIPT = '''\
"""branch A first step."""
revision = "a001_alpha"
down_revision = "0001_base"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.create_table(
        "alpha_widget",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=64), nullable=False),
    )


def downgrade():
    op.drop_table("alpha_widget")
'''

ALPHA2_SCRIPT = '''\
"""branch A second step adds a note."""
revision = "a002_alpha"
down_revision = "a001_alpha"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.add_column("alpha_widget", sa.Column("note", sa.String(length=200)))


def downgrade():
    op.drop_column("alpha_widget", "note")
'''

BETA1_SCRIPT = '''\
"""branch B first step."""
revision = "b001_beta"
down_revision = "0001_base"

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.create_table(
        "beta_widget",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("code", sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table("beta_widget")
'''

MERGE_SCRIPT = '''\
"""merge of alpha and beta branches."""
revision = "m0001_merge"
down_revision = ("a002_alpha", "b001_beta")

import sqlalchemy as sa
from alembic import op


def upgrade():
    op.create_table(
        "merge_ledger",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("alpha_rev", sa.String(length=32), nullable=False),
        sa.Column("beta_rev", sa.String(length=32), nullable=False),
    )


def downgrade():
    op.drop_table("merge_ledger")
'''

ENV_PY = '''\
from sqlalchemy import create_engine, pool
from alembic import context

config = context.config
db_url = config.get_main_option("sqlalchemy.url")
connectable = create_engine(db_url, poolclass=pool.NullPool)
with connectable.connect() as connection:
    context.configure(connection=connection, target_metadata=None)
    with context.begin_transaction():
        context.run_migrations()
'''

SCRIPTS = {
    "0001_base.py": BASE_SCRIPT,
    "a001_alpha_create.py": ALPHA1_SCRIPT,
    "a002_alpha_note.py": ALPHA2_SCRIPT,
    "b001_beta_create.py": BETA1_SCRIPT,
    "m0001_merge.py": MERGE_SCRIPT,
}

ALL_IDS = ["0001_base", "a001_alpha", "a002_alpha", "b001_beta", "m0001_merge"]
PARTIAL_MERGE_APPROVAL = ["0001_base", "a001_alpha", "a002_alpha", "m0001_merge"]


class ApprovalPreflightTestBase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="alembic-approval-test-")
        self.work = Path(self._tmp.name)
        self.migrations = self.work / "migrations"
        versions = self.migrations / "versions"
        versions.mkdir(parents=True)
        (self.migrations / "env.py").write_text(ENV_PY, encoding="utf-8")
        for filename, source in SCRIPTS.items():
            (versions / filename).write_text(source, encoding="utf-8")
        self.approvals = self.work / "approvals"
        self.approvals.mkdir()
        self.db_path = self.work / "app.db"
        self.db_url = f"sqlite:///{self.db_path.resolve()}"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write_approval(self, name: str, ids: list[str]) -> Path:
        path = self.approvals / name
        path.write_text(json.dumps({"approved": ids}), encoding="utf-8")
        return path

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = approval.main(list(argv))
        return code, stdout.getvalue(), stderr.getvalue()

    def seed_base(self) -> None:
        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "0001_base",
            "--approve", "0001_base",
        )
        self.assertEqual(code, approval.EXIT_OK, msg=f"{out}\n{err}")

    def db_state(self) -> tuple[list[str], list[str] | None, dict[str, list[str]]]:
        connection = sqlite3.connect(str(self.db_path))
        try:
            tables = [
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            try:
                versions = [
                    row[0]
                    for row in connection.execute(
                        "SELECT version_num FROM alembic_version ORDER BY version_num"
                    )
                ]
            except sqlite3.OperationalError:
                versions = None
            columns = {
                table: [
                    row[1]
                    for row in connection.execute(f'PRAGMA table_info("{table}")')
                ]
                for table in tables
            }
            return tables, versions, columns
        finally:
            connection.close()


class PlanGraphTests(ApprovalPreflightTestBase):
    def test_plan_order_matches_runtime_traversal_and_merge_deps(self) -> None:
        plan = approval.build_plan(
            script_dir=self.migrations,
            target="m0001_merge",
            approved_ids=frozenset(ALL_IDS),
            current_heads=("0001_base",),
        )

        # The planner must mirror the exact traversal command.upgrade uses.
        script = approval.build_script_directory(self.migrations)
        runtime_order = [
            step.revision.revision
            for step in script._upgrade_revs("m0001_merge", ("0001_base",))
        ]
        self.assertEqual(plan.revision_ids, tuple(runtime_order))
        self.assertEqual(set(plan.revision_ids), {"a001_alpha", "a002_alpha", "b001_beta", "m0001_merge"})

        by_id = {step.revision: step for step in plan.steps}
        self.assertEqual(by_id["m0001_merge"].down_revisions, ("a002_alpha", "b001_beta"))
        self.assertLess(plan.revision_ids.index("a001_alpha"), plan.revision_ids.index("a002_alpha"))
        self.assertLess(plan.revision_ids.index("a002_alpha"), plan.revision_ids.index("m0001_merge"))
        self.assertLess(plan.revision_ids.index("b001_beta"), plan.revision_ids.index("m0001_merge"))
        self.assertTrue(plan.approved_all)

    def test_partial_approval_blocks_merge_dependency(self) -> None:
        plan = approval.build_plan(
            script_dir=self.migrations,
            target="m0001_merge",
            approved_ids=frozenset(PARTIAL_MERGE_APPROVAL),
            current_heads=("0001_base",),
        )
        self.assertEqual([step.revision for step in plan.denied], ["b001_beta"])
        report = approval.render_plan(plan)
        self.assertIn("DENIED_REVISIONS=b001_beta", report)
        self.assertIn("STOP_AT_PLANNING", report)

    def test_text_approval_file_with_comments_and_wildcard(self) -> None:
        text_file = self.approvals / "text.txt"
        text_file.write_text(
            "# operator approved everything on this run\n*\n", encoding="utf-8"
        )
        approved = approval.parse_approval_spec(None, text_file)
        plan = approval.build_plan(
            script_dir=self.migrations,
            target="m0001_merge",
            approved_ids=approved,
            current_heads=("0001_base",),
        )
        self.assertTrue(plan.wildcard_approval)
        self.assertTrue(plan.approved_all)


class GatedUpgradeSqliteTests(ApprovalPreflightTestBase):
    def test_denied_revision_stops_at_planning_and_version_table_readable(self) -> None:
        self.seed_base()
        partial_file = self.write_approval("partial.json", PARTIAL_MERGE_APPROVAL)

        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "m0001_merge",
            "--approved-file", str(partial_file),
        )

        self.assertEqual(code, approval.EXIT_DENIED)
        self.assertIn("b001_beta", out)
        self.assertIn("STOP_AT_PLANNING", out + err)
        self.assertIn("exit=3", err)

        tables, versions, _ = self.db_state()
        self.assertEqual(versions, ["0001_base"])
        self.assertEqual(set(tables), {"alembic_version", "base_info"})

    def test_full_approval_applies_both_branches_and_merge(self) -> None:
        self.seed_base()
        full_file = self.write_approval("full.json", ALL_IDS)

        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "m0001_merge",
            "--approved-file", str(full_file),
        )

        self.assertEqual(code, approval.EXIT_OK, msg=f"{out}\n{err}")
        self.assertIn("UPGRADE_OK", out)
        tables, versions, columns = self.db_state()
        self.assertEqual(versions, ["m0001_merge"])
        self.assertEqual(
            set(tables),
            {"alembic_version", "base_info", "alpha_widget", "beta_widget", "merge_ledger"},
        )
        self.assertIn("note", columns["alpha_widget"])
        self.assertIn("code", columns["beta_widget"])
        self.assertIn("alpha_rev", columns["merge_ledger"])
        self.assertIn("beta_rev", columns["merge_ledger"])

    def test_pre_merge_branch_a_path_is_scoped_to_approval(self) -> None:
        self.seed_base()

        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "a002_alpha",
            "--approve", "0001_base,a001_alpha,a002_alpha",
            "--plan-only",
        )
        self.assertEqual(code, approval.EXIT_OK, msg=f"{out}\n{err}")
        self.assertIn("PLAN_OK", out)
        tables, versions, _ = self.db_state()
        self.assertEqual(versions, ["0001_base"])
        self.assertEqual(set(tables), {"alembic_version", "base_info"})

        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "a002_alpha",
            "--approve", "0001_base,a001_alpha,a002_alpha",
        )
        self.assertEqual(code, approval.EXIT_OK, msg=f"{out}\n{err}")

        tables, versions, columns = self.db_state()
        self.assertEqual(versions, ["a002_alpha"])
        self.assertIn("alpha_widget", tables)
        self.assertIn("note", columns["alpha_widget"])
        self.assertNotIn("beta_widget", tables)
        self.assertNotIn("merge_ledger", tables)

    def test_plan_only_with_full_approval_is_non_mutating(self) -> None:
        self.seed_base()
        full_file = self.write_approval("full.json", ALL_IDS)

        code, out, err = self.run_cli(
            "--script-dir", str(self.migrations),
            "--db-url", self.db_url,
            "--target", "m0001_merge",
            "--approved-file", str(full_file),
            "--plan-only",
        )
        self.assertEqual(code, approval.EXIT_OK, msg=f"{out}\n{err}")
        self.assertIn("PLAN_OK", out)

        tables, versions, _ = self.db_state()
        self.assertEqual(versions, ["0001_base"])
        self.assertEqual(set(tables), {"alembic_version", "base_info"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
