"""Approval-gated preflight planning for Alembic upgrades.

This module provides an *optional pre-check* that runs in front of
``alembic upgrade`` for environments where an operator only approves a
subset of the migration revisions.  The planner reuses Alembic's own
revision graph and the exact traversal that :func:`alembic.command.upgrade`
uses at runtime (:meth:`ScriptDirectory._upgrade_revs`), so the revisions
listed are precisely the revisions that would really execute, in the real
execution order -- including every ancestor dependency of a merge revision
on both branches.

The computed plan is checked against an explicit allow-list of approved
revision ids *before* any migration function runs.  When the plan contains
a revision that is not approved -- for example a branch revision that is
only reachable through an approved merge point -- the gate stops at the
planning phase, raises :class:`ApprovalDeniedError` (or exits with
:data:`EXIT_DENIED` from the CLI), and the database is never modified.
The ``alembic_version`` table stays readable and unchanged.

CLI usage::

    python -m alembic.approval \\
        --script-dir /path/to/migrations \\
        --db-url sqlite:////path/to/app.db \\
        --target m0001_merge \\
        --approved-file approvals.json [--plan-only] [--json]

``--approve`` may be repeated and accepts comma-separated revision ids;
``--approved-file`` accepts either a JSON document (a bare list or an
object with an ``approved`` list) or a plain text file with one revision
id per line (``#`` comments allowed).  The special id ``*`` (or ``all``)
approves every planned revision.

Exit codes:

* ``0`` -- plan built and every planned revision is approved; with
  ``--plan-only`` no upgrade was executed, otherwise the gated upgrade
  completed.
* ``3`` -- approval denied: the real execution plan contains revisions
  outside the approval allow-list; execution never started.
* ``2`` -- invalid command-line arguments.
* ``1`` -- any other Alembic / database / configuration error.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from sqlalchemy import create_engine

from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from alembic.util import CommandError

__all__ = [
    "APPROVAL_WILDCARDS",
    "EXIT_OK",
    "EXIT_ERROR",
    "EXIT_USAGE",
    "EXIT_DENIED",
    "ApprovalDeniedError",
    "PlannedRevision",
    "UpgradePlan",
    "parse_approval_spec",
    "read_current_heads",
    "build_script_directory",
    "build_plan",
    "plan_to_dict",
    "render_plan",
    "run_gated_upgrade",
    "main",
]

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_DENIED = 3

#: Revision ids that approve the whole planned set.
APPROVAL_WILDCARDS = frozenset({"*", "all"})


class ApprovalDeniedError(Exception):
    """Raised when the real upgrade plan contains unapproved revisions."""

    def __init__(self, plan: UpgradePlan) -> None:
        self.plan = plan
        denied = ", ".join(step.revision for step in plan.denied)
        super().__init__(
            "Approval denied: planned revision(s) outside the approval "
            f"allow-list: {denied}"
        )


@dataclass(frozen=True)
class PlannedRevision:
    """One revision in the real upgrade execution plan."""

    #: 1-based position in the order Alembic would execute the revisions.
    order: int
    #: Revision identifier (the ``revision`` variable in the script).
    revision: str
    #: Direct ``down_revision`` dependencies, normalized to ids; a merge
    #: revision reports one id per merged branch tip.
    down_revisions: tuple[str, ...]
    #: Branch labels attached to this revision (inherited along the branch).
    branch_labels: tuple[str, ...]
    #: First docstring line of the migration script, used as a change summary.
    doc: str | None
    #: Whether this revision id is present in the approval allow-list.
    approved: bool

    @property
    def change_summary(self) -> str:
        if self.doc:
            return " ".join(self.doc.split())
        return ""


@dataclass
class UpgradePlan:
    """The ordered, dependency-aware plan for an upgrade target."""

    script_dir: Path
    target: str
    #: Current head revision ids recorded in the version table.
    current_heads: tuple[str, ...]
    #: Planned revisions in actual execution order.
    steps: list[PlannedRevision]
    #: The parsed approval allow-list (wildcards included as literal ids).
    approved_ids: frozenset[str]

    @property
    def wildcard_approval(self) -> bool:
        return bool(self.approved_ids & APPROVAL_WILDCARDS)

    @property
    def revision_ids(self) -> tuple[str, ...]:
        """All planned revision ids in execution order."""
        return tuple(step.revision for step in self.steps)

    @property
    def denied(self) -> list[PlannedRevision]:
        """Planned revisions that are not covered by the approval set."""
        if self.wildcard_approval:
            return []
        return [step for step in self.steps if not step.approved]

    @property
    def approved_all(self) -> bool:
        return not self.denied


def parse_approval_spec(
    approve_values: Sequence[str] | None = None,
    approved_file: str | Path | None = None,
) -> frozenset[str]:
    """Build the approved-revision allow-list from CLI values and/or a file.

    ``approve_values`` entries are split on commas so repeated
    ``--approve`` flags and comma-separated lists both work.  The file may
    be JSON (a list of ids or ``{"approved": [...]}``) or a plain text
    list with one id per line (``#`` starts a comment).
    """

    approved: set[str] = set()

    if approved_file is not None:
        path = Path(approved_file)
        text = path.read_text(encoding="utf-8")
        stripped = text.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                data: Any = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Approval file {path} is not valid JSON: {exc}"
                ) from exc
            if isinstance(data, dict):
                data = data.get("approved", data.get("revisions", []))
            if not isinstance(data, list) or not all(
                isinstance(item, str) for item in data
            ):
                raise ValueError(
                    "Approval JSON must be a list of revision ids or an "
                    'object with an "approved" list of strings'
                )
            approved.update(item.strip() for item in data if item.strip())
        else:
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if line:
                    approved.add(line)

    for value in approve_values or ():
        for chunk in value.split(","):
            chunk = chunk.strip()
            if chunk:
                approved.add(chunk)

    return frozenset(approved)


def read_current_heads(db_url: str) -> tuple[str, ...]:
    """Read the current head revision ids from the ``alembic_version`` table.

    This is a read-only operation: if the version table does not exist yet
    an empty tuple is returned and no table is created.
    """

    engine = create_engine(db_url)
    try:
        with engine.connect() as connection:
            context = MigrationContext.configure(connection)
            return tuple(context.get_current_heads())
    finally:
        engine.dispose()


def build_script_directory(script_dir: str | Path) -> ScriptDirectory:
    """Load an Alembic migration directory (``env.py`` + ``versions/``)."""

    config = Config()
    config.set_main_option("script_location", str(Path(script_dir).resolve()))
    return ScriptDirectory.from_config(config)


def build_plan(
    *,
    script_dir: str | Path,
    db_url: str | None = None,
    target: str = "head",
    approved_ids: frozenset[str] | Iterable[str] = frozenset(),
    current_heads: Sequence[str] | None = None,
) -> UpgradePlan:
    """Compute the real upgrade plan for ``target`` under the approval set.

    The revision order comes from
    :meth:`ScriptDirectory._upgrade_revs`, the same function that
    :func:`alembic.command.upgrade` invokes inside the migration
    environment with the database's current heads.  Passing
    ``current_heads`` explicitly skips the database read (useful for
    graph-only checks); otherwise ``db_url`` is used to read the version
    table.
    """

    script = build_script_directory(script_dir)
    approved = (
        approved_ids
        if isinstance(approved_ids, frozenset)
        else frozenset(approved_ids)
    )

    if current_heads is None:
        if db_url is None:
            current_heads = ()
        else:
            current_heads = read_current_heads(db_url)
    heads = tuple(current_heads)

    # Exact runtime planning call: command.upgrade's work function is
    # `script._upgrade_revs(revision, rev)` with rev = current heads tuple.
    steps = script._upgrade_revs(target, heads)

    wildcard = bool(approved & APPROVAL_WILDCARDS)
    planned: list[PlannedRevision] = []
    for order, step in enumerate(steps, start=1):
        revision = step.revision
        revision_id = revision.revision
        planned.append(
            PlannedRevision(
                order=order,
                revision=revision_id,
                down_revisions=tuple(revision._normalized_down_revisions),
                branch_labels=tuple(sorted(revision.branch_labels)),
                doc=revision.doc,
                approved=wildcard or revision_id in approved,
            )
        )

    return UpgradePlan(
        script_dir=Path(script_dir).resolve(),
        target=target,
        current_heads=heads,
        steps=planned,
        approved_ids=approved,
    )


def plan_to_dict(plan: UpgradePlan) -> dict[str, Any]:
    """Serialise a plan (and gate result) to JSON-friendly data."""

    return {
        "script_dir": str(plan.script_dir),
        "target": plan.target,
        "current_heads": list(plan.current_heads),
        "approved_ids": sorted(plan.approved_ids),
        "wildcard_approval": plan.wildcard_approval,
        "all_approved": plan.approved_all,
        "denied_revisions": [step.revision for step in plan.denied],
        "revisions": [
            {
                "order": step.order,
                "revision": step.revision,
                "down_revisions": list(step.down_revisions),
                "branch_labels": list(step.branch_labels),
                "change": step.change_summary,
                "approved": step.approved,
            }
            for step in plan.steps
        ],
        "execution_order": list(plan.revision_ids),
    }


def render_plan(plan: UpgradePlan) -> str:
    """Render a human-readable plan with revisions, dependencies and verdicts."""

    lines: list[str] = []
    lines.append("=" * 78)
    lines.append("ALEMBIC APPROVAL PREFLIGHT  (phase: planning; no DDL yet)")
    lines.append(f"script_dir  : {plan.script_dir}")
    lines.append(f"target      : {plan.target}")
    current = ", ".join(plan.current_heads) if plan.current_heads else "(none)"
    lines.append(f"current_heads (alembic_version): {current}")
    lines.append(f"revisions that will really run : {len(plan.steps)}")
    lines.append("-" * 78)
    lines.append(
        f"{'#':>2} | {'revision':<16} | {'verdict':<8} | "
        f"{'branch':<12} | depends_on (down_revision)"
    )
    lines.append("-" * 78)

    if not plan.steps:
        lines.append("  (no revisions to apply: database already at target)")

    for step in plan.steps:
        verdict = "APPROVED" if step.approved else "DENIED"
        branch = ",".join(step.branch_labels) if step.branch_labels else "-"
        deps = ", ".join(step.down_revisions) if step.down_revisions else "(base)"
        lines.append(
            f"{step.order:>2} | {step.revision:<16} | {verdict:<8} | "
            f"{branch:<12} | {deps}"
        )
        if step.change_summary:
            lines.append(f"   change: {step.change_summary}")

    lines.append("-" * 78)
    lines.append("dependency edges (parent -> child, incl. merge branches):")
    edge_seen = False
    for step in plan.steps:
        for parent in step.down_revisions:
            lines.append(f"  {parent:<16} -> {step.revision}")
            edge_seen = True
    if not edge_seen:
        lines.append("  (root revision, no parent dependencies)")

    lines.append("-" * 78)
    lines.append(f"PLAN_ORDER={','.join(plan.revision_ids) or '(empty)'}")
    if plan.denied:
        denied_ids = ",".join(step.revision for step in plan.denied)
        lines.append(f"DENIED_REVISIONS={denied_ids}")
        lines.append(
            "RESULT: REJECTED — the real execution plan reaches revisions "
            "that are not in the approved set."
        )
        for step in plan.denied:
            deps = ", ".join(step.down_revisions) or "base"
            lines.append(
                f"  denied: {step.revision} (execution order #{step.order}; "
                f"its dependencies: {deps})"
            )
        lines.append(
            "STOP_AT_PLANNING: the upgrade is not invoked; no migration "
            "function runs and the version table is left readable."
        )
    else:
        lines.append("RESULT: APPROVED — every revision in the real "
                     "execution plan (including merge dependencies) is allowed.")
        lines.append("PLAN_OK")
    lines.append("=" * 78)
    return "\n".join(lines)


def run_gated_upgrade(
    *,
    script_dir: str | Path,
    db_url: str,
    target: str = "head",
    approved_ids: frozenset[str] | Iterable[str] = frozenset(),
    plan_only: bool = False,
) -> UpgradePlan:
    """Plan, enforce the approval gate, and only then run ``alembic upgrade``.

    Raises :class:`ApprovalDeniedError` when the plan is not fully covered
    by the approval set; in that case :func:`alembic.command.upgrade` is
    never called.  With ``plan_only=True`` the function returns after a
    successful gate without touching the database schema.
    """

    plan = build_plan(
        script_dir=script_dir,
        db_url=db_url,
        target=target,
        approved_ids=approved_ids,
    )
    print(render_plan(plan))

    if plan.denied:
        raise ApprovalDeniedError(plan)

    if plan_only:
        print(
            "[approval-preflight] --plan-only: gate passed; "
            "no upgrade executed.",
            file=sys.stderr,
        )
        return plan

    config = Config()
    config.set_main_option("script_location", str(Path(script_dir).resolve()))
    config.set_main_option("sqlalchemy.url", db_url)
    print(
        f"[approval-preflight] approval gate passed; invoking "
        f"`alembic upgrade {target}` ..."
    )
    command.upgrade(config, target)

    heads = read_current_heads(db_url)
    print(
        "[approval-preflight] UPGRADE_OK; current_heads="
        f"{','.join(heads) if heads else '(none)'}"
    )
    return plan


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m alembic.approval",
        description=(
            "Approval-gated Alembic preflight: list the revisions that will "
            "really run (with branch/merge dependencies), enforce an "
            "approval allow-list, and only then upgrade."
        ),
    )
    parser.add_argument(
        "--script-dir",
        required=True,
        help="Alembic migration directory containing env.py and versions/.",
    )
    parser.add_argument(
        "--db-url",
        required=True,
        help="SQLAlchemy database URL, e.g. sqlite:////abs/path/app.db.",
    )
    parser.add_argument(
        "--target",
        default="head",
        help="Upgrade target revision id (default: head).",
    )
    parser.add_argument(
        "--approve",
        action="append",
        default=[],
        help="Approved revision id; comma-separated lists allowed; repeatable.",
    )
    parser.add_argument(
        "--approved-file",
        help="JSON ({\"approved\": [...]}) or text file with approved ids.",
    )
    parser.add_argument(
        "--plan-only",
        action="store_true",
        help="Run the preflight and gate only; never execute migrations.",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit the structured plan as JSON instead of the text report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point; returns a process exit code."""

    args = _build_parser().parse_args(argv)

    try:
        approved_ids = parse_approval_spec(args.approve, args.approved_file)
        plan = build_plan(
            script_dir=args.script_dir,
            db_url=args.db_url,
            target=args.target,
            approved_ids=approved_ids,
        )

        if args.as_json:
            print(json.dumps(plan_to_dict(plan), ensure_ascii=False, indent=2))
        else:
            print(render_plan(plan))

        if plan.denied:
            print(
                f"[approval-preflight] STOP_AT_PLANNING exit={EXIT_DENIED}: "
                f"{len(plan.denied)} revision(s) not approved; no migration ran.",
                file=sys.stderr,
            )
            return EXIT_DENIED

        if args.plan_only:
            print(
                "[approval-preflight] PLAN_ONLY: preflight passed; "
                "database unchanged.",
                file=sys.stderr,
            )
            return EXIT_OK

        config = Config()
        config.set_main_option(
            "script_location", str(Path(args.script_dir).resolve())
        )
        config.set_main_option("sqlalchemy.url", args.db_url)
        print(
            f"[approval-preflight] gate passed; running "
            f"`alembic upgrade {args.target}` ..."
        )
        command.upgrade(config, args.target)

        heads = read_current_heads(args.db_url)
        print(
            "[approval-preflight] UPGRADE_OK; current_heads="
            f"{','.join(heads) if heads else '(none)'}"
        )
        return EXIT_OK

    except ApprovalDeniedError as exc:
        print(f"[approval-preflight] STOP_AT_PLANNING: {exc}", file=sys.stderr)
        return EXIT_DENIED
    except (CommandError, ValueError, OSError) as exc:
        print(f"[approval-preflight] ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
