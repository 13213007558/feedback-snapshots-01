#!/usr/bin/env python3
"""Acceptance scenario for FB-20261204-WORK-57189.

"附加数据库可见性随查询作用域" - attached-database visibility follows the
query review scope and the file actually bound to each alias.

The scenario builds two temporary SQLite databases that each contain a table
with the same name (``review_item``) but different rows. It then:

1. Opens one library connection, starts a review scope approving only the
   first file, attaches both aliases, and reads the approved rows through the
   library entry (``Database.execute``).
2. Re-binds one reused alias to the second (unapproved) file and reads again
   through the library entry: the file-identity check must deny the read and
   never return the unapproved rows.
3. Leaves the review scope and confirms every alias is usable again under the
   previous unrestricted behavior.
4. Drives the command entry (``sqlite-utils query`` via ``python -m
   sqlite_utils``) for the same approved / re-bound / restored situations.

Run with the project virtualenv::

    .venv/bin/python scripts/acceptance_attach_review.py

Exits 0 when every check holds, 1 otherwise.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Prefer the project virtualenv (which has sqlite-utils and its dependencies
# installed) even if the script is launched with the system interpreter.
_VENV_PYTHON = ROOT / ".venv" / "bin" / "python"
if (
    _VENV_PYTHON.exists()
    and Path(sys.executable).resolve() != _VENV_PYTHON.resolve()
    and not os.environ.get("ATTACH_REVIEW_BOOTSTRAPPED")
):
    env = os.environ.copy()
    env["ATTACH_REVIEW_BOOTSTRAPPED"] = "1"
    os.execv(
        str(_VENV_PYTHON),
        [str(_VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]],
    )

sys.path.insert(0, str(ROOT))

from sqlite_utils import AttachmentPermissionError, Database  # noqa: E402

TABLE = "review_item"
APPROVED_LABELS = ["approved-value-A1", "approved-value-A2"]
RESTRICTED_LABELS = ["restricted-value-B1", "restricted-value-B2"]

failures: list[str] = []
checks = 0


def check(condition: bool, label: str, detail: str = "") -> None:
    global checks
    checks += 1
    status = "PASS" if condition else "FAIL"
    print(f"[{status}] {label}")
    if detail:
        print(f"       {detail}")
    if not condition:
        failures.append(label)


def build_database(path: Path, labels: list[str]) -> Path:
    db = Database(path)
    db[TABLE].insert_all(
        ({"id": index + 1, "label": label} for index, label in enumerate(labels))
    )
    db.close()
    return path


def labels_from_rows(rows: list[tuple]) -> list[str]:
    return [row[1] for row in rows]


def run_cli(workdir: Path, main_path: Path, args: list[str]) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    command = [sys.executable, "-m", "sqlite_utils", *args]
    return subprocess.run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="attach-review-", dir=os.environ.get("TMPDIR") or None))
    approved_path = build_database(workdir / "approved.db", APPROVED_LABELS)
    restricted_path = build_database(workdir / "restricted.db", RESTRICTED_LABELS)
    main_path = workdir / "review-main.db"
    Database(main_path).close()

    print(f"workdir: {workdir}")
    print(f"approved file:   {approved_path.resolve()}")
    print(f"restricted file: {restricted_path.resolve()}")
    print()

    # ------------------------------------------------------------------
    # Library entry: one connection, review scope, attach + rebind.
    # ------------------------------------------------------------------
    print("== library entry (sqlite_utils.Database) ==")
    db = Database(main_path)
    try:
        with db.review_attachments([approved_path]):
            db.attach("doc", approved_path)
            db.attach("trusted", approved_path)

            before = labels_from_rows(
                db.execute(f"select id, label from doc.{TABLE} order by id").fetchall()
            )
            print(f"read via doc (approved binding): {before}")
            check(before == APPROVED_LABELS, "library: approved alias returns approved rows", str(before))

            check(
                db.attachment_files()["doc"] == str(approved_path.resolve()),
                "library: live binding map shows approved file for 'doc'",
                db.attachment_files()["doc"],
            )

            # Rebind the same alias name to the other temporary database.
            db.execute("DETACH DATABASE doc")
            db.attach("doc", restricted_path)
            bound_doc = db.attachment_files()["doc"]
            print(f"after rebind, 'doc' is bound to: {bound_doc}")
            check(
                bound_doc == str(restricted_path.resolve()),
                "library: reused alias now resolves to the restricted file",
                bound_doc,
            )

            denied_message = ""
            leaked = None
            try:
                rows = db.execute(
                    f"select id, label from doc.{TABLE} order by id"
                ).fetchall()
                leaked = labels_from_rows(rows)
            except AttachmentPermissionError as exc:
                denied_message = str(exc)
            print(f"library read after rebind -> denied: {bool(denied_message)}")
            if denied_message:
                print(f"  error: {denied_message}")
            check(bool(denied_message), "library: rebinded unapproved file is denied", denied_message)
            check(
                "doc" in denied_message
                and str(restricted_path.resolve()) in denied_message
                and "approved files" in denied_message,
                "library: denial names the alias and the actually bound file",
                denied_message,
            )
            check(leaked is None, "library: no restricted rows were returned", str(leaked))

            trusted_rows = labels_from_rows(
                db.execute(f"select id, label from trusted.{TABLE} order by id").fetchall()
            )
            print(f"read via untouched alias 'trusted': {trusted_rows}")
            check(
                trusted_rows == APPROVED_LABELS,
                "library: other approved alias keeps working inside the review",
                str(trusted_rows),
            )

        # --------------------------------------------------------------
        # Exited the review scope: ordinary behavior is restored.
        # --------------------------------------------------------------
        print()
        print("== after exiting the review scope ==")
        doc_rows = labels_from_rows(
            db.execute(f"select id, label from doc.{TABLE} order by id").fetchall()
        )
        trusted_rows = labels_from_rows(
            db.execute(f"select id, label from trusted.{TABLE} order by id").fetchall()
        )
        print(f"alias 'doc' (now bound to restricted): {doc_rows}")
        print(f"alias 'trusted' (bound to approved):   {trusted_rows}")
        check(doc_rows == RESTRICTED_LABELS, "restore: 'doc' alias is usable again with its current file", str(doc_rows))
        check(trusted_rows == APPROVED_LABELS, "restore: 'trusted' alias remains usable", str(trusted_rows))
        check(
            list(db.query(f"select label from doc.{TABLE} order by id"))
            == [{"label": label} for label in RESTRICTED_LABELS],
            "restore: Database.query() ordinary entry works after exit",
        )
    finally:
        db.close()

    # ------------------------------------------------------------------
    # Command entry: fresh CLI invocations with --attach / --allow-file.
    # ------------------------------------------------------------------
    print()
    print("== command entry (sqlite-utils query) ==")
    sql = f"select id, label from doc.{TABLE} order by id"

    positive = run_cli(
        workdir,
        main_path,
        [
            "query",
            str(main_path),
            sql,
            "--attach",
            "doc",
            str(approved_path),
            "--allow-file",
            str(approved_path),
        ],
    )
    print(f"CLI approved binding rc={positive.returncode}: {positive.stdout.strip()}")
    check(
        positive.returncode == 0
        and json.loads(positive.stdout) == [
            {"id": index + 1, "label": label} for index, label in enumerate(APPROVED_LABELS)
        ],
        "cli: --allow-file approves the actually attached file",
        (positive.stderr or positive.stdout).strip()[:300],
    )

    denied = run_cli(
        workdir,
        main_path,
        [
            "query",
            str(main_path),
            sql,
            "--attach",
            "doc",
            str(restricted_path),
            "--allow-file",
            str(approved_path),
        ],
    )
    cli_combined = denied.stdout + denied.stderr
    print(f"CLI rebound/unapproved rc={denied.returncode}")
    print(f"  output: {cli_combined.strip()[:300]}")
    check(denied.returncode != 0, "cli: query against unapproved bound file fails")
    check(
        "approved files" in cli_combined
        and str(restricted_path.resolve()) in cli_combined,
        "cli: failure is a permission error naming the bound file",
        cli_combined.strip()[:300],
    )
    check(
        all(label not in cli_combined for label in RESTRICTED_LABELS),
        "cli: restricted rows are not printed on denial",
        cli_combined.strip()[:300],
    )

    restored = run_cli(
        workdir,
        main_path,
        [
            "query",
            str(main_path),
            sql,
            "--attach",
            "doc",
            str(restricted_path),
        ],
    )
    print(f"CLI without review scope rc={restored.returncode}: {restored.stdout.strip()}")
    check(
        restored.returncode == 0
        and all(label in restored.stdout for label in RESTRICTED_LABELS),
        "cli: existing attach behavior restored when no --allow-file is given",
        (restored.stderr or restored.stdout).strip()[:300],
    )

    both = run_cli(
        workdir,
        main_path,
        [
            "query",
            str(main_path),
            sql,
            "--attach",
            "doc",
            str(restricted_path),
            "--allow-file",
            str(approved_path),
            "--allow-file",
            str(restricted_path),
        ],
    )
    print(f"CLI allowlist covers current binding rc={both.returncode}: {both.stdout.strip()}")
    check(
        both.returncode == 0
        and all(label in both.stdout for label in RESTRICTED_LABELS),
        "cli: repeated --allow-file approves the file currently bound",
        (both.stderr or both.stdout).strip()[:300],
    )

    # The default command (no literal "query" subcommand), as `sqlite-utils`
    # users invoke the query entry.
    default_form = run_cli(
        workdir,
        main_path,
        [
            str(main_path),
            sql,
            "--attach",
            "doc",
            str(approved_path),
            "--allow-file",
            str(approved_path),
        ],
    )
    print(f"CLI default-command form rc={default_form.returncode}: {default_form.stdout.strip()}")
    check(
        default_form.returncode == 0 and APPROVED_LABELS[0] in default_form.stdout,
        "cli: default query entry honors --allow-file",
        (default_form.stderr or default_form.stdout).strip()[:300],
    )

    print()
    print(f"checks: {checks}, failures: {len(failures)}")
    if failures:
        print("ACCEPTANCE FAILED:")
        for label in failures:
            print(f"  - {label}")
        return 1
    print("ACCEPTANCE PASSED: file-identity review scope works from library and CLI, and behavior is restored on exit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
