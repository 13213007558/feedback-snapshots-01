"""Tests for file-identity attachment review scopes.

The scenario behind these tests: a lookup tool attaches several temporary
SQLite files to one connection under reusable aliases. A duty officer
approves the files allowed for one review. When an alias is re-bound to a
different file (same alias name, new backing database), both the library API
and the CLI must authorize against the file actually bound at query time,
not the alias name. Leaving the review restores ordinary behavior.
"""

import json
import os
from pathlib import Path

import pytest
from click.testing import CliRunner

from sqlite_utils import AttachmentPermissionError, Database, cli
from sqlite_utils.utils import canonical_database_file


def _make_database(path: Path, label: str) -> Path:
    db = Database(path)
    db.table("review_item").insert({"id": 1, "label": label})
    db.close()
    return path


@pytest.fixture
def two_temp_databases(tmp_path):
    approved = _make_database(tmp_path / "approved.db", "APPROVED-ALPHA")
    restricted = _make_database(tmp_path / "restricted.db", "RESTRICTED-BETA")
    main = tmp_path / "review-main.db"
    Database(main).close()
    return {"approved": approved, "restricted": restricted, "main": main, "dir": tmp_path}


def _rebind(db: Database, alias: str, path: Path) -> None:
    db.execute(f"DETACH DATABASE {alias}")
    db.attach(alias, path)


def test_attachment_files_reports_live_binding(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    db.attach("doc", files["approved"])
    assert db.attachment_files()["doc"] == canonical_database_file(files["approved"])
    _rebind(db, "doc", files["restricted"])
    # The map is read live from PRAGMA database_list, so the reused alias
    # now reports the newly bound file identity.
    assert db.attachment_files()["doc"] == canonical_database_file(files["restricted"])
    db.close()


def test_review_scope_reads_approved_file_via_library(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        db.attach("doc", files["approved"])
        rows = db.execute("select label from doc.review_item").fetchall()
        assert rows == [("APPROVED-ALPHA",)]
        # The row-generating query() entry is guarded too.
        assert [row["label"] for row in db.query("select label from doc.review_item")] == [
            "APPROVED-ALPHA"
        ]
    db.close()


def test_review_scope_denies_alias_rebound_to_unapproved_file(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        db.attach("doc", files["approved"])
        assert db.execute("select label from doc.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
        # Reuse the same alias name but point it at the unapproved file.
        _rebind(db, "doc", files["restricted"])
        assert db.attachment_files()["doc"] == canonical_database_file(
            files["restricted"]
        )
        with pytest.raises(AttachmentPermissionError) as excinfo:
            db.execute("select label from doc.review_item").fetchall()
        message = str(excinfo.value)
        assert "doc" in message
        assert canonical_database_file(files["restricted"]) in message
        assert "approved files" in message
        # The secret row must never come back through the guarded entry.
        with pytest.raises(AttachmentPermissionError):
            list(db.query("select label from doc.review_item"))
    db.close()


def test_review_scope_allows_rebind_to_another_approved_file(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"], files["restricted"]]):
        db.attach("doc", files["approved"])
        assert db.execute("select label from doc.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
        _rebind(db, "doc", files["restricted"])
        # Identity-based approval follows the new binding.
        assert db.execute("select label from doc.review_item").fetchall() == [
            ("RESTRICTED-BETA",)
        ]
    db.close()


def test_review_scope_leaves_other_approved_alias_working(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        db.attach("doc", files["approved"])
        db.attach("safe", files["approved"])
        _rebind(db, "doc", files["restricted"])
        with pytest.raises(AttachmentPermissionError):
            db.execute("select label from doc.review_item").fetchall()
        assert db.execute("select label from safe.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
    db.close()


def test_review_scope_does_not_constrain_main_database(two_temp_databases):
    files = two_temp_databases
    main_db = Database(files["main"])
    main_db.table("own").insert({"value": "main-row"})
    main_db.close()
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        # The connection's own main database stays usable even though its
        # file is not part of the attached-file allowlist.
        assert db.execute("select value from own").fetchall() == [("main-row",)]
        db.attach("doc", files["approved"])
        assert db.execute("select label from doc.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
    db.close()


def test_review_scope_canonicalizes_paths(two_temp_databases, tmp_path):
    files = two_temp_databases
    link = tmp_path / "approved-link.db"
    try:
        os.symlink(files["approved"], link)
    except OSError:
        pytest.skip("symlinks are not supported in this environment")
    db = Database(files["main"])
    # Approve via the symlink path while attaching via the real path (and
    # vice versa); identity comparison must resolve both sides.
    with db.review_attachments([link]):
        db.attach("doc", files["approved"])
        assert db.execute("select label from doc.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
    with db.review_attachments([files["approved"]]):
        db.attach("doc2", link)
        assert db.execute("select label from doc2.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
    db.close()


def test_review_scope_restores_ordinary_behavior_on_exit(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        db.attach("doc", files["approved"])
        _rebind(db, "doc", files["restricted"])
        with pytest.raises(AttachmentPermissionError):
            db.execute("select label from doc.review_item").fetchall()
    # Exiting the review removes the authorizer: the reused alias now reads
    # the file it is actually bound to under the previous unrestricted behavior.
    assert db.execute("select label from doc.review_item").fetchall() == [
        ("RESTRICTED-BETA",)
    ]
    assert list(db.query("select label from doc.review_item")) == [
        {"label": "RESTRICTED-BETA"}
    ]
    # A second review scope can be entered and enforced again.
    with db.review_attachments([files["approved"]]):
        with pytest.raises(AttachmentPermissionError):
            db.execute("select label from doc.review_item").fetchall()
    assert db.execute("select label from doc.review_item").fetchall() == [
        ("RESTRICTED-BETA",)
    ]
    db.close()


def test_nested_review_scopes_restore_outer_policy(two_temp_databases):
    files = two_temp_databases
    db = Database(files["main"])
    with db.review_attachments([files["approved"]]):
        db.attach("a", files["approved"])
        db.attach("b", files["restricted"])
        assert db.execute("select label from a.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
        with pytest.raises(AttachmentPermissionError):
            db.execute("select label from b.review_item").fetchall()
        with db.review_attachments([files["restricted"]]):
            assert db.execute("select label from b.review_item").fetchall() == [
                ("RESTRICTED-BETA",)
            ]
            with pytest.raises(AttachmentPermissionError):
                db.execute("select label from a.review_item").fetchall()
        # Inner scope exit restores the outer allowlist.
        assert db.execute("select label from a.review_item").fetchall() == [
            ("APPROVED-ALPHA",)
        ]
        with pytest.raises(AttachmentPermissionError):
            db.execute("select label from b.review_item").fetchall()
    # All restrictions gone after the outermost exit.
    assert db.execute("select label from b.review_item").fetchall() == [
        ("RESTRICTED-BETA",)
    ]
    db.close()


def _invoke_query_cli(args):
    return CliRunner().invoke(cli.cli, ["query", *args], catch_exceptions=False)


def test_cli_query_allow_file_reads_approved_attachment(two_temp_databases):
    files = two_temp_databases
    result = _invoke_query_cli(
        [
            str(files["main"]),
            "select label from doc.review_item",
            "--attach",
            "doc",
            str(files["approved"]),
            "--allow-file",
            str(files["approved"]),
        ]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == [{"label": "APPROVED-ALPHA"}]


def test_cli_query_allow_file_denies_unapproved_bound_file(two_temp_databases):
    files = two_temp_databases
    result = CliRunner().invoke(
        cli.cli,
        [
            str(files["main"]),
            "select label from doc.review_item",
            "--attach",
            "doc",
            str(files["restricted"]),
            "--allow-file",
            str(files["approved"]),
        ],
    )
    # The permission error is turned into a clean Click failure, not a traceback.
    assert result.exit_code == 1
    assert result.exception is not None
    assert "RESTRICTED-BETA" not in result.output
    assert "approved files" in result.output
    assert canonical_database_file(files["restricted"]) in result.output


def test_cli_query_without_allow_file_keeps_existing_behavior(two_temp_databases):
    files = two_temp_databases
    result = _invoke_query_cli(
        [
            str(files["main"]),
            "select label from doc.review_item",
            "--attach",
            "doc",
            str(files["restricted"]),
        ]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == [{"label": "RESTRICTED-BETA"}]


def test_cli_query_repeated_allow_file_approves_each_identity(two_temp_databases):
    files = two_temp_databases
    result = _invoke_query_cli(
        [
            str(files["main"]),
            "select label from doc.review_item",
            "--attach",
            "doc",
            str(files["restricted"]),
            "--allow-file",
            str(files["approved"]),
            "--allow-file",
            str(files["restricted"]),
        ]
    )
    assert result.exit_code == 0, result.output
    assert json.loads(result.output) == [{"label": "RESTRICTED-BETA"}]


def test_cli_memory_allow_file_enforces_identity(two_temp_databases):
    files = two_temp_databases
    result = CliRunner().invoke(
        cli.cli,
        [
            "memory",
            "select label from doc.review_item",
            "--attach",
            "doc",
            str(files["restricted"]),
            "--allow-file",
            str(files["approved"]),
        ],
    )
    assert result.exit_code == 1
    assert "approved files" in result.output
    assert "RESTRICTED-BETA" not in result.output


def test_cli_query_help_documents_allow_file():
    result = CliRunner().invoke(cli.cli, ["query", "--help"])
    assert result.exit_code == 0
    assert "--allow-file" in result.output
    assert "PRAGMA database_list" in result.output
