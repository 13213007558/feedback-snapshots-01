import csv
import json

import pytest
from click.testing import CliRunner

from sqlite_utils import Database, cli
from sqlite_utils.export_guard import (
    REDACTED_NOT_APPROVED,
    REDACTED_UNKNOWN_SOURCE,
    Decision,
    plan_export_decisions,
)

SECRET = "internal-secret-42"

# Public column and internal column share the same alias, plus a normal
# calculation on an approved column, a calculation derived from the
# internal column and an expression whose source cannot be verified
QUERY = (
    "select name as shared, "
    "internal_notes as shared, "
    "views * 2 as doubled_views, "
    "length(internal_notes) as note_length, "
    "(select count(*) from reports) as total "
    "from reports order by views desc"
)

APPROVE = ["--approve-column", "name", "--approve-column", "views"]


@pytest.fixture
def db_path(tmp_path):
    path = str(tmp_path / "export.db")
    db = Database(path)
    with db.conn:
        db["reports"].insert_all(
            [
                {"name": "public-report", "internal_notes": SECRET, "views": 10},
                {
                    "name": "second-report",
                    "internal_notes": "hidden-" + SECRET,
                    "views": 5,
                },
                # Blank public value - the internal value must not leak
                # into the empty cell or any other column
                {"name": None, "internal_notes": "blank-" + SECRET, "views": 0},
            ]
        )
    return path


def _invoke(db_path, extra):
    result = CliRunner().invoke(cli.cli, [db_path, QUERY] + extra + APPROVE)
    assert result.exit_code == 0, result.output
    return result.output


def test_export_guard_csv_file(db_path, tmp_path):
    out = tmp_path / "export.csv"
    out.write_text(_invoke(db_path, ["--csv"]))
    content = out.read_text()
    # The internal value must not appear anywhere in the file
    assert SECRET not in content
    rows = list(csv.reader(content.splitlines()))
    # Approved results keep a clear column identity, redacted columns stay
    # in position so no values shift into same-named columns
    assert rows[0] == ["shared", "shared", "doubled_views", "note_length", "total"]
    assert rows[1] == [
        "public-report",
        REDACTED_NOT_APPROVED,
        "20",
        REDACTED_NOT_APPROVED,
        REDACTED_UNKNOWN_SOURCE,
    ]
    assert rows[2] == [
        "second-report",
        REDACTED_NOT_APPROVED,
        "10",
        REDACTED_NOT_APPROVED,
        REDACTED_UNKNOWN_SOURCE,
    ]
    # Blank approved value stays blank, internal value is still redacted
    assert rows[3] == [
        "",
        REDACTED_NOT_APPROVED,
        "0",
        REDACTED_NOT_APPROVED,
        REDACTED_UNKNOWN_SOURCE,
    ]


def test_export_guard_json_file(db_path, tmp_path):
    out = tmp_path / "export.json"
    out.write_text(_invoke(db_path, []))
    content = out.read_text()
    assert SECRET not in content
    data = json.loads(content)
    assert data == [
        {
            "shared": "public-report",
            "shared_2": REDACTED_NOT_APPROVED,
            "doubled_views": 20,
            "note_length": REDACTED_NOT_APPROVED,
            "total": REDACTED_UNKNOWN_SOURCE,
        },
        {
            "shared": "second-report",
            "shared_2": REDACTED_NOT_APPROVED,
            "doubled_views": 10,
            "note_length": REDACTED_NOT_APPROVED,
            "total": REDACTED_UNKNOWN_SOURCE,
        },
        {
            "shared": None,
            "shared_2": REDACTED_NOT_APPROVED,
            "doubled_views": 0,
            "note_length": REDACTED_NOT_APPROVED,
            "total": REDACTED_UNKNOWN_SOURCE,
        },
    ]


def test_export_guard_csv_and_json_same_decisions(db_path, tmp_path):
    csv_path = tmp_path / "export.csv"
    csv_path.write_text(_invoke(db_path, ["--csv"]))
    json_path = tmp_path / "export.json"
    json_path.write_text(_invoke(db_path, []))
    csv_rows = list(csv.reader(csv_path.read_text().splitlines()))
    headers = csv_rows[0]
    json_rows = json.loads(json_path.read_text())
    markers = {REDACTED_NOT_APPROVED, REDACTED_UNKNOWN_SOURCE}
    for csv_row, json_row in zip(csv_rows[1:], json_rows):
        json_values = [json_row[key] for key in json_row]
        assert len(csv_row) == len(headers) == len(json_values)
        for csv_cell, json_value in zip(csv_row, json_values):
            # CSV and JSON redact exactly the same cells
            assert (csv_cell in markers) == (json_value in markers)


def test_export_guard_not_applied_without_option(db_path):
    result = CliRunner().invoke(cli.cli, [db_path, QUERY, "--csv"])
    assert result.exit_code == 0, result.output
    assert SECRET in result.output


@pytest.mark.parametrize(
    "sql,headers,approved,expected",
    [
        # Plain columns and aliases are checked by source, not by alias
        (
            "select name, internal_notes as name from reports",
            ["name", "name"],
            {"name"},
            [Decision.ALLOW, Decision.NOT_APPROVED],
        ),
        # Qualified references resolve to the column part
        (
            "select r.name, r.internal_notes from reports r",
            ["name", "internal_notes"],
            {"name"},
            [Decision.ALLOW, Decision.NOT_APPROVED],
        ),
        # Case-insensitive matching against the allowlist
        (
            "select NAME from reports",
            ["NAME"],
            {"name"},
            [Decision.ALLOW],
        ),
        # Star expansion is decided per expanded column header
        (
            "select * from reports",
            ["name", "internal_notes", "views"],
            {"name", "views"},
            [Decision.ALLOW, Decision.NOT_APPROVED, Decision.ALLOW],
        ),
        (
            "select t.*, 1 as one from reports t",
            ["name", "internal_notes", "one"],
            {"name"},
            [Decision.ALLOW, Decision.NOT_APPROVED, Decision.ALLOW],
        ),
        # Expressions are allowed only if every referenced column is approved
        (
            "select views * 2, upper(name), length(internal_notes) from reports",
            ["views * 2", "upper(name)", "length(internal_notes)"],
            {"name", "views"},
            [Decision.ALLOW, Decision.ALLOW, Decision.NOT_APPROVED],
        ),
        # Constants and parameters carry no column data
        (
            "select 1 + 1, :value, 'text' from reports",
            ["1 + 1", ":value", "'text'"],
            {"name"},
            [Decision.ALLOW, Decision.ALLOW, Decision.ALLOW],
        ),
        # Unverifiable shapes are redacted with the unknown-source marker
        (
            "select (select count(*) from reports) as total from reports",
            ["total"],
            {"name"},
            [Decision.UNKNOWN],
        ),
        (
            "select count(*) from reports",
            ["count(*)"],
            {"name"},
            [Decision.UNKNOWN],
        ),
        (
            "with x as (select 1) select name from reports",
            ["name"],
            {"name"},
            [Decision.UNKNOWN],
        ),
        (
            "select name from reports union select name from reports",
            ["name"],
            {"name"},
            [Decision.UNKNOWN],
        ),
        (
            "select t1.*, t2.* from a t1 join b t2",
            ["a", "b"],
            {"a", "b"},
            [Decision.UNKNOWN, Decision.UNKNOWN],
        ),
        # Column count mismatch fails closed
        (
            "select name from reports",
            ["name", "extra"],
            {"name"},
            [Decision.UNKNOWN, Decision.UNKNOWN],
        ),
    ],
)
def test_plan_export_decisions(sql, headers, approved, expected):
    assert plan_export_decisions(sql, headers, approved) == expected
