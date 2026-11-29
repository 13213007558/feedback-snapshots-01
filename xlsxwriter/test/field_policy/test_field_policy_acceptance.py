###############################################################################
#
# Acceptance tests for XlsxWriter field output policies.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import os
import re
import tempfile
import unittest
import zipfile

from xlsxwriter import Workbook

CUSTOMER_FIELDS = [
    "CUST-NAME-ALPHA",
    "CUST-EMAIL-ALPHA",
    "CUST-PHONE-ALPHA",
    "CUST-ID-ALPHA",
    "CUST-NAME-BETA",
    "CUST-EMAIL-BETA",
    "CUST-PHONE-BETA",
    "CUST-ID-BETA",
]

SUMMARY_FIELDS = [
    "SUMMARY-ALPHA-APPROVED",
    "SUMMARY-BETA-APPROVED",
]


def _write_interleaved(workbook, policy_at_start=None):
    options = {}

    if policy_at_start is not None:
        options["field_policy"] = policy_at_start

    sheet_a = workbook.add_worksheet("Export")
    sheet_b = workbook.add_worksheet("Archive")

    # Interleave writes on the two worksheets. Only summaries are written to
    # the approved columns; customer fields go to the excluded columns.
    rows = [
        [SUMMARY_FIELDS[0], "CUST-NAME-ALPHA", "CUST-EMAIL-ALPHA"],
        [SUMMARY_FIELDS[1], "CUST-PHONE-ALPHA", "CUST-ID-ALPHA"],
        [SUMMARY_FIELDS[0], "CUST-NAME-BETA", "CUST-EMAIL-BETA"],
    ]

    for row, values in enumerate(rows):
        sheet_a.write(row, 0, values[0])
        sheet_a.write(row, 1, values[1])
        sheet_b.write(row, 1, values[2])
        sheet_a.write(row, 2, values[2])
        sheet_b.write(row, 0, values[0])
        sheet_b.write(row, 2, values[1])

    # Explicitly write the same approved summary and the same excluded value
    # on both sheets. Only the summary must survive.
    sheet_a.write("D1", SUMMARY_FIELDS[1])
    sheet_b.write("D1", SUMMARY_FIELDS[1])
    sheet_a.write("E1", "CUST-PHONE-BETA")
    sheet_b.write("E1", "CUST-PHONE-BETA")

    # The policy can be applied after the data is written.
    if policy_at_start is None:
        sheet_a.set_output_policy({"columns": ["A", "D"]})
        sheet_b.set_output_policy({"columns": ["A", "D"]})

    return sheet_a, sheet_b


def _zip_text(filename):
    with zipfile.ZipFile(filename) as xlsx_file:
        return {
            name: xlsx_file.read(name)
            for name in xlsx_file.namelist()
            if name.endswith(".xml") or name.endswith(".rels") or name.endswith(".vml")
        }


def _decoded_parts(filename):
    return {
        name: data.decode("utf-8", errors="replace")
        for name, data in _zip_text(filename).items()
    }


class TestFieldPolicyAcceptance(unittest.TestCase):
    """Verify the final ZIP and the temp files used before close."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.filename = os.path.join(self.tmpdir, "acceptance.xlsx")

    def tearDown(self):
        for name in os.listdir(self.tmpdir):
            path = os.path.join(self.tmpdir, name)
            if os.path.isdir(path):
                for child in os.listdir(path):
                    os.unlink(os.path.join(path, child))
                os.rmdir(path)
            else:
                os.unlink(path)

        os.rmdir(self.tmpdir)

    def test_zip_parts_only_contain_approved_strings(self):
        workbook = Workbook(self.filename)
        _write_interleaved(workbook)
        workbook.close()

        parts = _decoded_parts(self.filename)
        sheet1 = parts["xl/worksheets/sheet1.xml"]
        sheet2 = parts["xl/worksheets/sheet2.xml"]
        shared_strings = parts.get("xl/sharedStrings.xml", "")

        # The approved summary strings remain.
        for summary in SUMMARY_FIELDS:
            self.assertIn(summary, shared_strings)

        # No excluded customer value is present anywhere in the package.
        for secret in CUSTOMER_FIELDS:
            for name, xml in parts.items():
                self.assertNotIn(
                    secret,
                    xml,
                    msg=f"Excluded value {secret!r} leaked into {name}",
                )

        # Check the sheet cells: only columns A and D remain.
        for sheet in (sheet1, sheet2):
            refs = re.findall(r'<c r="([A-Z]+)(\d+)"', sheet)
            columns = {column for column, _ in refs}
            self.assertTrue(columns.issubset({"A", "D"}), columns)

            # The summary cells are present.
            office_refs = {(column, int(row)) for column, row in refs}
            self.assertIn(("A", 1), office_refs)
            self.assertIn(("D", 1), office_refs)

        # All shared string indices in both sheets point inside the table.
        unique_count = int(re.search(r'uniqueCount="(\d+)"', shared_strings).group(1))
        for sheet in (sheet1, sheet2):
            indices = re.findall(r't="s"><v>(\d+)</v>', sheet)
            for index in indices:
                self.assertLess(int(index), unique_count)

        # Each approved summary should appear exactly once in the table.
        for summary in SUMMARY_FIELDS:
            self.assertEqual(shared_strings.count(f"<t>{summary}</t>"), 1)

    def test_constant_memory_zip_and_temp_files(self):
        options = {
            "constant_memory": True,
            "in_memory": False,
            "tmpdir": self.tmpdir,
            "field_policy": {"columns": ["A", "D"]},
        }
        workbook = Workbook(self.filename, options)
        sheet_a, sheet_b = _write_interleaved(workbook, policy_at_start=True)

        temp_files = [
            sheet_a.row_data_filename,
            sheet_b.row_data_filename,
        ]

        # Flush and inspect the temp files before close. They must not contain
        # the excluded customer values once the policy has been applied.
        for sheet in (sheet_a, sheet_b):
            sheet.row_data_fh.flush()

        for temp_file in temp_files:
            self.assertTrue(os.path.exists(temp_file))

        # The policy was applied while writing, so excluded values never reach
        # the constant_memory row temp files.
        for temp_file in temp_files:
            with open(temp_file, encoding="utf-8") as temp_handle:
                data = temp_handle.read()

            for secret in CUSTOMER_FIELDS:
                self.assertNotIn(secret, data)

            for summary in SUMMARY_FIELDS:
                self.assertIn(summary, data)

        workbook.close()

        # The temp row files are removed after a successful close.
        for temp_file in temp_files:
            self.assertFalse(os.path.exists(temp_file))

        parts = _decoded_parts(self.filename)
        sheet1 = parts["xl/worksheets/sheet1.xml"]
        sheet2 = parts["xl/worksheets/sheet2.xml"]

        for secret in CUSTOMER_FIELDS:
            for name, xml in parts.items():
                self.assertNotIn(
                    secret,
                    xml,
                    msg=f"Excluded value {secret!r} leaked into {name}",
                )

        for sheet in (sheet1, sheet2):
            refs = re.findall(r'<c r="([A-Z]+)(\d+)"', sheet)
            columns = {column for column, _ in refs}
            self.assertTrue(columns.issubset({"A", "D"}), columns)

        # The constant_memory output uses inline strings, not an SST.
        self.assertNotIn("xl/sharedStrings.xml", parts)

    def test_failed_close_temp_file_is_removed(self):
        missing_dir = os.path.join(self.tmpdir, "missing")
        filename = os.path.join(missing_dir, "failure.xlsx")

        options = {
            "constant_memory": True,
            "in_memory": False,
            "tmpdir": self.tmpdir,
        }
        workbook = Workbook(filename, options)
        sheet = workbook.add_worksheet("Export")

        sheet.write("A1", SUMMARY_FIELDS[0])
        sheet.write("B1", "CUST-NAME-BETA")

        temp_file = sheet.row_data_filename
        self.assertTrue(os.path.exists(temp_file))

        with self.assertRaises(Exception):
            workbook.close()

        self.assertFalse(os.path.exists(temp_file))

        # No other temp row files or partial output are left behind.
        remaining = [
            name
            for name in os.listdir(self.tmpdir)
            if name.startswith("tmp") or name.endswith(".xlsx")
        ]
        self.assertEqual(remaining, [])
