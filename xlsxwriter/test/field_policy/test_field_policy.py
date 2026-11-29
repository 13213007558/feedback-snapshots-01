###############################################################################
#
# Tests for XlsxWriter field output policies.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import os
import tempfile
import unittest
import zipfile

from xlsxwriter import Workbook
from xlsxwriter.exceptions import FieldPolicyError
from xlsxwriter.field_policy import FieldOutputPolicy
from xlsxwriter.worksheet import Worksheet


def _sheet_xml(filename, sheet):
    with zipfile.ZipFile(filename) as xlsx_file:
        return xlsx_file.read(f"xl/worksheets/sheet{sheet}.xml").decode("utf-8")


def _shared_strings(filename):
    with zipfile.ZipFile(filename) as xlsx_file:
        names = xlsx_file.namelist()
        if "xl/sharedStrings.xml" not in names:
            return ""

        return xlsx_file.read("xl/sharedStrings.xml").decode("utf-8")


class TestFieldOutputPolicy(unittest.TestCase):
    """Test the field output policy selectors."""

    def test_columns_allowlist(self):
        policy = FieldOutputPolicy(columns=["A", "C:E"])

        self.assertTrue(policy.allows_cell(0, 0))
        self.assertFalse(policy.allows_cell(0, 1))
        self.assertTrue(policy.allows_cell(0, 2))
        self.assertTrue(policy.allows_cell(9, 4))
        self.assertFalse(policy.allows_cell(9, 5))

    def test_cells_allowlist(self):
        policy = FieldOutputPolicy(cells=["B2:C3"])

        self.assertTrue(policy.allows_cell(1, 1))
        self.assertTrue(policy.allows_cell(2, 2))
        self.assertFalse(policy.allows_cell(0, 0))
        self.assertFalse(policy.allows_cell(3, 1))

    def test_column_and_cell_union(self):
        policy = FieldOutputPolicy(columns="A", cells="C3")

        self.assertTrue(policy.allows_cell(100, 0))
        self.assertTrue(policy.allows_cell(2, 2))
        self.assertFalse(policy.allows_cell(100, 1))

    def test_hidden_sheet_excluded(self):
        worksheet_a = Worksheet()
        worksheet_a.name = "Visible"
        worksheet_a.hidden = 0

        worksheet_b = Worksheet()
        worksheet_b.name = "Hidden"
        worksheet_b.hidden = 1

        policy = FieldOutputPolicy(columns="A")

        self.assertTrue(policy.allows_sheet(worksheet_a))
        self.assertFalse(policy.allows_sheet(worksheet_b))

        policy = FieldOutputPolicy(columns="A", include_hidden_sheets=True)
        self.assertTrue(policy.allows_sheet(worksheet_b))

    def test_dict_coercion(self):
        policy = FieldOutputPolicy.coerce({"allowed_columns": "A:C"})
        self.assertIsInstance(policy, FieldOutputPolicy)
        self.assertEqual(policy.columns, (0, 1, 2))

    def test_invalid_selector(self):
        with self.assertRaises(ValueError):
            FieldOutputPolicy(columns="A1")

        with self.assertRaises(ValueError):
            FieldOutputPolicy(cells="Z")

        with self.assertRaises(FieldPolicyError):
            Workbook(options={"field_policy": {"columns": "A1"}})


class TestFieldPolicyWorkbook(unittest.TestCase):
    """Test field output policies against the actual XLSX XML."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self):
        for name in os.listdir(self.tmpdir):
            os.unlink(os.path.join(self.tmpdir, name))

        os.rmdir(self.tmpdir)

    def test_basic_columns_shared_strings(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        workbook = Workbook(filename, {"field_policy": {"columns": "A"}})
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "approved summary")
        worksheet.write("B1", "customer-secret")
        worksheet.write("C1", "customer-email")
        worksheet.write("A2", "second summary")
        worksheet.write("B2", "another-secret")

        workbook.close()

        sheet_xml = _sheet_xml(filename, 1)
        strings = _shared_strings(filename)

        self.assertIn("approved summary", strings)
        self.assertIn("second summary", strings)
        self.assertNotIn("customer-secret", strings)
        self.assertNotIn("customer-email", strings)
        self.assertNotIn("another-secret", strings)

        self.assertNotIn('<row r="2"', sheet_xml.split("A2")[0])
        self.assertIn('r="A1"', sheet_xml)
        self.assertIn('r="A2"', sheet_xml)
        self.assertNotIn('r="B1"', sheet_xml)
        self.assertNotIn('r="C1"', sheet_xml)
        self.assertNotIn('r="B2"', sheet_xml)

    def test_interleaved_worksheets(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        workbook = Workbook(filename)
        worksheet1 = workbook.add_worksheet("Internal")
        worksheet2 = workbook.add_worksheet("Customer")

        # Write the same secret string on both sheets before the policy is set.
        worksheet1.write("A1", "same-secret-value")
        worksheet2.write("A1", "same-secret-value")

        worksheet1.write("B1", "internal-only")
        worksheet2.write("B1", "external-secret")

        worksheet1.write("A2", "summary-one")
        worksheet2.write("A2", "summary-two")

        worksheet1.set_output_policy({"columns": "A"})
        worksheet2.set_output_policy({"columns": "A"})

        workbook.close()

        sheet1_xml = _sheet_xml(filename, 1)
        sheet2_xml = _sheet_xml(filename, 2)
        strings = _shared_strings(filename)

        # The shared string appears in both sheets so it is still approved.
        self.assertIn('r="A1"', sheet1_xml)
        self.assertIn('r="A1"', sheet2_xml)
        self.assertIn("same-secret-value", strings)

        # Strings that only appeared in excluded columns are removed.
        for secret in ("internal-only", "external-secret"):
            self.assertNotIn(secret, sheet1_xml)
            self.assertNotIn(secret, sheet2_xml)
            self.assertNotIn(secret, strings)

        self.assertIn("summary-one", strings)
        self.assertIn("summary-two", strings)

    def test_overwritten_string_removed(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        workbook = Workbook(filename, {"field_policy": {"columns": "A"}})
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "draft-secret")
        worksheet.write("A1", "published")

        workbook.close()

        strings = _shared_strings(filename)
        sheet_xml = _sheet_xml(filename, 1)

        self.assertNotIn("draft-secret", strings)
        self.assertIn("published", strings)
        self.assertRegex(sheet_xml, r'<c r="A1" t="s"><v>\d+</v></c>')

    def test_constant_memory_excludes_secret(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        options = {
            "constant_memory": True,
            "in_memory": False,
            "tmpdir": self.tmpdir,
            "field_policy": {"columns": "A"},
        }
        workbook = Workbook(filename, options)
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "approved")
        worksheet.write("B1", "inline-secret")
        worksheet.write("A2", "summary")
        worksheet.write("B2", "inline-secret-2")

        workbook.close()

        sheet_xml = _sheet_xml(filename, 1)

        self.assertIn("approved", sheet_xml)
        self.assertIn("summary", sheet_xml)
        self.assertNotIn("inline-secret", sheet_xml)
        self.assertNotIn("inline-secret-2", sheet_xml)

        self.assertEqual(_shared_strings(filename), "")

    def test_constant_memory_late_policy(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        options = {
            "constant_memory": True,
            "in_memory": False,
            "tmpdir": self.tmpdir,
        }
        workbook = Workbook(filename, options)
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "approved")
        worksheet.write("B1", "late-secret")
        worksheet.write("A2", "summary")
        worksheet.write("B2", "late-secret-2")

        # Apply the policy after the rows have been flushed to the temp file.
        worksheet.set_output_policy({"columns": "A"})

        workbook.close()

        sheet_xml = _sheet_xml(filename, 1)

        self.assertIn("approved", sheet_xml)
        self.assertIn("summary", sheet_xml)
        self.assertNotIn("late-secret", sheet_xml)
        self.assertNotIn("late-secret-2", sheet_xml)

    def test_failed_close_removes_temp_files(self):
        filename = os.path.join(self.tmpdir, "missing", "test.xlsx")

        options = {
            "constant_memory": True,
            "in_memory": False,
            "tmpdir": self.tmpdir,
        }
        workbook = Workbook(filename, options)
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "approved")
        worksheet.write("B1", "failed-close-secret")

        row_temp_files = [
            worksheet.row_data_filename,
        ]

        with self.assertRaises(Exception):
            workbook.close()

        for temp_file in row_temp_files:
            if temp_file is not None:
                self.assertFalse(os.path.exists(temp_file))

    def test_hidden_sheet_excluded(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        workbook = Workbook(filename, {"field_policy": {"columns": "A"}})
        visible = workbook.add_worksheet("Visible")
        hidden = workbook.add_worksheet("Hidden")

        visible.write("A1", "visible-summary")
        visible.write("B1", "visible-secret")

        hidden.write("A1", "hidden-summary")
        hidden.write("B1", "hidden-secret")
        hidden.hide()

        workbook.close()

        visible_xml = _sheet_xml(filename, 1)
        hidden_xml = _sheet_xml(filename, 2)
        strings = _shared_strings(filename)

        self.assertIn('r="A1"', visible_xml)
        self.assertNotIn('r="B1"', visible_xml)
        self.assertIn("visible-summary", strings)
        self.assertNotIn("visible-secret", strings)

        # The hidden sheet keeps its structure but has no cell values.
        self.assertNotIn("hidden-summary", hidden_xml)
        self.assertNotIn("hidden-secret", hidden_xml)
        self.assertNotIn("hidden-summary", strings)
        self.assertNotIn("hidden-secret", strings)

    def test_comment_and_hyperlink_excluded(self):
        filename = os.path.join(self.tmpdir, "test.xlsx")

        workbook = Workbook(filename, {"field_policy": {"columns": "A"}})
        worksheet = workbook.add_worksheet()

        worksheet.write("A1", "approved")
        worksheet.write("B1", "secret")
        worksheet.write_comment("B1", "secret comment")
        worksheet.write_url("B2", "https://example.com/secret")

        workbook.close()

        with zipfile.ZipFile(filename) as xlsx_file:
            names = xlsx_file.namelist()
            sheet_xml = xlsx_file.read("xl/worksheets/sheet1.xml").decode()

            comments = ""
            if "xl/comments1.xml" in names:
                comments = xlsx_file.read("xl/comments1.xml").decode()

            rels = ""
            if "xl/worksheets/_rels/sheet1.xml.rels" in names:
                rels = xlsx_file.read("xl/worksheets/_rels/sheet1.xml.rels").decode()

        self.assertNotIn("secret comment", comments)
        self.assertNotIn("example.com", rels)
        self.assertNotIn("example.com", sheet_xml)
