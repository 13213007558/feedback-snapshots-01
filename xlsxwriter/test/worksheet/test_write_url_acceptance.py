###############################################################################
#
# Real-artifact acceptance tests for hyperlink write behavior.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import io
import unittest
import zipfile
from xml.etree import ElementTree as ET

from xlsxwriter.url import Url
from xlsxwriter.workbook import Workbook

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
DISPLAY = "Same display text"
INTERNAL = "internal:Approved!A1"


class TestHyperlinkAcceptance(unittest.TestCase):
    """
    Acceptance tests that build real .xlsx artifacts and read back the
    worksheet XML and relationship parts.

    """

    def _build(self, writer, rows):
        buffer = io.BytesIO()
        workbook = Workbook(buffer, {"in_memory": True})
        worksheet = workbook.add_worksheet("Report")
        workbook.add_worksheet("Approved")
        # Start at row 1 so the first case is in Excel row 2 (B2).
        for offset, value in enumerate(rows):
            writer(worksheet, offset + 1, value)
        workbook.close()
        return zipfile.ZipFile(io.BytesIO(buffer.getvalue()))

    def _read(self, xlsx):
        root = ET.fromstring(xlsx.read("xl/worksheets/sheet1.xml"))
        cells = {}
        for cell in root.findall(
            f"{{{MAIN_NS}}}sheetData/{{{MAIN_NS}}}row/{{{MAIN_NS}}}c"
        ):
            cells[cell.get("r")] = cell.find(f"{{{MAIN_NS}}}v").text

        shared = []
        for item in ET.fromstring(xlsx.read("xl/sharedStrings.xml")):
            shared.append("".join(t.text or "" for t in item.iter(f"{{{MAIN_NS}}}t")))

        links = {}
        for link in root.findall(f"{{{MAIN_NS}}}hyperlinks/{{{MAIN_NS}}}hyperlink"):
            links[link.get("ref")] = {
                key.split("}")[-1]: value for key, value in link.attrib.items()
            }

        rels = {}
        rel_path = "xl/worksheets/_rels/sheet1.xml.rels"
        if rel_path in xlsx.namelist():
            rel_root = ET.fromstring(xlsx.read(rel_path))
            for rel in rel_root:
                rels[rel.get("Id")] = rel.get("Target")

        return cells, shared, links, rels

    def _text(self, cells, shared, ref):
        value = cells[ref]
        return shared[int(value)]

    def test_same_display_across_write_modes(self):
        """Test a display matrix across auto, explicit and Url write modes."""
        rows = [INTERNAL, "https://example.invalid/report", "ordinary text"]

        def auto(worksheet, row, value):
            worksheet.write(row, 1, value)

        def explicit(worksheet, row, value):
            if value.startswith(("internal:", "http")):
                worksheet.write_url(row, 1, value, None, DISPLAY)
            else:
                worksheet.write_string(row, 1, value)

        def url_object(worksheet, row, value):
            if value.startswith(("internal:", "http")):
                url = Url(value)
                url.text = DISPLAY
                worksheet.write_url(row, 1, url)
            else:
                worksheet.write_string(row, 1, value)

        for writer in (auto, explicit, url_object):
            with self.subTest(writer=writer.__name__):
                xlsx = self._build(writer, rows)
                cells, shared, _, _ = self._read(xlsx)
                if writer is auto:
                    self.assertEqual(self._text(cells, shared, "B2"), "Approved!A1")
                else:
                    self.assertEqual(self._text(cells, shared, "B2"), DISPLAY)
                    self.assertEqual(self._text(cells, shared, "B3"), DISPLAY)

    def test_write_url_always_emits_external_relationships(self):
        """Test that write_url() emits real records for out-of-scope links."""
        rows = [
            "https://example.invalid/report",
            "http://example.invalid/report",
            "ftp://example.invalid/report",
            "mailto:ops@example.invalid",
            "file:///tmp/export.xlsx",
        ]

        def writer(worksheet, row, value):
            worksheet.write_url(row, 1, value, None, DISPLAY)

        xlsx = self._build(writer, rows)
        _, _, links, rels = self._read(xlsx)

        self.assertEqual(len(links), len(rows))
        self.assertEqual(len(rels), len(rows))
        for link in links.values():
            self.assertIn(link["id"], rels)

    def test_relationship_survives_overwrite_by_design(self):
        """Test that an overwritten link keeps its relationship by design."""
        buffer = io.BytesIO()
        workbook = Workbook(buffer, {"in_memory": True})
        worksheet = workbook.add_worksheet("Report")
        workbook.add_worksheet("Approved")

        # Documented behavior: the link is maintained when the cell string is
        # overwritten, so the relationship stays visible to an auditor.
        worksheet.write_url("A1", "https://example.invalid/report")
        worksheet.write_string("A1", DISPLAY)

        workbook.close()
        xlsx = zipfile.ZipFile(io.BytesIO(buffer.getvalue()))
        _, _, links, rels = self._read(xlsx)

        self.assertIn("A1", links)
        self.assertTrue(rels)
        self.assertEqual(rels[links["A1"]["id"]], "https://example.invalid/report")

    def test_out_of_scope_relationship_detected_after_mode_switch(self):
        """Test that an out-of-scope relationship is still auditable."""
        buffer = io.BytesIO()
        workbook = Workbook(buffer, {"in_memory": True})
        worksheet = workbook.add_worksheet("Report")
        workbook.add_worksheet("Approved")

        # A policy-compliant writer must use write_string() for this cell.
        # Deliberately use write_url() to simulate a mode-switch regression.
        worksheet.write_string("A1", DISPLAY)
        worksheet.write_url("A1", "https://example.invalid/regression", None, DISPLAY)

        workbook.close()
        xlsx = zipfile.ZipFile(io.BytesIO(buffer.getvalue()))
        cells, shared, links, rels = self._read(xlsx)

        self.assertIn("A1", links)
        target = rels[links["A1"]["id"]]
        self.assertEqual(target, "https://example.invalid/regression")
        self.assertEqual(self._text(cells, shared, "A1"), DISPLAY)

    def test_plain_control_never_links(self):
        """Test that ordinary text and colon text never become relationships."""
        rows = [
            "ordinary text",
            "note: internal:Approved!A1 is a reference",
            " http://example.invalid/x",
        ]

        def writer(worksheet, row, value):
            worksheet.write(row, 1, value)

        xlsx = self._build(writer, rows)
        _, _, links, rels = self._read(xlsx)

        self.assertEqual(links, {})
        self.assertEqual(rels, {})


if __name__ == "__main__":
    unittest.main()
