###############################################################################
#
# Tests for XlsxWriter.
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


class TestWriteUrl(unittest.TestCase):
    """
    Test the Worksheet write_url() method for string and Url inputs.

    """

    def _workbook(self):
        self.buffer = io.BytesIO()
        self.workbook = Workbook(self.buffer, {"in_memory": True})
        self.worksheet = self.workbook.add_worksheet()
        self.workbook.add_worksheet("Approved")

    def _close(self):
        self.workbook.close()
        return zipfile.ZipFile(io.BytesIO(self.buffer.getvalue()))

    def _hyperlinks(self, xlsx):
        root = ET.fromstring(xlsx.read("xl/worksheets/sheet1.xml"))
        return [
            {key.split("}")[-1]: value for key, value in link.attrib.items()}
            for link in root.findall(f"{{{MAIN_NS}}}hyperlinks/{{{MAIN_NS}}}hyperlink")
        ]

    def _shared_strings(self, xlsx):
        shared = []
        for item in ET.fromstring(xlsx.read("xl/sharedStrings.xml")):
            shared.append("".join(t.text or "" for t in item.iter(f"{{{MAIN_NS}}}t")))
        return shared

    def _cell_string(self, xlsx, ref):
        root = ET.fromstring(xlsx.read("xl/worksheets/sheet1.xml"))
        for cell in root.findall(
            f"{{{MAIN_NS}}}sheetData/{{{MAIN_NS}}}row/{{{MAIN_NS}}}c"
        ):
            if cell.get("r") == ref:
                value = cell.find(f"{{{MAIN_NS}}}v")
                return self._shared_strings(xlsx)[int(value.text)]
        return None

    def test_url_object_uses_string_argument(self):
        """Test that Url objects honor an explicit display string."""
        self._workbook()
        self.worksheet.write_url("A1", Url("internal:Approved!A1"), None, "Same text")
        xlsx = self._close()
        self.assertEqual(self._cell_string(xlsx, "A1"), "Same text")
        self.assertEqual(self._hyperlinks(xlsx)[0]["display"], "Same text")

    def test_url_object_uses_tip_argument(self):
        """Test that Url objects honor an explicit tooltip."""
        self._workbook()
        self.worksheet.write_url(
            "A1", Url("internal:Approved!A1"), None, "Same text", "A tip"
        )
        xlsx = self._close()
        self.assertEqual(self._hyperlinks(xlsx)[0]["tooltip"], "A tip")

    def test_url_object_honors_max_url_length(self):
        """Test that prebuilt Url objects honor the worksheet URL limit."""
        self.buffer = io.BytesIO()
        self.workbook = Workbook(
            self.buffer, {"in_memory": True, "max_url_length": 255}
        )
        self.worksheet = self.workbook.add_worksheet()
        long_url = "http://example.invalid/" + "a" * 300

        self.assertEqual(self.worksheet.write_url("A1", Url(long_url)), -3)
        xlsx = self._close()
        self.assertEqual(self._hyperlinks(xlsx), [])
        self.assertNotIn("xl/worksheets/_rels/sheet1.xml.rels", xlsx.namelist())

    def test_plain_text_is_not_auto_linked(self):
        """Test that plain strings do not become hyperlinks."""
        self._workbook()
        self.worksheet.write_string("A1", "http://example.invalid/plain")
        self.worksheet.write("A2", "note: internal:Approved!A1 is a reference")
        xlsx = self._close()
        self.assertEqual(self._hyperlinks(xlsx), [])
        self.assertNotIn("xl/worksheets/_rels/sheet1.xml.rels", xlsx.namelist())


if __name__ == "__main__":
    unittest.main()
