###############################################################################
#
# Tests for XlsxWriter.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c), 2013-2026, John McNamara, jmcnamara@cpan.org
#

import io
import os
import unittest
import zipfile
from xml.etree import ElementTree as ET

from xlsxwriter.exceptions import ClassificationError
from xlsxwriter.workbook import Workbook

COMMENTS_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def _read_comment_file(xlsx):
    """Return the authors and (ref, author, text) records from comments1.xml."""

    root = ET.fromstring(xlsx.read("xl/comments1.xml"))
    authors = [
        author.text or ""
        for author in root.findall(
            f"{{{COMMENTS_NS}}}authors/{{{COMMENTS_NS}}}author"
        )
    ]
    records = []
    for comment in root.findall(
        f"{{{COMMENTS_NS}}}commentList/{{{COMMENTS_NS}}}comment"
    ):
        text = "".join(
            element.text or ""
            for element in comment.iter(f"{{{COMMENTS_NS}}}t")
        )
        author_id = int(comment.get("authorId", -1))
        author = authors[author_id] if author_id >= 0 else None
        records.append((comment.get("ref"), author, text))
    return authors, records


def _read_custom_properties(xlsx):
    """Return a name -> value map from docProps/custom.xml."""

    if "docProps/custom.xml" not in xlsx.namelist():
        return {}

    ns = {
        "cp": "http://schemas.openxmlformats.org/"
        "officeDocument/2006/custom-properties"
    }
    root = ET.fromstring(xlsx.read("docProps/custom.xml"))
    properties = {}
    for prop in root.findall("cp:property", ns):
        properties[prop.get("name")] = "".join(prop.itertext())
    return properties


def _read_core_properties(xlsx):
    """Return a tag -> text map from docProps/core.xml."""

    root = ET.fromstring(xlsx.read("docProps/core.xml"))
    return {element.tag.split("}")[-1]: element.text or "" for element in root}


def _build_workbook():
    """Return a workbook with public, internal and anonymous metadata."""

    workbook = Workbook(io.BytesIO(), {"in_memory": True})
    workbook.set_properties(
        {"title": "Audit summary", "subject": "Public summary", "author": "Mallory"}
    )
    workbook.set_custom_property("Handler", "Mallory")
    workbook.set_custom_property("Review state", "Complete", classification="public")

    worksheet = workbook.add_worksheet("Report")
    worksheet.write("A1", "Public summary")
    worksheet.write_comment("A1", "Approved for sharing", {"author": "Mallory"})
    worksheet.write_comment(
        "B2",
        "Internal review note",
        {"author": "Mallory", "classification": "internal"},
    )
    return workbook


class TestSaveClassification(unittest.TestCase):
    """Test audience-filtered metadata in real XLSX artifacts."""

    def setUp(self):
        self.workbook = _build_workbook()

    def tearDown(self):
        self.workbook.fileclosed = 1

    def _save(self, audience):
        buffer = io.BytesIO()
        self.workbook.save(buffer, audience)
        return zipfile.ZipFile(io.BytesIO(buffer.getvalue()))

    def test_internal_save_keeps_all_metadata(self):
        """Test that the internal copy keeps classified metadata."""

        xlsx = self._save("internal")
        authors, records = _read_comment_file(xlsx)

        self.assertEqual(authors, ["Mallory"])
        self.assertEqual(
            records,
            [
                ("A1", "Mallory", "Approved for sharing"),
                ("B2", "Mallory", "Internal review note"),
            ],
        )
        self.assertEqual(
            _read_custom_properties(xlsx),
            {"Handler": "Mallory", "Review state": "Complete"},
        )
        self.assertEqual(_read_core_properties(xlsx)["creator"], "Mallory")

    def test_customer_save_anonymizes_and_filters(self):
        """Test that the customer copy keeps only public metadata."""

        xlsx = self._save("customer")
        authors, records = _read_comment_file(xlsx)

        self.assertEqual(authors, ["Anonymous 1"])
        self.assertEqual(
            records, [("A1", "Anonymous 1", "Approved for sharing")]
        )
        self.assertEqual(_read_custom_properties(xlsx), {"Review state": "Complete"})
        self.assertEqual(_read_core_properties(xlsx)["creator"], "")

    def test_customer_author_matches_internal_minimum_evidence(self):
        """Test that the anonymous author still maps to the internal author."""

        internal = self._save("internal")
        customer = self._save("customer")

        _, internal_records = _read_comment_file(internal)
        _, customer_records = _read_comment_file(customer)

        internal_public = [record for record in internal_records if record[0] == "A1"]
        self.assertEqual(len(internal_public), 1)
        self.assertEqual(len(customer_records), 1)
        self.assertEqual(internal_public[0][2], customer_records[0][2])
        self.assertNotEqual(internal_public[0][1], customer_records[0][1])

    def test_saves_do_not_mutate_source(self):
        """Test that saving one audience doesn't change the next save."""

        self._save("customer")
        internal = self._save("internal")
        authors, records = _read_comment_file(internal)

        self.assertEqual(authors, ["Mallory"])
        self.assertEqual(len(records), 2)
        self.assertEqual(
            self.workbook.worksheets()[0].comments[0][0].author, "Mallory"
        )

    def test_public_author_can_remain_public(self):
        """Test that a public author classification keeps the real name."""

        self.workbook.set_metadata_policy({"comment_authors": "public"})

        xlsx = self._save("customer")
        authors, records = _read_comment_file(xlsx)

        # B2 is explicitly internal and is withheld; A1 keeps its real author.
        self.assertEqual(authors, ["Mallory"])
        self.assertEqual(records, [("A1", "Mallory", "Approved for sharing")])

    def test_explicit_comment_classification_wins(self):
        """Test that an explicit comment classification overrides policy."""

        self.workbook.set_metadata_policy(
            {"comments": "public", "comment_authors": "public"}
        )

        xlsx = self._save("customer")
        _, records = _read_comment_file(xlsx)

        # The explicitly internal B2 comment is still withheld.
        self.assertEqual(
            records, [("A1", "Mallory", "Approved for sharing")]
        )

    def test_unknown_audience_raises(self):
        """Test that an unknown audience is rejected."""

        with self.assertRaises(ClassificationError):
            self.workbook.save(io.BytesIO(), "partner")

    def test_unknown_policy_option_raises(self):
        """Test that an unknown policy option is rejected."""

        with self.assertRaises(ClassificationError):
            self.workbook.set_metadata_policy({"comment": "public"})

    def test_unknown_classification_raises(self):
        """Test that an unknown classification is rejected."""

        with self.assertRaises(ClassificationError):
            self.workbook.set_custom_property(
                "Handler", "Mallory", classification="secret"
            )

        worksheet = self.workbook.worksheets()[0]
        with self.assertRaises(ClassificationError):
            worksheet.write_comment("C3", "Note", {"classification": "secret"})

    def test_base_close_and_classified_saves_are_independent(self):
        """Test that close() writes the unfiltered base copy."""

        base = io.BytesIO()
        workbook = Workbook(base, {"in_memory": True})
        workbook.set_properties({"author": "Mallory"})
        workbook.set_custom_property("Handler", "Mallory")
        worksheet = workbook.add_worksheet("Report")
        worksheet.write("A1", "Summary")
        worksheet.write_comment("A1", "Note", {"author": "Mallory"})

        internal = io.BytesIO()
        customer = io.BytesIO()
        workbook.save(internal, "internal")
        workbook.save(customer, "customer")
        workbook.close()

        base_xlsx = zipfile.ZipFile(io.BytesIO(base.getvalue()))
        internal_xlsx = zipfile.ZipFile(io.BytesIO(internal.getvalue()))
        customer_xlsx = zipfile.ZipFile(io.BytesIO(customer.getvalue()))

        for xlsx in (base_xlsx, internal_xlsx):
            self.assertEqual(_read_comment_file(xlsx)[0], ["Mallory"])
            self.assertEqual(_read_custom_properties(xlsx), {"Handler": "Mallory"})

        self.assertEqual(_read_comment_file(customer_xlsx)[0], ["Anonymous 1"])
        self.assertEqual(_read_custom_properties(customer_xlsx), {})

    def test_no_comments_remain_after_filtering(self):
        """Test a customer copy where every comment is internal."""

        workbook = Workbook(io.BytesIO(), {"in_memory": True})
        worksheet = workbook.add_worksheet("Report")
        worksheet.write("A1", "Summary")
        worksheet.write_comment(
            "A1", "Internal only", {"author": "Mallory", "classification": "internal"}
        )

        buffer = io.BytesIO()
        workbook.save(buffer, "customer")
        xlsx = zipfile.ZipFile(io.BytesIO(buffer.getvalue()))

        self.assertNotIn("xl/comments1.xml", xlsx.namelist())
        self.assertNotIn("xl/worksheets/_rels/sheet1.xml.rels", xlsx.namelist())
        sheet = xlsx.read("xl/worksheets/sheet1.xml").decode()
        self.assertNotIn("legacyDrawing", sheet)

    def test_custom_property_policy_sets_default(self):
        """Test that a property policy classifies unmarked custom properties."""

        workbook = Workbook(io.BytesIO(), {"in_memory": True})
        workbook.set_metadata_policy({"custom_properties": "public"})
        workbook.set_custom_property("Review state", "Complete")
        workbook.add_worksheet().write("A1", "Summary")

        buffer = io.BytesIO()
        workbook.save(buffer, "customer")
        xlsx = zipfile.ZipFile(io.BytesIO(buffer.getvalue()))

        self.assertEqual(
            _read_custom_properties(xlsx), {"Review state": "Complete"}
        )

    def test_repeated_saves_are_idempotent(self):
        """Test that re-using the same source for saves keeps metadata stable."""

        first = self._save("customer")
        second = self._save("customer")

        self.assertEqual(_read_comment_file(first), _read_comment_file(second))
        self.assertEqual(
            _read_custom_properties(first), _read_custom_properties(second)
        )
        self.assertEqual(
            _read_core_properties(first), _read_core_properties(second)
        )

    def test_file_target(self):
        """Test that save() accepts a filename target."""

        tmpdir = os.environ.get("TMPDIR", ".")
        internal = os.path.join(tmpdir, "classified_internal.xlsx")
        customer = os.path.join(tmpdir, "classified_customer.xlsx")

        try:
            self.workbook.save(internal, "internal")
            self.workbook.save(customer, "customer")

            with zipfile.ZipFile(internal) as xlsx:
                self.assertEqual(_read_comment_file(xlsx)[0], ["Mallory"])
            with zipfile.ZipFile(customer) as xlsx:
                self.assertEqual(_read_comment_file(xlsx)[0], ["Anonymous 1"])
        finally:
            for path in (internal, customer):
                if os.path.exists(path):
                    os.remove(path)


if __name__ == "__main__":
    unittest.main()
