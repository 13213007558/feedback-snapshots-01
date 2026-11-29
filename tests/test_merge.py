# pyright: reportPrivateUsage=false

"""Test suite for `docx.merge` and `Document.merge()`."""

from __future__ import annotations

import io

from docx import Document
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.shared import Emu

from .unitutil.file import test_file

_SHARED_IMAGE = test_file("python-icon.png")
_OTHER_IMAGE = test_file("python-powered.png")


def _document_with_picture(caption: str, image: str = _SHARED_IMAGE):
    """Return document with one paragraph of text and one captioned picture."""
    document = Document()
    document.add_paragraph("body of %s" % caption)
    run = document.add_paragraph().add_run()
    picture = run.add_picture(image, width=Emu(304800), height=Emu(304800))
    picture.caption = caption
    return document


class DescribeDocumentMerge:
    """Round-trip tests for `Document.merge()`."""

    def it_appends_the_source_body_content(self):
        target = _document_with_picture("public caption")
        source = _document_with_picture("internal caption")

        target.merge(source)

        body_text = [p.text for p in target.paragraphs]
        assert body_text == [
            "body of public caption",
            "",
            "body of internal caption",
            "",
        ]

    def it_accepts_a_path_or_file_like_source(self):
        target = _document_with_picture("target")
        source = _document_with_picture("from path")
        stream = io.BytesIO()
        source.save(stream)
        stream.seek(0)

        returned = target.merge(stream)

        assert returned is target
        assert "body of from path" in [p.text for p in target.paragraphs]

    def it_shares_image_bytes_but_keeps_each_caption(self):
        # -- both documents embed the *same* image bytes with distinct captions --
        target = _document_with_picture("public caption")
        source = _document_with_picture("internal caption")

        target.merge(source)

        shapes = list(target.inline_shapes)
        assert [s.caption for s in shapes] == ["public caption", "internal caption"]
        image_parts = list(target.part.package.image_parts)
        assert len(image_parts) == 1

    def it_keeps_one_relationship_per_reference_when_labels_differ(self):
        target = Document()
        target.add_paragraph("target")
        source = Document()
        source.add_paragraph("source")
        _add_picture(source, "internal caption", "internal")

        target.merge(source)

        rels = [rel for rel in target.part.rels.values() if rel.reltype == RT.IMAGE]
        assert len(rels) == 1
        assert rels[0].classification == "internal"

    def it_preserves_both_labels_for_shared_bytes(self):
        # -- the crux: same bytes, one public reference and one internal reference --
        target = Document()
        target.add_paragraph("target")
        _add_picture(target, "public caption", "public")

        source = Document()
        source.add_paragraph("source")
        _add_picture(source, "internal caption", "internal")

        target.merge(source)

        rels = [rel for rel in target.part.rels.values() if rel.reltype == RT.IMAGE]
        assert sorted(rel.classification for rel in rels) == ["internal", "public"]
        # -- and there is still only one media part behind those two references --
        assert len(list(target.part.package.image_parts)) == 1

    def it_round_trips_labels_and_captions_through_save_and_reload(self):
        target = Document()
        target.add_paragraph("target")
        _add_picture(target, "public caption", "public")
        source = Document()
        source.add_paragraph("source")
        _add_picture(source, "internal caption", "internal")

        target.merge(source)
        stream = io.BytesIO()
        target.save(stream)
        stream.seek(0)
        reopened = Document(stream)

        shapes = list(reopened.inline_shapes)
        assert [(s.caption, s.classification) for s in shapes] == [
            ("public caption", "public"),
            ("internal caption", "internal"),
        ]
        assert len(list(reopened.part.package.image_parts)) == 1

    def it_gives_imported_drawings_unique_ids(self):
        target = Document()
        _add_picture(target, "public", "public")
        source = Document()
        _add_picture(source, "internal", "internal")

        target.merge(source)

        ids = [docPr.id for docPr in target.element.body.xpath(".//wp:docPr")]
        assert len(ids) == len(set(ids)) == 2

    def it_gives_unique_ids_to_multiple_drawings_in_one_paragraph(self):
        target = Document()
        _add_picture(target, "public", "public")
        source = Document()
        run = source.add_paragraph().add_run()
        for caption in ("first", "second"):
            picture = run.add_picture(
                _SHARED_IMAGE, width=Emu(304800), height=Emu(304800), classification="internal"
            )
            picture.caption = caption

        target.merge(source)

        ids = [docPr.id for docPr in target.element.body.xpath(".//wp:docPr")]
        assert len(ids) == len(set(ids)) == 3

    def it_does_not_dedupe_references_across_different_bytes(self):
        target = Document()
        target.add_paragraph("target")
        _add_picture(target, "public caption", "public", image=_SHARED_IMAGE)
        source = Document()
        source.add_paragraph("source")
        _add_picture(source, "other caption", "internal", image=_OTHER_IMAGE)

        target.merge(source)

        assert len(list(target.part.package.image_parts)) == 2

    def it_relinks_linked_pictures_to_their_external_target(self):
        target = Document()
        target.add_paragraph("target")
        source = Document()
        source.add_paragraph("source")
        _add_linked_picture(source, "http://example.com/external.png")

        target.merge(source)

        external_rels = [
            rel
            for rel in target.part.rels.values()
            if rel.reltype == RT.IMAGE and rel.is_external
        ]
        assert len(external_rels) == 1
        assert external_rels[0].target_ref == "http://example.com/external.png"


# -- helpers -----------------------------------------------------------------------------------


def _add_picture(document: Document, caption: str, classification: str, image: str = _SHARED_IMAGE):
    run = document.add_paragraph().add_run()
    picture = run.add_picture(
        image, width=Emu(304800), height=Emu(304800), classification=classification
    )
    picture.caption = caption
    return picture


def _add_linked_picture(document: Document, url: str):
    """Add an (invalid-but-testable) linked picture pointing at `url`."""
    from docx.oxml.ns import qn

    inline = document.part.new_pic_inline(_SHARED_IMAGE)
    blip = inline.xpath(".//a:blip")[0]
    del blip.attrib[qn("r:embed")]
    rId = document.part.relate_to(url, RT.IMAGE, is_external=True)
    blip.set(qn("r:link"), rId)
    document.add_paragraph().add_run()._r.add_drawing(inline)
