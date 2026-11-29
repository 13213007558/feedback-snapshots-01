"""Demonstrate merging two documents that share picture bytes at different levels.

Run from the repository root::

    .venv/bin/python examples/merge_classified_pictures.py

The script builds two small local documents that each embed the *same* image bytes,
but with different approval levels and different captions. It then merges them,
writes the result next to the inputs, and re-opens it to compare:

* the shared media (one copy of the bytes), and
* the per-reference captions and classifications (two, kept apart).

Outputs are written to ``examples/_scratch/``:

* ``public-source.docx``   -- one picture, level ``public``
* ``internal-source.docx`` -- the same bytes, level ``internal``
* ``merged.docx``          -- the merge of the two
"""

from __future__ import annotations

import os
import zipfile

from docx import Document
from docx.shared import Emu

HERE = os.path.dirname(__file__)
IMAGE = os.path.join(HERE, "..", "tests", "test_files", "python-icon.png")
OUT = os.path.join(HERE, "_scratch")


def build_document(label: str, caption: str, classification: str) -> Document:
    document = Document()
    document.add_paragraph("Body of the %s document." % label)
    run = document.add_paragraph().add_run()
    picture = run.add_picture(
        IMAGE, width=Emu(304800), height=Emu(304800), classification=classification
    )
    picture.caption = caption
    return document


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    public_path = os.path.join(OUT, "public-source.docx")
    internal_path = os.path.join(OUT, "internal-source.docx")
    merged_path = os.path.join(OUT, "merged.docx")

    public_doc = build_document("external attachment", "Approved for external sharing", "public")
    internal_doc = build_document("internal report", "Internal review only", "internal")
    public_doc.save(public_path)
    internal_doc.save(internal_path)

    public_doc.merge(internal_doc)
    public_doc.save(merged_path)

    merged = Document(merged_path)

    print("== body text ==")
    for paragraph in merged.paragraphs:
        print(repr(paragraph.text))

    print("\n== per-reference captions and levels ==")
    for shape in merged.inline_shapes:
        print("caption=%r  classification=%r" % (shape.caption, shape.classification))

    print("\n== shared media in the package ==")
    image_parts = list(merged.part.package.image_parts)
    print("%d media part(s): %s" % (len(image_parts), [str(p.partname) for p in image_parts]))
    print("sha1:", image_parts[0].sha1 if image_parts else None)

    rels_xml = zipfile.ZipFile(merged_path).read("word/_rels/document.xml.rels").decode()
    print("\n== image relationships in word/_rels/document.xml.rels ==")
    for fragment in rels_xml.split("<Relationship "):
        if "relationships/image" in fragment:
            print("<Relationship " + fragment.rstrip())

    print("\nwrote:")
    for path in (public_path, internal_path, merged_path):
        print("  ", os.path.relpath(path))


if __name__ == "__main__":
    main()
