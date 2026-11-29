.. _merging:

Merging Documents with Classified Pictures
==========================================

A question that comes up when assembling reports is how to combine two documents
that happen to embed the same picture. In an internal/external workflow the same
image can appear in an internal report and in an externally-approved attachment
with *different* captions and, more importantly, different approval levels.

|docx| keeps these two layers separate:

* the **media**, i.e. the bytes of the image, which are stored once per package,
  and
* the **reference**, i.e. each drawing's pointer to that media, together with the
  caption on that drawing and the approval level recorded on that pointer.

Because the level lives on the reference rather than on the media, an external
caption is never replaced by an internal one simply because the two documents
share image bytes.


The ``Document.merge()`` method
-------------------------------

``Document.merge()`` appends the block content of another document to the end of
this one and returns this document, so calls can be chained::

    from docx import Document

    public_doc = Document("external-attachment.docx")
    internal_doc = Document("internal-report.docx")

    public_doc.merge(internal_doc)
    public_doc.save("merged.docx")

The ``other`` argument can be a |Document|, a path, or a file-like object.

Pictures are shared by content. If both documents embed the same bytes the merged
package contains a single media part, but each picture keeps its own caption and
its own reference. A picture imported from ``internal_doc`` stays internal even
when its bytes coincide with a public picture already in ``public_doc``.


Reading a picture's level and caption
-------------------------------------

Each |InlineShape| obtained from ``Document.inline_shapes`` reports the caption
and classification of *its own* reference::

    for shape in public_doc.inline_shapes:
        print(shape.caption, shape.classification)
    # Approved for external sharing public
    # Internal review only internal

``shape.caption`` reads and writes the picture's description (the ``descr``
attribute of ``wp:docPr``, shown as *Alt Text* in Word). ``shape.classification``
is read-only and reflects the ``Classification`` recorded on the image
relationship that this drawing points at.


Setting a level when adding a picture
-------------------------------------

``add_picture()`` accepts an optional ``classification`` on both ``Document`` and
``Run``. It is recorded on that picture's reference::

    run = document.add_paragraph().add_run()
    picture = run.add_picture("figure.png", classification="internal")
    picture.caption = "Internal review only"

The classification is stored as a ``Classification`` attribute on the
``<Relationship>`` element in the part's ``.rels`` item. Re-opening the saved file
with |docx| reads it back from there. It is a |docx| extension: Word ignores the
extra attribute and continues to open and save the file normally (a re-save from
Word may not preserve it).
