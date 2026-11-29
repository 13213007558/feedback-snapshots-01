"""Objects related to shapes.

A shape is a visual object that appears on the drawing layer of a document.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from docx.enum.shape import WD_INLINE_SHAPE
from docx.oxml.ns import nsmap
from docx.shared import Parented

if TYPE_CHECKING:
    from docx.oxml.document import CT_Body
    from docx.oxml.shape import CT_Inline
    from docx.parts.story import StoryPart
    from docx.shared import Length


class InlineShapes(Parented):
    """Sequence of |InlineShape| instances, supporting len(), iteration, and indexed access."""

    def __init__(self, body_elm: CT_Body, parent: StoryPart):
        super(InlineShapes, self).__init__(parent)
        self._body = body_elm

    def __getitem__(self, idx: int):
        """Provide indexed access, e.g. 'inline_shapes[idx]'."""
        try:
            inline = self._inline_lst[idx]
        except IndexError:
            msg = "inline shape index [%d] out of range" % idx
            raise IndexError(msg)

        return InlineShape(inline, self)

    def __iter__(self):
        return (InlineShape(inline, self) for inline in self._inline_lst)

    def __len__(self):
        return len(self._inline_lst)

    @property
    def _inline_lst(self):
        body = self._body
        xpath = "//w:p/w:r/w:drawing/wp:inline"
        return body.xpath(xpath)


class InlineShape:
    """Proxy for an ``<wp:inline>`` element, representing the container for an inline
    graphical object.

    An inline shape can optionally be given a `parent` so that properties tied to the
    containing part (like the relationship's classification) can be resolved.
    """

    def __init__(self, inline: CT_Inline, parent: t.ProvidesStoryPart | None = None):
        super(InlineShape, self).__init__()
        self._inline = inline
        self._parent = parent

    @property
    def caption(self) -> str | None:
        """Descriptive text ("alt text") attached to this picture, or |None|.

        This is the `descr` attribute of the `wp:docPr` element. It describes *this*
        placement of the picture; two placements of the same image bytes can carry
        different captions.
        """
        return self._inline.docPr.descr

    @caption.setter
    def caption(self, value: str | None) -> None:
        self._inline.docPr.descr = value

    @property
    def classification(self) -> str | None:
        """Approval level of the image reference made by this shape, or |None|.

        This is the `Classification` recorded on the relationship that this shape's
        `r:embed` points at, when :class:`InlineShape` was obtained from an
        |InlineShapes| collection. It is |None| when the shape was constructed without
        a parent or its reference carries no classification.

        The value belongs to *this reference*; a different placement of the same image
        bytes can report a different classification.
        """
        if self._parent is None:
            return None
        rId = self._inline.graphic.graphicData.pic.blipFill.blip.embed
        if rId is None:
            return None
        rels = self._parent.part.rels
        rel = rels.get(rId)
        return None if rel is None else rel.classification

    @property
    def height(self) -> Length:
        """Read/write.

        The display height of this inline shape as an |Emu| instance.
        """
        return self._inline.extent.cy

    @height.setter
    def height(self, cy: Length):
        self._inline.extent.cy = cy
        self._inline.graphic.graphicData.pic.spPr.cy = cy

    @property
    def type(self):
        """The type of this inline shape as a member of
        ``docx.enum.shape.WD_INLINE_SHAPE``, e.g. ``LINKED_PICTURE``.

        Read-only.
        """
        graphicData = self._inline.graphic.graphicData
        uri = graphicData.uri
        if uri == nsmap["pic"]:
            blip = graphicData.pic.blipFill.blip
            if blip.link is not None:
                return WD_INLINE_SHAPE.LINKED_PICTURE
            return WD_INLINE_SHAPE.PICTURE
        if uri == nsmap["c"]:
            return WD_INLINE_SHAPE.CHART
        if uri == nsmap["dgm"]:
            return WD_INLINE_SHAPE.SMART_ART
        return WD_INLINE_SHAPE.NOT_IMPLEMENTED

    @property
    def width(self):
        """Read/write.

        The display width of this inline shape as an |Emu| instance.
        """
        return self._inline.extent.cx

    @width.setter
    def width(self, cx: Length):
        self._inline.extent.cx = cx
        self._inline.graphic.graphicData.pic.spPr.cx = cx
