"""Merge content from one document into another, preserving per-reference labels.

The WordprocessingML body and the package's media are two separate layers. Two
documents can embed the exact same image bytes while describing that image
differently: an internal report may carry an internal caption, while an externally
shared attachment carries a public one. When such documents are merged, the image
*bytes* may legitimately be shared, but the *reference* each body drawing makes to
those bytes must keep its own approval level.

This module therefore does two things when it merges:

* shares identical media bytes (one media part in the merged package), and
* gives every imported image reference its own relationship, carrying the level that
  reference had in its source document.

The caption is copied as part of the body XML (it lives on ``wp:docPr``), so it stays
attached to its reference and never to the shared media part.
"""

from __future__ import annotations

import copy
import io
from typing import TYPE_CHECKING

from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.oxml.ns import qn

if TYPE_CHECKING:
    from docx.document import Document
    from docx.oxml.xmlchemy import BaseOxmlElement


class DocumentMerger:
    """Service object that copies `source` body content into `target`.

    Use :meth:`Document.merge` rather than constructing this class directly.
    """

    def __init__(self, target: Document, source: Document):
        self._target = target
        self._source = source

    def merge(self) -> None:
        """Append the block content of the source document to the target document.

        Each imported image reference is relinked to media sharing the same bytes in
        the target package. The reference's approval level is carried over from the
        source relationship, and its caption (if any) stays on its own drawing.
        """
        rId_map = self._relink_images()

        target_body = self._target.element.body
        for element in self._source.element.body.inner_content_elements:
            clone = copy.deepcopy(element)
            self._remap_rIds(clone, rId_map)
            self._renumber_drawings(clone)
            target_body.insert_element_before(clone, "w:sectPr")

    def _relink_images(self) -> dict[str, str]:
        """Return mapping of source image rId to target image rId.

        Media bytes are shared through ``Package.get_or_add_image_part()``. The
        relationship is keyed by (reltype, target part, classification), so references
        at different levels never collapse into one. Linked (external) pictures keep
        pointing at their external target.
        """
        source_part = self._source.part
        target_part = self._target.part
        target_package = target_part.package

        rId_map: dict[str, str] = {}
        for element in self._source.element.body.inner_content_elements:
            for rId in element.xpath(".//a:blip/@r:embed | .//a:blip/@r:link"):
                if rId in rId_map:
                    continue
                source_rel = source_part.rels[rId]
                if source_rel.is_external:
                    rId_map[rId] = target_part.relate_to(
                        source_rel.target_ref,
                        RT.IMAGE,
                        is_external=True,
                        classification=source_rel.classification,
                    )
                    continue
                # -- `get_or_add_image_part` matches by content, so identical bytes
                # -- resolve to a single media part for the whole package.
                image_part = target_package.get_or_add_image_part(
                    io.BytesIO(source_rel.target_part.blob)
                )
                rId_map[rId] = target_part.relate_to(
                    image_part, RT.IMAGE, classification=source_rel.classification
                )
        return rId_map

    def _remap_rIds(self, element: BaseOxmlElement, rId_map: dict[str, str]) -> None:
        """Rewrite `r:embed` and `r:link` values in `element` according to `rId_map`."""
        for blip in element.xpath(".//a:blip"):
            for attr in ("r:embed", "r:link"):
                old_rId = blip.get(qn(attr))
                if old_rId in rId_map:
                    blip.set(qn(attr), rId_map[old_rId])

    def _renumber_drawings(self, element: BaseOxmlElement) -> None:
        """Assign fresh, document-unique `wp:docPr/@id` values to imported drawings.

        Only the drawing id is renumbered; `name`, `descr` (caption), and the rest of
        the drawing stay exactly as they were in the source. The ids are handed out
        consecutively so two drawings in the same imported paragraph don't collide.
        """
        docPrs = element.xpath(".//wp:docPr")
        if not docPrs:
            return
        next_id = self._target.part.next_id
        for offset, docPr in enumerate(docPrs):
            docPr.set("id", str(next_id + offset))
