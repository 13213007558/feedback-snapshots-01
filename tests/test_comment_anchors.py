# pyright: reportPrivateUsage=false

"""Regression suite for comment-anchor ownership across save and re-open.

The forensics workflow saves two review copies of the same document. Two copies having the same
number of comments proves nothing: a comment body can survive while the range markers that bind it
to the reviewed text are reassigned to another comment id. These tests verify the full chain --
the `w:commentRangeStart` / `w:commentRangeEnd` anchors, the runs they enclose, and the
`w:commentReference` / `w:comment` definitions as actually written to and read back from a saved
package -- and confirm the outgoing copy retains only the approved review scope.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from docx import Document
from docx.document import Document as DocumentObject
from docx.oxml.ns import qn

# -- review-cast identifiers, stable across the build / save / re-open cycle ---------------------

ANCHOR_ID_APPROVED = 0
ANCHOR_ID_INTERNAL = 1
ANCHOR_ID_EDITORIAL = 2

SAME_NAME = "Pat Morgan"

APPROVED_TEXT = "Cleared for external release."
INTERNAL_TEXT = "Restricted: internal deliberation only."
EDITORIAL_TEXT = "Editorial note on the closing line."


# -- construction / inspection helpers -----------------------------------------------------------


def _build_review_document() -> DocumentObject:
    """Return a small document carrying three comments, two by authors sharing a display name."""
    document = Document()

    paragraph = document.add_paragraph()
    approved_run = paragraph.add_run(APPROVED_TEXT)
    internal_run = paragraph.add_run(INTERNAL_TEXT)

    second_paragraph = document.add_paragraph()
    editorial_run = second_paragraph.add_run(EDITORIAL_TEXT)

    document.add_comment(
        approved_run, text="Approved: safe to publish.", author=SAME_NAME, initials="PM"
    )
    document.add_comment(
        internal_run, text="Internal: hold for legal sign-off.", author=SAME_NAME, initials="PM"
    )
    document.add_comment(
        editorial_run, text="Tighten this sentence.", author="Dana Wu", initials="DW"
    )
    return document


def _comment_anchor_map(document: DocumentObject) -> dict[int, str]:
    """Map each comment id to the run text enclosed by its range markers in the document body.

    The mapping is derived from the on-disk anchor elements, not from the comments part, so it
    reflects which passage of text a comment is actually bound to.
    """
    anchors: dict[int, str] = {}
    body = document.element.body
    range_end_tag = qn("w:commentRangeEnd")
    run_tag = qn("w:r")
    text_tag = qn("w:t")

    for start in body.findall(".//" + qn("w:commentRangeStart")):
        comment_id = int(start.get(qn("w:id")))
        enclosed_text: list[str] = []
        node = start.getnext()
        while node is not None and not (
            node.tag == range_end_tag and node.get(qn("w:id")) == str(comment_id)
        ):
            if node.tag == run_tag:
                enclosed_text.extend(text_node.text or "" for text_node in node.findall(text_tag))
            node = node.getnext()
        anchors[comment_id] = "".join(enclosed_text)
    return anchors


def _comment_reference_ids(document: DocumentObject) -> set[int]:
    """The set of comment ids referenced by `w:commentReference` runs in the document body."""
    return {
        int(reference.get(qn("w:id")))
        for reference in document.element.body.findall(".//" + qn("w:commentReference"))
    }


def _comment_definition_map(document: DocumentObject) -> dict[int, tuple[str, str]]:
    """Map each comment id to its ``(author, text)`` as recorded in the comments part."""
    return {comment.comment_id: (comment.author, comment.text) for comment in document.comments}


def _assert_anchor_ownership_matches(
    expected_anchors: dict[int, str], document: DocumentObject
) -> None:
    """Assert every comment id is still anchored to exactly the passage it originally reviewed."""
    actual_anchors = _comment_anchor_map(document)
    assert actual_anchors == expected_anchors, (
        "comment anchor ownership changed:\n"
        f"  expected: {expected_anchors}\n"
        f"  actual:   {actual_anchors}"
    )
    # -- every anchor must resolve to a comment definition and a reference run, and vice versa --
    assert set(actual_anchors) == _comment_reference_ids(document)
    assert set(actual_anchors) == set(_comment_definition_map(document))


def _swap_anchor_ownership(document: DocumentObject, first_id: int, second_id: int) -> None:
    """Re-point every range marker and reference between two ids, leaving comment bodies untouched.

    This simulates the forensics failure mode: the comments (and their count) are preserved, but
    the passages of text they are attributed to have been silently swapped.
    """
    first, second = str(first_id), str(second_id)
    marker_tags = (
        "w:commentRangeStart",
        "w:commentRangeEnd",
        "w:commentReference",
    )
    for tag in marker_tags:
        for element in document.element.body.findall(".//" + qn(tag)):
            current = element.get(qn("w:id"))
            if current == first:
                element.set(qn("w:id"), second)
            elif current == second:
                element.set(qn("w:id"), first)


def _remove_comment(document: DocumentObject, comment_id: int) -> None:
    """Remove a comment's markers, reference run, and definition without touching body text."""
    serialized_id = str(comment_id)

    for tag in ("w:commentRangeStart", "w:commentRangeEnd"):
        for marker in document.element.body.findall(".//" + qn(tag)):
            if marker.get(qn("w:id")) == serialized_id:
                marker.getparent().remove(marker)

    for reference in document.element.body.findall(".//" + qn("w:commentReference")):
        if reference.get(qn("w:id")) == serialized_id:
            reference_run = reference.getparent()
            reference_run.getparent().remove(reference_run)

    for definition in document.comments._comments_elm.comment_lst:
        if definition.id == comment_id:
            definition.getparent().remove(definition)


def _save_and_reopen(document: DocumentObject, path: Path) -> DocumentObject:
    """Save the document and open the resulting package from disk."""
    document.save(path)
    return Document(path)


# -- fixtures ------------------------------------------------------------------------------------


@pytest.fixture
def review_paths(tmp_path: Path) -> dict[str, Path]:
    """The two reopenable review deliverables: the full review copy and the outgoing copy."""
    review_copy = _build_review_document()
    review_path = tmp_path / "forensic-review.docx"
    _save_and_reopen(review_copy, review_path)

    outgoing_copy = _build_review_document()
    _remove_comment(outgoing_copy, ANCHOR_ID_INTERNAL)
    _remove_comment(outgoing_copy, ANCHOR_ID_EDITORIAL)
    outgoing_path = tmp_path / "external-release.docx"
    _save_and_reopen(outgoing_copy, outgoing_path)

    return {"review": review_path, "outgoing": outgoing_path}


# -- suite ---------------------------------------------------------------------------------------


class DescribeCommentAnchorRegression:
    """End-to-end regression for comment-anchor ownership and review-scope redaction."""

    def it_writes_two_reopenable_review_documents(self, review_paths: dict[str, Path]):
        review_path = review_paths["review"]
        outgoing_path = review_paths["outgoing"]

        # -- both deliverables exist on disk and open as valid Word packages --
        assert review_path.is_file()
        assert outgoing_path.is_file()
        assert isinstance(Document(review_path), DocumentObject)
        assert isinstance(Document(outgoing_path), DocumentObject)

    def it_preserves_anchor_ownership_and_runs_across_save_and_reopen(
        self, review_paths: dict[str, Path]
    ):
        expected_anchors = {
            ANCHOR_ID_APPROVED: APPROVED_TEXT,
            ANCHOR_ID_INTERNAL: INTERNAL_TEXT,
            ANCHOR_ID_EDITORIAL: EDITORIAL_TEXT,
        }
        reopened = Document(review_paths["review"])

        # -- the count alone cannot prove this; every id must keep its original passage --
        assert len(reopened.comments) == 3
        _assert_anchor_ownership_matches(expected_anchors, reopened)

        # -- the comment bodies survive the round-trip alongside their anchors --
        definitions = _comment_definition_map(reopened)
        assert definitions[ANCHOR_ID_APPROVED] == (SAME_NAME, "Approved: safe to publish.")
        assert definitions[ANCHOR_ID_INTERNAL] == (SAME_NAME, "Internal: hold for legal sign-off.")
        assert definitions[ANCHOR_ID_EDITORIAL] == ("Dana Wu", "Tighten this sentence.")

    def it_distinguishes_references_when_authors_share_a_name(self, review_paths: dict[str, Path]):
        reopened = Document(review_paths["review"])
        definitions = _comment_definition_map(reopened)
        anchors = _comment_anchor_map(reopened)

        # -- two comments carry the identical author name; only the id disambiguates them --
        same_name_ids = [
            comment_id for comment_id, (author, _text) in definitions.items() if author == SAME_NAME
        ]
        assert sorted(same_name_ids) == [ANCHOR_ID_APPROVED, ANCHOR_ID_INTERNAL]
        assert anchors[ANCHOR_ID_APPROVED] == APPROVED_TEXT
        assert anchors[ANCHOR_ID_INTERNAL] == INTERNAL_TEXT
        assert definitions[ANCHOR_ID_APPROVED][1] != definitions[ANCHOR_ID_INTERNAL][1]

    def it_detects_anchor_reassignment_even_though_the_comment_count_is_unchanged(
        self, tmp_path: Path
    ):
        document = _build_review_document()
        expected_anchors = _comment_anchor_map(document)

        # -- a count-only check is fooled: no comment is added or removed --
        _swap_anchor_ownership(document, ANCHOR_ID_APPROVED, ANCHOR_ID_INTERNAL)
        tampered_path = tmp_path / "tampered-review.docx"
        reopened = _save_and_reopen(document, tampered_path)

        assert len(reopened.comments) == len(expected_anchors)
        assert _comment_reference_ids(reopened) == set(expected_anchors)
        # -- but the anchor ownership check flags the swapped attribution after re-open --
        with pytest.raises(AssertionError):
            _assert_anchor_ownership_matches(expected_anchors, reopened)

        tampered_anchors = _comment_anchor_map(reopened)
        assert tampered_anchors[ANCHOR_ID_APPROVED] == INTERNAL_TEXT
        assert tampered_anchors[ANCHOR_ID_INTERNAL] == APPROVED_TEXT

        # -- and an untouched copy still verifies, proving the check has no false positives --
        clean_path = tmp_path / "clean-review.docx"
        clean_reopened = _save_and_reopen(_build_review_document(), clean_path)
        _assert_anchor_ownership_matches(expected_anchors, clean_reopened)

    def it_retains_only_the_approved_review_scope_in_the_outgoing_copy(
        self, review_paths: dict[str, Path]
    ):
        outgoing = Document(review_paths["outgoing"])

        # -- the non-approved comments and every one of their markers are gone --
        remaining_ids = {comment.comment_id for comment in outgoing.comments}
        assert remaining_ids == {ANCHOR_ID_APPROVED}
        assert _comment_reference_ids(outgoing) == {ANCHOR_ID_APPROVED}
        assert set(_comment_anchor_map(outgoing)) == {ANCHOR_ID_APPROVED}

        # -- the surviving comment keeps its original anchor, author, and text --
        anchors = _comment_anchor_map(outgoing)
        definitions = _comment_definition_map(outgoing)
        assert anchors[ANCHOR_ID_APPROVED] == APPROVED_TEXT
        assert definitions[ANCHOR_ID_APPROVED] == (SAME_NAME, "Approved: safe to publish.")

        # -- redaction removes annotations only; the reviewed body text is left intact --
        body_text = "".join(paragraph.text for paragraph in outgoing.paragraphs)
        assert APPROVED_TEXT in body_text
        assert INTERNAL_TEXT in body_text
        assert EDITORIAL_TEXT in body_text

    def it_keeps_the_full_scope_in_the_internal_review_copy(self, review_paths: dict[str, Path]):
        review = Document(review_paths["review"])

        assert {comment.comment_id for comment in review.comments} == {
            ANCHOR_ID_APPROVED,
            ANCHOR_ID_INTERNAL,
            ANCHOR_ID_EDITORIAL,
        }
        assert len(_comment_anchor_map(review)) == 3

    def it_anchors_each_comment_to_a_real_run_sequence(self, review_paths: dict[str, Path]):
        review = Document(review_paths["review"])
        anchors = _comment_anchor_map(review)

        # -- every anchored passage corresponds to text held by an actual document run --
        all_run_text = {run.text for paragraph in review.paragraphs for run in paragraph.runs}
        for anchored_text in anchors.values():
            assert anchored_text in all_run_text
