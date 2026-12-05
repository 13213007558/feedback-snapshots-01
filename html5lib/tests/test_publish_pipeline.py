# -*- coding: utf-8 -*-
"""End-to-end regressions for the publishing pipeline.

The pipeline first applies the approved content rules (sanitizer) and
whitespace handling to a parsed document and only then compresses omissible
tags. Looking at the intermediate token stream cannot prove what a reader
eventually receives, so every assertion here is made against serialized
output that is independently re-parsed with html5lib.

The same sample document -- an ordinary table with adjacent prose -- is
serialized through both the DOM and the ElementTree treewalkers, once as a
one-shot string and once chunk by chunk from the streaming generator. Two
finishes keep every tag while the other two rely on optional-tag omission,
and a final case stops the generator halfway through the table to model an
undelivered response.
"""
from __future__ import absolute_import, division, unicode_literals

import warnings

import pytest

from html5lib import treewalkers
from html5lib.html5parser import parse
from html5lib.serializer import HTMLSerializer

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    from html5lib.filters import sanitizer  # noqa: F401

WALKERS = ("etree", "dom")

# A document exercising every stage at once:
# * runs of whitespace next to and inside phrasing content,
# * a table with thead/tbody and two data rows,
# * prose on both sides of the table,
# * a disallowed element and attribute for the content rules,
# * a pre block whose whitespace must survive compression.
SAMPLE = """<!DOCTYPE html>
<html><head><title>Quarterly   report</title></head>
<body>
<h1>Team   results</h1>
<p>Open   the <strong>dashboard</strong>
   then review the table below.</p>
<table>
<thead><tr><th>Owner</th><th>Score</th></tr></thead>
<tbody>
<tr><td>Ada</td><td>97</td></tr>
<tr><td>Grace</td><td>88</td></tr>
</tbody>
</table>
<p>End of report. <script>alert(1)</script><span onclick="go()">done</span></p>
<pre>
line1
line2
</pre>
</body></html>
"""

# Stream consumption stops once this much of the table has been emitted. The
# header row is delivered but the two data rows are still outstanding, so the
# reader gets an open table rather than the agreed structure.
DELIVERY_CUT_MARKER = "<tbody>"


def _make_serializer(**options):
    options.setdefault("inject_meta_charset", False)
    return HTMLSerializer(**options)


def _walk(walker_name, document):
    return treewalkers.getTreeWalker(walker_name)(document)


def _stream_chunks(walker_name, **options):
    """The streaming path: one yielded piece at a time."""
    document = parse(SAMPLE, treebuilder=walker_name)
    serializer = _make_serializer(**options)
    return list(serializer.serialize(_walk(walker_name, document)))


def _render(walker_name, **options):
    """The one-shot path: the same generator joined into a string."""
    return "".join(_stream_chunks(walker_name, **options))


def _canonical(document):
    """Serialize a re-parsed document with all optional tags retained, so
    comparisons talk about the tree the reader actually built rather than
    about serialization spelling."""
    serializer = _make_serializer(omit_optional_tags=False)
    return serializer.render(_walk("etree", document))


def _reparse(markup):
    return _canonical(parse(markup))


def _structure(markup):
    """Element structure plus non-whitespace text of an independently
    re-parsed document. The DOM and etree walkers emit different amounts of
    purely-whitespace text, so structural equivalence is compared without it.
    """
    document = parse(markup)
    root = document.getroot() if hasattr(document, "getroot") else document
    pieces = []

    def visit(element):
        tag = element.tag.split("}", 1)[-1]
        pieces.append("<%s>" % tag)
        text = (element.text or "").strip()
        if text:
            pieces.append(text)
        for child in element:
            visit(child)
            tail = (child.tail or "").strip()
            if tail:
                pieces.append(tail)
        pieces.append("</%s>" % tag)

    visit(root)
    return "".join(pieces)


def _cut_index(chunks, marker=DELIVERY_CUT_MARKER):
    """Index of the first chunk boundary lying at or after ``marker``."""
    emitted = 0
    target = "".join(chunks).index(marker) + len(marker)
    for index, chunk in enumerate(chunks):
        if emitted + len(chunk) >= target:
            return index + 1
        emitted += len(chunk)
    raise AssertionError("delivery marker not found in stream")


def _strip_leading_doctype(markup):
    doctype = "<!DOCTYPE html>"
    if markup.startswith(doctype):
        return markup[len(doctype):]
    return markup


# --- Stage one: whitespace handling ---------------------------------------

@pytest.mark.parametrize("walker_name", WALKERS)
def test_whitespace_collapses_runs_but_preserves_pre(walker_name):
    collapsed = _render(walker_name, strip_whitespace=True,
                        sanitize=False, omit_optional_tags=False)
    raw = _render(walker_name, strip_whitespace=False,
                  sanitize=False, omit_optional_tags=False)

    # Outside pre/textarea the filter collapses the sample's runs of spaces
    # and newlines to single spaces.
    assert "Team   results" in raw
    assert "Team   results" not in collapsed
    assert "Team results" in collapsed
    assert "Open the <strong>dashboard</strong> then review" in collapsed

    # The pre block is preserved verbatim by the same filter.
    assert "line1\nline2" in collapsed


# --- Stage two: the approved content rules --------------------------------

@pytest.mark.parametrize("walker_name", WALKERS)
def test_sanitizer_enforces_approved_content(walker_name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        output = _render(walker_name, sanitize=True, strip_whitespace=True,
                         omit_optional_tags=False)

    # The script element is not on the allowlist: it is escaped into text
    # instead of surviving as an element.
    assert "<script>" not in output
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in output

    # onclick is not an approved attribute, but the span itself is allowed.
    assert "<span>done</span>" in output
    assert "onclick" not in output

    # Approved content passes through untouched.
    assert "<strong>dashboard</strong>" in output
    assert "<table>" in output


@pytest.mark.parametrize("walker_name", WALKERS)
def test_sanitizer_escapes_document_shell_not_in_allowlist(walker_name):
    # html/head/body are deliberately absent from the default allowlist (it
    # starts at inline/body content such as "a"), so policy execution is
    # visible even on a well-formed document.
    assert ("http://www.w3.org/1999/xhtml", "html") not in \
        sanitizer.allowed_elements
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        output = _render(walker_name, sanitize=True, strip_whitespace=True,
                         omit_optional_tags=False)
    # The DOM walker keeps the leading doctype; the etree walker drops it. In
    # both cases the first markup after that point is the escaped html tag.
    assert _strip_leading_doctype(output).startswith("&lt;html&gt;")
    assert "<body>" not in output
    assert "&lt;body&gt;" in output


# --- Stage three: optional-tag compression --------------------------------

@pytest.mark.parametrize("walker_name", WALKERS)
def test_optional_tag_compression_changes_spelling_only(walker_name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        retained = _render(walker_name, sanitize=True, strip_whitespace=True,
                           omit_optional_tags=False)
        compressed = _render(walker_name, sanitize=True,
                             strip_whitespace=True, omit_optional_tags=True)

    # Compression removes real tag text from the response.
    assert retained != compressed
    assert len(compressed) < len(retained)

    # Table cell and row end/start tags are the table-specific omissions.
    assert "<th>Owner</th><th>Score</th>" in retained
    assert "<th>Owner<th>Score" in compressed
    assert "<td>Ada</td>" in retained
    assert "<td>Ada<td>97" in compressed

    # An independent reader still builds the same tree from either spelling.
    assert _reparse(retained) == _reparse(compressed)


# --- The two finished, surface-identical controls --------------------------

@pytest.mark.parametrize("walker_name", WALKERS)
def test_streaming_and_one_shot_deliver_identical_finish(walker_name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        chunks = _stream_chunks(walker_name, sanitize=True,
                                strip_whitespace=True, omit_optional_tags=True)
    one_shot = _render(walker_name, sanitize=True, strip_whitespace=True,
                       omit_optional_tags=True)
    streamed = "".join(chunks)

    assert streamed == one_shot
    # The full response carries every data row and the closing pre block,
    # followed only by the escaped document shell the sanitizer leaves behind.
    assert "Grace" in streamed and "Ada" in streamed
    assert "</pre>" in streamed
    assert streamed.index("</pre>") < streamed.index("&lt;/body&gt;")


def test_dom_and_etree_finishes_parse_to_the_same_tree():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        finishes = {
            walker: _render(walker, sanitize=True, strip_whitespace=True,
                            omit_optional_tags=True)
            for walker in WALKERS
        }

    # The DOM walker retains the doctype while the etree walker drops it and
    # the two keep slightly different whitespace-only text. An independent
    # re-parse nonetheless yields the same element structure and text, which is
    # what the reader actually receives.
    assert _structure(finishes["dom"]) == _structure(finishes["etree"])


def test_dom_and_etree_partial_streams_match_up_to_delivery():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        partials = {}
        for walker in WALKERS:
            chunks = _stream_chunks(walker, sanitize=True,
                                    strip_whitespace=True,
                                    omit_optional_tags=True)
            partials[walker] = "".join(chunks[:_cut_index(chunks)])

    assert _strip_leading_doctype(partials["dom"]) == partials["etree"]


# --- The interrupted delivery ----------------------------------------------

@pytest.mark.parametrize("walker_name", WALKERS)
def test_half_delivered_stream_is_distinguishable_from_a_finish(walker_name):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        chunks = _stream_chunks(walker_name, sanitize=True,
                                strip_whitespace=True, omit_optional_tags=True)
    full = "".join(chunks)
    partial = "".join(chunks[:_cut_index(chunks)])

    # 1. Strategy enforcement already happened before the cut: whitespace was
    #    collapsed and nothing unapproved has leaked into the delivered prefix.
    assert "Team results" in partial
    assert "Team   results" not in partial
    assert "onclick" not in partial
    assert "<script" not in partial

    # 2. Normal compression already happened before the cut.
    assert "<th>Owner<th>Score" in partial

    # 3. Delivery is incomplete: the partial response is a strict prefix whose
    #    outstanding content an independent reader never receives.
    assert partial != full
    assert full.startswith(partial)
    reader_tree = _structure(partial)
    assert "Owner" in reader_tree  # the header row made it through
    assert "Grace" not in reader_tree and "Ada" not in reader_tree
    assert "line1" not in reader_tree
    assert "Grace" in _structure(full)
