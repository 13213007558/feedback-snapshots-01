"""Markdown diagnostics tests; skipped when comrak is not installed."""


import pytest

pytest.importorskip("comrak")

from readme_renderer.diagnostics import diagnose
from readme_renderer.markdown import render

MULTIBYTE = """# Préface 中文

Ordinary **text**.

Normal <b onclick="evil()">bold</b> here.

[bad](javascript:alert(1)) and [good](https://example.com).
"""


def test_markdown_sanitizer_findings_point_at_original_chars():
    records = []
    rendered = render(MULTIBYTE, diagnostics=records)
    assert rendered is not None
    assert 'onclick="evil()"' not in rendered
    assert 'href="javascript:alert(1)"' not in rendered
    assert '[good](https://example.com)' in MULTIBYTE  # untouched author text

    messages = [record.message for record in records]
    assert any("'onclick'" in message for message in messages)
    assert any("URL scheme 'javascript'" in message for message in messages)

    onclick = next(r for r in records if "'onclick'" in r.message)
    assert onclick.stage == "sanitize"
    assert onclick.severity == "warning"
    assert onclick.blocking is False
    assert onclick.line == 5
    assert onclick.excerpt == 'Normal <b onclick="evil()">bold</b> here.'
    assert onclick.column == onclick.excerpt.index("onclick") + 1

    scheme = next(r for r in records if "URL scheme" in r.message)
    assert scheme.line == 7
    # comrak supplies an inline span for the link, so the excerpt is just
    # that construct rather than the whole line.
    assert scheme.excerpt == "[bad](javascript:alert(1))"
    assert scheme.column == scheme.excerpt.index("javascript") + 1


def test_markdown_multibyte_prefix_does_not_shift_columns():
    markup = "# Préface 中文\n\nText <b onclick=\"x()\">bold</b>.\n"
    records = []
    render(markup, diagnostics=records)
    record = records[0]
    assert record.line == 3
    assert record.excerpt == 'Text <b onclick="x()">bold</b>.'
    assert record.column == record.excerpt.index("onclick") + 1


def test_markdown_crlf_lines_still_map_to_original():
    markup = (
        "# Préface\r\n\r\nOrdinary text.\r\n\r\n"
        'Normal <b onclick="evil()">bold</b>.\r\n'
    )
    records = []
    render(markup, diagnostics=records)
    record = records[0]
    assert record.line == 5
    assert "\r" not in (record.excerpt or "")


def test_markdown_multiline_structure_reports_span():
    markup = "> quote line one\n> quote line two\n\nText.\n"
    from readme_renderer.clean import ALLOWED_ATTRIBUTES, ALLOWED_TAGS
    from readme_renderer.diagnostics import SourceText, scan_html

    positioned = (
        '<blockquote data-sourcepos="1:1-2:16">'
        '<p data-sourcepos="1:3-2:16">quote line one\nquote line two</p>'
        "</blockquote>"
    )
    source = SourceText(markup)
    found = scan_html(
        positioned,
        source=source,
        format="markdown",
        allowed_tags=ALLOWED_TAGS,
        allowed_attributes=ALLOWED_ATTRIBUTES,
        url_schemes={"http", "https", "mailto"},
    )
    assert found == []
    # The parser reports a cross-line structure; the excerpt is that span.
    assert source.excerpt_for_span(1, 1, 2, 16) == (
        "> quote line one\n> quote line two"
    )


def test_markdown_raw_html_without_position_is_recovered():
    markup = "Before.\n\n<object data=\"x\"></object>\n\nAfter.\n"
    records = []
    render(markup, diagnostics=records)
    messages = [record.message for record in records]
    assert any("<object> is not allowed" in message for message in messages)
    record = next(r for r in records if "<object> is not allowed" in r.message)
    assert record.line == 3
    assert record.excerpt == '<object data="x"></object>'


def test_markdown_diagnose_returns_same_records_as_library():
    result = diagnose(MULTIBYTE, "markdown", source="README.md")
    assert result.ok is True
    assert result.format == "markdown"
    direct = []
    render(MULTIBYTE, diagnostics=direct, source="README.md")
    assert [item.to_dict() for item in direct] == [
        item.to_dict() for item in result.diagnostics
    ]


def test_markdown_normal_render_is_unchanged_by_diagnostics():
    markup = "# Title\n\nText **bold** and `code`.\n"
    assert render(markup) == render(markup, diagnostics=[])
