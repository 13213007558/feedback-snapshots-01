import io
import json

from readme_renderer.diagnostics import (
    Diagnostic,
    DiagnosticSink,
    SourceText,
    diagnose,
)
from readme_renderer.rst import render as render_rst
from readme_renderer.txt import render as render_txt


def test_source_text_maps_crlf_and_multibyte_columns():
    source = SourceText("Préface\r\n=======\r\n\r\nBody\r\n")
    assert source.locate(1, 1)[:2] == (1, 1)
    assert source.original_line_text(1) == "Préface"
    # "Préface" has seven characters, so column 8 is still on the same line,
    # and the multibyte prefix must not shift the column.
    line, column, _ = source.locate(1, 8)
    assert (line, column) == (1, 8)


def test_rst_unknown_directive_reports_original_span_after_blank_line():
    markup = (
        "Préface\n"
        "=======\n"
        "\n"
        "Ordinary text.\n"
        "\n"
        ".. bogus::\n"
        "\n"
        "   body line\n"
        "   second line\n"
    )
    records = []
    warnings = io.StringIO()
    assert render_rst(markup, stream=warnings, diagnostics=records) is None

    errors = [record for record in records if record.severity == "error"]
    assert len(errors) == 1
    error = errors[0]
    assert error.stage == "parse"
    assert error.line == 6
    assert error.start_line == 6
    assert error.start_column == 1
    assert error.end_line == 9
    assert error.excerpt == (
        ".. bogus::\n\n   body line\n   second line"
    )
    assert error.blocking is True
    assert error.traceable is True
    assert error.byte_offset is not None
    # The byte offset must point at the directive in the original bytes, not
    # at a sanitized or rendered copy.
    assert markup.encode("utf-8")[error.byte_offset:].startswith(b".. bogus::")
    # The historical stream contract keeps only the first blocking message.
    assert "Unknown directive type" in warnings.getvalue()


def test_rst_severity_follows_docutils_level():
    markup = "Préface\n=======\n\nOrdinary text.\n\n----\n"
    records = []
    assert render_rst(markup, stream=io.StringIO(), diagnostics=records) is None
    warning = records[0]
    assert warning.severity == "warning"
    assert warning.level == 2
    assert warning.line == 6


def test_rst_multibyte_prefix_keeps_parser_line():
    markup = (
        "Préface 中文\n"
        "===========\n"
        "\n"
        "Ordinary text.\n"
        "\n"
        ".. bogus::\n"
        "\n"
        "   body\n"
    )
    records = []
    assert render_rst(markup, stream=io.StringIO(), diagnostics=records) is None
    error = next(record for record in records if record.severity == "error")
    assert error.line == 6
    assert error.excerpt.startswith(".. bogus::")
    # Column/byte offsets are computed against the multibyte original text.
    assert error.byte_offset == len(
        "\n".join(markup.splitlines()[:5]).encode("utf-8")
    ) + 1


def test_rst_crlf_input_reports_same_lines_cleanly():
    markup = (
        "Préface\r\n=======\r\n\r\nOrdinary text.\r\n\r\n.. bogus::\r\n"
        "\r\n   body\r\n"
    )
    records = []
    assert render_rst(markup, stream=io.StringIO(), diagnostics=records) is None
    error = next(record for record in records if record.severity == "error")
    assert error.line == 6
    assert "\r" not in (error.excerpt or "")
    assert error.excerpt.endswith("   body")


def test_rst_empty_document_reports_render_stage_limit():
    records = []
    warnings = io.StringIO()
    assert render_rst("", stream=warnings, diagnostics=records) is None
    assert len(records) == 1
    record = records[0]
    assert record.stage == "render"
    assert record.traceable is False
    assert record.blocking is True
    assert any("no specific source construct" in note for note in record.evidence)
    assert "No content rendered" in warnings.getvalue()


def test_rst_sanitizer_removed_markup_points_at_original_link():
    markup = (
        "Préface\n"
        "=======\n"
        "\n"
        "Ordinary `bad <javascript:alert(1)>`_ link.\n"
    )
    records = []
    rendered = render_rst(markup, diagnostics=records)
    assert rendered is not None
    assert 'href="javascript:alert(1)"' not in rendered
    assert 'rel="nofollow"' in rendered

    sanitize = [record for record in records if record.stage == "sanitize"]
    assert len(sanitize) == 1
    record = sanitize[0]
    assert record.severity == "warning"
    assert record.blocking is False
    assert record.line == 4
    assert record.excerpt == (
        "Ordinary `bad <javascript:alert(1)>`_ link."
    )
    assert record.column == markup.splitlines()[3].index("javascript") + 1


def test_txt_render_accepts_diagnostics_without_findings():
    records = []
    assert render_txt("plain <b>text</b>", diagnostics=records) == (
        "plain &lt;b&gt;text&lt;/b&gt;"
    )
    assert records == []


def test_diagnose_rst_matches_library_render():
    markup = "Préface\n=======\n\n.. bogus::\n\n   body\n"
    result = diagnose(markup, "rst", source="README.rst")
    assert result.ok is False
    assert result.blocking
    assert result.diagnostics[0].source == "README.rst"
    direct = []
    assert render_rst(markup, diagnostics=direct, source="README.rst") is None
    assert [item.to_dict() for item in direct] == [
        item.to_dict() for item in result.diagnostics
    ]


def test_diagnose_decode_failure_keeps_stage_and_byte_offset():
    result = diagnose(b"Pr\xe9face", "rst", source="README.rst")
    assert result.ok is False
    record = result.diagnostics[0]
    assert record.stage == "decode"
    assert record.traceable is True
    assert record.line is None
    assert record.byte_offset == 2
    assert record.blocking is True
    assert "cannot decode" in record.message


def test_diagnose_unknown_format_is_reported_not_guessed():
    result = diagnose("hello", "weird", source="README.weird")
    assert result.ok is False
    assert result.diagnostics[0].stage == "select"
    assert result.diagnostics[0].blocking


def test_diagnostic_serialization_round_trips():
    record = Diagnostic(
        format="rst", stage="parse", severity="error", message="bad",
        line=3, column=2, excerpt="bad line",
    )
    assert json.loads(json.dumps(record.to_dict()))["line"] == 3
    assert "3:2" in record.location


def test_sink_accepts_callable_target():
    seen = []
    result = diagnose(
        "Préface\n=======\n\n.. bogus::\n\n   body\n",
        "rst",
        source="README.rst",
    )
    sink = DiagnosticSink(seen.append)
    for record in result.diagnostics:
        sink.add(record)
    assert seen
    assert all(isinstance(item, Diagnostic) for item in seen)
