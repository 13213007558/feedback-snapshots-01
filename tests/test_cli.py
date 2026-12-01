import json
import pathlib
import tempfile
from unittest import mock

import pytest

from readme_renderer.__main__ import main


@pytest.fixture(params=["test_CommonMark_001.md", "test_rst_003.rst",
                        "test_GFM_001.md", "test_txt_001.txt"])
def input_file(request):
    path = pathlib.Path("tests/fixtures", request.param)
    # Skip markdown tests if the comrak optional dependency is not installed.
    if path.suffix == ".md":
        pytest.importorskip("comrak")
    return path


@pytest.mark.parametrize("output_file", [False, True])
def test_cli_input_file(input_file, output_file):
    with mock.patch("builtins.print") as print_:
        if output_file:
            with tempfile.TemporaryDirectory() as tmpdir:
                output = pathlib.Path(tmpdir) / "output.html"
                main(["-o", str(output), str(input_file)])
                with output.open() as fp:
                    result = fp.read()
        else:
            main([str(input_file)])

    print_.assert_called_once()
    (result,), kwargs = print_.call_args

    with input_file.with_suffix(".html").open() as fp:
        expected = fp.read()
    assert result.strip() == expected.strip()

    if output_file:
        assert kwargs["file"].name == str(output)


def test_cli_invalid_format():
    with mock.patch("pathlib.Path.open"), \
            pytest.raises(ValueError, match="invalid README format: invalid"):
        main(["no-file.invalid"])


def test_cli_explicit_format(input_file, tmp_path):
    fmt = input_file.suffix.lstrip(".")

    temp_input = tmp_path / "invalid.invalid"
    temp_input.write_text(input_file.read_text())

    with mock.patch("builtins.print") as print_:
        main(["-f", fmt, str(temp_input)])
        (result,), _ = print_.call_args

    with input_file.with_suffix(".html").open() as fp:
        assert result.strip() == fp.read().strip()


@pytest.mark.parametrize("package, contains", [
    ("readme_renderer", "Readme Renderer is a library that will safely render"),
    ("docutils", "Docutils is a modular system for processing documentation"),
])
def test_cli_package(package, contains):
    with mock.patch("builtins.print") as print_:
        main(["-p", package])
        print_.assert_called_once()
        (result,), _ = print_.call_args
    assert contains in result


RST_WITH_ERROR = """Préface
=======

Ordinary text.

.. bogus::

   body line
   second line
"""


def test_cli_rst_diagnostics_reports_original_position(tmp_path, capsys):
    source = tmp_path / "README.rst"
    source.write_text(RST_WITH_ERROR, encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        main(["--diagnostics", str(source)])
    assert raised.value.code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "Unknown directive type" in captured.err
    assert f"{source}:6:" in captured.err
    assert ".. bogus::" in captured.err
    assert "   body line" in captured.err


def test_cli_rst_without_diagnostics_keeps_stream_behavior(tmp_path, capsys):
    source = tmp_path / "README.rst"
    source.write_text(RST_WITH_ERROR, encoding="utf-8")
    with pytest.raises(SystemExit) as raised:
        main([str(source)])
    assert raised.value.code == 1
    captured = capsys.readouterr()
    assert "Unknown directive type" in captured.err


def test_cli_json_diagnostics_include_line_and_excerpt(tmp_path, capsys):
    pytest.importorskip("comrak")
    source = tmp_path / "README.md"
    source.write_text(
        "# Préface\n\nNormal <b onclick=\"evil()\">bold</b> here.\n",
        encoding="utf-8",
    )
    main(["--diagnostics", "--json", str(source)])
    captured = capsys.readouterr()
    rows = [json.loads(line) for line in captured.err.splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert row["format"] == "markdown"
    assert row["stage"] == "sanitize"
    assert row["severity"] == "warning"
    assert row["line"] == 3
    assert row["excerpt"] == 'Normal <b onclick="evil()">bold</b> here.'
    assert "<b onclick" in captured.out or "<b>" in captured.out


def test_cli_render_exit_zero_for_valid_document(tmp_path, capsys):
    source = tmp_path / "README.rst"
    source.write_text("Example\n=======\n\nOrdinary **text**.\n", encoding="utf-8")
    main(["--diagnostics", str(source)])
    captured = capsys.readouterr()
    assert "<strong>text</strong>" in captured.out
    assert captured.err == ""
