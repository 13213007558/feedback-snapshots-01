"""Version-pinned source location for Mako error diagnostics.

These tests cover the scenario described in the source-location task:
multi-layer include/inheritance templates plus a precompiled module cache,
where a same-named main template is replaced after it has been compiled and
warmed and the long-lived application keeps rendering the old compiled
result.  Every public diagnostic must attribute a frame to the exact
template version that was actually compiled, while the original exception
chain stays untouched locally.

The end-to-end, reviewable drill lives in
``examples/source_location/verify_source_location.py`` and is exercised by
``test_example_drill_script``.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mako import exceptions
from mako.exceptions import RichTraceback
from mako.exceptions import TemplateLocation
from mako.exceptions import text_error_template
from mako.lookup import TemplateLookup
from mako.template import ModuleInfo
from mako.template import Template
from mako.util import FastEncodingBuffer

REPO_ROOT = Path(__file__).resolve().parents[1]
DRILL_SCRIPT = (
    REPO_ROOT / "examples" / "source_location" / "verify_source_location.py"
)

SHELL_TEMPLATE = (
    "<!doctype html>\n"
    "<html><body>\n"
    "<header>shell base v1</header>\n"
    '<%block name="content">default</%block>\n'
    "<footer>shell footer</footer>\n"
    "</body></html>\n"
)

PREVIEW_V1 = (
    '<%inherit file="shell.mako"/>\n'
    '<%block name="content">\n'
    "<section>\n"
    '  <%include file="panel.mako"/>\n'
    "  % if trigger:\n"
    '  <% raise RuntimeError("OLD_PIN_MARKER") %>\n'
    "  % endif\n"
    "</section>\n"
    "</%block>\n"
)

PREVIEW_V2_MOVED = (
    '<%inherit file="shell.mako"/>\n'
    '<%block name="content">\n'
    "<section>\n"
    "  <p>replacement line A</p>\n"
    "  <p>replacement line B</p>\n"
    '  <%include file="panel.mako"/>\n'
    "  % if trigger:\n"
    '  <% raise RuntimeError("NEW_PIN_MARKER") %>\n'
    "  % endif\n"
    "</section>\n"
    "</%block>\n"
)

PREVIEW_BAD = (
    '<%inherit file="shell.mako"/>\n'
    '<%block name="content">\n'
    "<section>\n"
    "  % if trigger +* 1:\n"
    "  <p>bad control line</p>\n"
    "  % endif\n"
    "</section>\n"
    "</%block>\n"
)

PANEL_TEMPLATE = "<aside>included panel</aside>\n"

CUSTOM_ERROR_PAGE = (
    '<html><body class="custom-error-page">\n'
    "% if tback.primary_location is not None:\n"
    '<section data-template-id="${tback.primary_location.template_id}" '
    'data-line="${tback.primary_location.lineno}" '
    "data-digest=\"${tback.primary_location.source_digest or ''}\">\n"
    "  <code>${tback.primary_location.identifier}</code>:"
    "${tback.primary_location.lineno}\n"
    "  <pre>${tback.primary_location.source_line | h}</pre>\n"
    "</section>\n"
    "% endif\n"
    "<p>${tback.errorname}: ${tback.message | h}</p>\n"
    "</body></html>\n"
)


def _line_of(text, marker):
    for index, line in enumerate(text.splitlines(), start=1):
        if marker in line:
            return index
    raise AssertionError("marker %r not found" % marker)


def _write_template(directory, name, text):
    path = Path(directory) / name
    path.write_text(text, encoding="utf-8")
    return path


def _make_lookup(template_dir, module_dir, **kwargs):
    return TemplateLookup(
        directories=[str(template_dir)],
        module_directory=str(module_dir),
        **kwargs,
    )


def _render_and_capture(template, **kwargs):
    try:
        template.render_unicode(**kwargs)
    except BaseException as error:  # noqa: BLE001 - we inspect it
        return error, sys.exc_info()[2]
    raise AssertionError("expected the template render to raise")


def test_location_is_pinned_to_compiled_version_after_recompile_overwrite(
    tmp_path,
):
    """The decisive counterexample: a v2 recompile overwrites the
    deterministic module path and registry keys while the warmed v1
    Template is still rendering."""

    template_dir = tmp_path / "templates"
    module_dir = tmp_path / "modules"
    template_dir.mkdir()
    module_dir.mkdir()
    _write_template(template_dir, "shell.mako", SHELL_TEMPLATE)
    _write_template(template_dir, "panel.mako", PANEL_TEMPLATE)
    preview_path = _write_template(template_dir, "preview.mako", PREVIEW_V1)
    old_line = _line_of(PREVIEW_V1, "OLD_PIN_MARKER")
    v1_bytes = preview_path.read_bytes()
    v1_digest = hashlib.sha256(v1_bytes).hexdigest()

    lookup = _make_lookup(template_dir, module_dir)
    warmed = lookup.get_template("preview.mako")
    assert "included panel" in warmed.render_unicode(trigger=False)
    old_info = warmed._mmarker
    assert old_info.source_digest == v1_digest
    old_generated_source = old_info.module_source

    # Replace the same-named main template and advance its timestamp.
    time.sleep(1.05)
    _write_template(template_dir, "preview.mako", PREVIEW_V2_MOVED)
    future = time.time() + 120
    os.utime(preview_path, (future, future))
    new_line = _line_of(PREVIEW_V2_MOVED, "NEW_PIN_MARKER")
    assert new_line != old_line

    # Another load path recompiles the same URI into the same cache and
    # overwrites the path/name-keyed ModuleInfo registry entries.
    reload_lookup = _make_lookup(template_dir, module_dir)
    v2_template = reload_lookup.get_template("preview.mako")
    assert v2_template._mmarker.source_digest != v1_digest
    registry_key = str(module_dir / "preview.mako.py")
    assert ModuleInfo._modules[registry_key] is v2_template._mmarker

    # The long-lived application keeps rendering the old compiled result.
    error, tb = _render_and_capture(warmed, trigger=True)
    assert isinstance(error, RuntimeError)
    assert "OLD_PIN_MARKER" in str(error)

    rich = RichTraceback(error=error, traceback=tb)
    location = rich.primary_location
    assert location is not None
    assert location.template_id == "preview.mako"
    assert location.lineno == old_line
    assert location.lineno != new_line
    assert "OLD_PIN_MARKER" in location.source_line
    assert "NEW_PIN_MARKER" not in location.source_line
    assert location.source_digest == v1_digest

    # The generated-code frame position maps back through the PINNED v1
    # generated source, not the overwritten module file on disk.
    metadata = ModuleInfo.get_module_source_metadata(
        old_generated_source, full_line_map=True
    )
    mapped = metadata["full_line_map"][location.module_lineno - 1]
    assert mapped == old_line
    assert (
        "OLD_PIN_MARKER"
        in old_generated_source.splitlines()[location.module_lineno - 1]
    )

    # Every framework frame carries its own version attribution.
    by_id = {loc.template_id: loc for loc in rich.locations}
    assert "preview.mako" in by_id
    assert "shell.mako" in by_id
    assert by_id["preview.mako"].source_digest == v1_digest

    # The built-in text diagnostic (the existing error-handling entry)
    # reports the old line and source text.
    text_output = text_error_template().render_unicode(
        error=error, traceback=tb
    )
    assert re.search(
        r'File ".*preview\.mako", line %d, in \w+' % old_line,
        text_output,
    )
    assert "OLD_PIN_MARKER" in text_output
    assert "NEW_PIN_MARKER" not in text_output


def test_location_pinned_without_intervening_recompile(tmp_path):
    """With filesystem checks off the lookup keeps serving the warmed
    Template; the pinned snapshot must survive the disk replacement even
    though the registry entry itself is unchanged."""

    template_dir = tmp_path / "templates"
    module_dir = tmp_path / "modules"
    template_dir.mkdir()
    module_dir.mkdir()
    _write_template(template_dir, "shell.mako", SHELL_TEMPLATE)
    _write_template(template_dir, "panel.mako", PANEL_TEMPLATE)
    preview_path = _write_template(template_dir, "preview.mako", PREVIEW_V1)
    old_line = _line_of(PREVIEW_V1, "OLD_PIN_MARKER")

    lookup = _make_lookup(template_dir, module_dir, filesystem_checks=False)
    warmed = lookup.get_template("preview.mako")
    # First render resolves the inherited shell and included panel through
    # the same cached lookup, as the real preview application would.
    assert "included panel" in warmed.render_unicode(trigger=False)

    time.sleep(1.05)
    _write_template(template_dir, "preview.mako", PREVIEW_V2_MOVED)
    os.utime(preview_path, (time.time() + 120,) * 2)

    error, tb = _render_and_capture(warmed, trigger=True)
    rich = RichTraceback(error=error, traceback=tb)
    assert rich.primary_location.lineno == old_line
    assert "OLD_PIN_MARKER" in rich.primary_location.source_line
    # The same line number in the replaced file holds different text.
    assert "NEW_PIN_MARKER" not in PREVIEW_V2_MOVED.splitlines()[old_line - 1]


def test_compile_failure_reports_template_uri_and_replaced_line(tmp_path):
    """A compile failure after replacement names the template identifier
    and the line in the version that actually failed compilation."""

    template_dir = tmp_path / "templates"
    module_dir = tmp_path / "modules"
    template_dir.mkdir()
    module_dir.mkdir()
    _write_template(template_dir, "shell.mako", SHELL_TEMPLATE)
    preview_path = _write_template(template_dir, "preview.mako", PREVIEW_V1)

    lookup = _make_lookup(template_dir, module_dir)
    lookup.get_template("preview.mako")  # warm and precompile v1

    time.sleep(1.05)
    bad_line = _line_of(PREVIEW_BAD, "trigger +* 1")
    _write_template(template_dir, "preview.mako", PREVIEW_BAD)
    os.utime(preview_path, (time.time() + 120,) * 2)

    with pytest.raises(exceptions.SyntaxException) as exc_info:
        _make_lookup(template_dir, module_dir).get_template("preview.mako")
    error = exc_info.value
    assert error.uri == "preview.mako"
    assert error.lineno == bad_line

    rich = RichTraceback(error=error, traceback=error.__traceback__)
    assert rich.template_id == "preview.mako"
    assert rich.lineno == bad_line
    assert "trigger +* 1" in rich.primary_location.source_line

    text_output = text_error_template().render_unicode(
        error=error, traceback=error.__traceback__
    )
    assert "preview.mako' at line: %d" % bad_line in text_output


def test_registered_custom_error_page_uses_locations_and_keeps_chain(
    tmp_path,
):
    """An application-registered error handler renders a normal custom
    error page from the structured locations; the original exception
    chain (including ``__cause__``) remains available locally."""

    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    page_template = Template(CUSTOM_ERROR_PAGE)
    captured = {}
    chained_preview = (
        '<%inherit file="shell.mako"/>\n'
        '<%block name="content">\n'
        '  <% raise RuntimeError("OUTER_PIN_BOOM") '
        'from ValueError("ROOT_CAUSE_PIN") %>\n'
        "</%block>\n"
    )
    raise_line = _line_of(chained_preview, "OUTER_PIN_BOOM")
    _write_template(template_dir, "shell.mako", SHELL_TEMPLATE)
    _write_template(template_dir, "page.mako", chained_preview)

    def error_handler(context, error):
        tb = sys.exc_info()[2]
        rich = RichTraceback(error=error, traceback=tb)
        captured["error"] = error
        captured["rich"] = rich
        captured["cause"] = error.__cause__
        page = page_template.render_unicode(tback=rich, error=error)
        context._buffer_stack[:] = [FastEncodingBuffer()]
        context.write(page)
        return True

    lookup = TemplateLookup(
        directories=[str(template_dir)], error_handler=error_handler
    )
    output = lookup.get_template("page.mako").render_unicode()

    assert 'data-template-id="page.mako"' in output
    assert 'data-line="%d"' % raise_line in output
    assert "OUTER_PIN_BOOM" in output
    assert captured["error"].__class__ is RuntimeError
    assert isinstance(captured["cause"], ValueError)
    assert "ROOT_CAUSE_PIN" in str(captured["cause"])
    assert captured["rich"].error is captured["error"]


def test_template_location_as_dict_is_json_serializable():
    location = TemplateLocation(
        template_id="preview.mako",
        lineno=7,
        source_line='<% raise RuntimeError("x") %>',
        function="render_content",
        module_lineno=60,
        source_digest="abc",
    )
    data = location.as_dict()
    assert json.loads(json.dumps(data))["template_id"] == "preview.mako"
    assert location.format(with_source=False) == "preview.mako line 7"
    assert "RuntimeError" in location.format()


def test_example_drill_script_passes():
    """The reviewed end-to-end drill shipped under examples/ must pass
    its full 32-check cross-verification when run with this interpreter."""

    result = subprocess.run(
        [sys.executable, str(DRILL_SCRIPT)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "DRILL RESULT: PASS" in result.stdout
    assert "32 项检查，32 项通过" in result.stdout
