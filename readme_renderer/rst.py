# Copyright 2014 Donald Stufft
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import io
import re
from typing import IO, Any, ClassVar

from docutils.core import publish_parts
from docutils.nodes import Element, system_message
from docutils.readers.standalone import Reader
from docutils.utils import SystemMessage, get_source_line
from docutils.writers.html5_polyglot import HTMLTranslator, Writer

from .clean import clean
from .diagnostics import (
    Diagnostic,
    DiagnosticSink,
    SourceText,
    as_sink,
    build_diagnostic,
    severity_from_level,
)


class ReadMeHTMLTranslator(HTMLTranslator):

    # Overrides base class not to output `<object>` tag for SVG images.
    object_image_types: ClassVar[dict[str, str]] = {}

    def starttag(
        self,
        node: Element,
        tagname: str,
        suffix: str = "\n",
        empty: bool = False,
        **attributes: Any,
    ) -> Any:
        """Emit a ``data-rr-line`` marker used by the diagnostics scanner."""
        _, line = get_source_line(node)
        if line is not None:
            attributes.setdefault("data-rr-line", str(line))
            attributes.setdefault("data-rr-column", "1")
        return super().starttag(node, tagname, suffix, empty=empty, **attributes)

    def emptytag(
        self,
        node: Element,
        tagname: str,
        suffix: str = "\n",
        **attributes: Any
    ) -> Any:
        """Override this to add back the width/height attributes."""
        if tagname == "img":
            if "width" in node:
                attributes["width"] = node["width"]
            if "height" in node:
                attributes["height"] = node["height"]

        return super().emptytag(
            node, tagname, suffix, **attributes
        )

    def read_size_with_PIL(self, node: Element) -> None:  # noqa: N802
        """
        We disable ``file_insertion_enabled`` for security,
        which means docutils can't read images to compute ``:scale:`` dimensions
        and emits a WARNING/2 that our ``halt_level=2`` would turn fatal.
        Skip the probe so the image renders at natural size
        instead of aborting render.
        """
        return


SETTINGS = {
    # Cloaking email addresses provides a small amount of additional
    # privacy protection for email addresses inside of a chunk of ReST.
    "cloak_email_addresses": True,

    # Prevent a lone top level heading from being promoted to document
    # title (and thus dropped from the rendered output), and second
    # level headings from being promoted to top level. Keeps heading
    # levels literal, consistent with how Markdown renders headings.
    "doctitle_xform": False,

    # Prevent a lone subsection heading from being demoted to a
    # non-heading subtitle paragraph. See doctitle_xform above.
    "sectsubtitle_xform": False,

    # Render the top-level heading as <h1>, consistent with Markdown.
    "initial_header_level": 1,

    # Prevent local files from being included into the rendered output.
    # This is a security concern because people can insert files
    # that are part of the system, such as /etc/passwd.
    "file_insertion_enabled": False,

    # Halt rendering and throw an exception if there was any errors or
    # warnings from docutils.
    "halt_level": 2,

    # Output math blocks as LaTeX that can be interpreted by MathJax for
    # a prettier display of Math formulas.
    # Pass a dummy path to suppress docutils warning and emit HTML.
    "math_output": "MathJax /dummy.js",

    # Disable raw html as enabling it is a security risk, we do not want
    # people to be able to include any old HTML in the final output.
    "raw_enabled": False,

    # Disable all system messages from being reported.
    "report_level": 5,

    # Use typographic quotes, and transform --, ---, and ... into their
    # typographic counterparts.
    "smart_quotes": True,

    # Strip all comments from the rendered output.
    "strip_comments": True,

    # Use the short form of syntax highlighting so that the generated
    # Pygments CSS can be used to style the output.
    "syntax_highlight": "short",

    # Maximum width (in characters) for one-column field names.
    # 0 means "no limit"
    "field_name_limit": 0,

    # Add self-referential links to section headings, allowing users to
    # easily link to specific sections.
    "section_self_link": True,

    # Prefix generated IDs and anchors with a string
    "id_prefix": "user-content-"
}


class _DiagnosticReader(Reader):
    """Standalone reader that records every system message.

    The normal renderer lets docutils raise at ``halt_level=2`` so that the
    first warning aborts publication.  For diagnostics we collect all
    messages, then apply the same gate ourselves.  This keeps ``render()``
    behaviour identical while making the report complete.
    """

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[system_message] = []

    def new_document(self):  # type: ignore[no-untyped-def]
        document = super().new_document()
        document.reporter.halt_level = 5
        document.reporter.report_level = 5
        document.reporter.attach_observer(self.messages.append)
        return document


def _quoted_token(message: str) -> str | None:
    match = re.search(r'"([^"]+)"|`([^`]+)`', message)
    if not match:
        return None
    return match.group(1) or match.group(2)


def _primary_position(
    prepared: SourceText, line: int, message: str
) -> tuple[int, int]:
    """Choose a helpful column on ``line`` from the message text."""
    text = prepared.line_text(line)
    token = _quoted_token(message)
    if token:
        index = text.find(token)
        if index >= 0:
            return line, index + 1
    stripped = len(text) - len(text.lstrip())
    return line, stripped + 1


def _message_span(
    prepared: SourceText, message: system_message
) -> tuple[int, int, int, int] | None:
    line = message.get("line")
    for child in message.children:
        raw = getattr(child, "rawsource", "") or ""
        if not raw.strip():
            continue
        found = prepared.find_raw(raw, near_line=line or 1)
        if found is not None:
            return found
    return None


def _report_messages(
    prepared: SourceText,
    messages: list[system_message],
    sink: DiagnosticSink,
) -> bool:
    """Convert docutils messages to diagnostics; return True if blocking."""
    blocking = False
    for message in messages:
        level = int(message.get("level", 0))
        severity = severity_from_level(level)
        is_blocking = level >= 2
        blocking = blocking or is_blocking
        message_text = message.children[0].astext() if message.children else ""
        if not message_text:
            message_text = message.astext()
        line = message.get("line")
        span = _message_span(prepared, message)
        primary = None
        if line is not None:
            primary = _primary_position(prepared, line, message_text)
            if not prepared.line_text(line).strip():
                # docutils sometimes points just past the construct (for
                # example at the blank line after a duplicated section
                # target).  Walk back to the nearest non-empty line.
                for candidate in range(line - 1, 0, -1):
                    if prepared.line_text(candidate).strip():
                        line = candidate
                        primary = _primary_position(
                            prepared, line, message_text
                        )
                        break
        evidence: list[str] = [
            f"docutils {message.get('type', 'SYSTEM')}/{level} system message",
        ]
        if span is not None:
            evidence.append(
                "span is the construct quoted by docutils in the original text"
            )
        elif line is not None:
            evidence.append(
                "docutils reported a line but no span; the excerpt is that "
                "source line"
            )
        sink.add(
            build_diagnostic(
                source=prepared,
                format="rst",
                stage="parse",
                severity=severity,
                message=message_text,
                span=span,
                primary=primary,
                evidence=evidence,
                blocking=is_blocking,
            )
        )
    return blocking


def _render_with_diagnostics(
    prepared: SourceText,
    *,
    stream: IO[str] | None = None,
    diagnostics: DiagnosticSink | Any | None = None,
) -> str | None:
    sink = as_sink(diagnostics)
    if stream is None:
        stream = io.StringIO()

    settings = SETTINGS.copy()
    settings["warning_stream"] = stream
    # The diagnostic reader applies the halt/report gate itself after mapping
    # every message to the original text, so docutils must not stop early.
    settings["halt_level"] = 5
    settings["report_level"] = 5

    writer = Writer()
    writer.translator_class = ReadMeHTMLTranslator
    reader = _DiagnosticReader()

    try:
        parts = publish_parts(
            prepared.text,
            reader=reader,
            writer=writer,
            settings_overrides=settings,
        )
    except SystemMessage as error:
        message = error.args[0]
        sink.add(
            build_diagnostic(
                source=prepared,
                format="rst",
                stage="parse",
                severity=severity_from_level(getattr(error, "level", 3)),
                message=str(message),
                evidence=(
                    "docutils halted before a source span could be mapped",
                ),
                blocking=True,
            )
        )
        return None

    blocking = _report_messages(prepared, reader.messages, sink)
    if blocking:
        # Preserve the historical stream contract: docutils halts at the first
        # warning or error, so only that message is echoed to ``stream``.
        # (``report_level=5`` would otherwise suppress the stream entirely.)
        for message in reader.messages:
            if int(message.get("level", 0)) >= 2:
                stream.write(message.astext() + "\n")
                break
        return None

    rendered = parts.get("docinfo", "") + parts.get("fragment", "")
    if not rendered:
        sink.add(
            Diagnostic(
                format="rst",
                stage="render",
                severity="error",
                message="No content rendered from RST source.",
                level=3,
                source=prepared.source,
                blocking=True,
                evidence=(
                    (
                        "docutils produced no document fragment; there is no "
                        "specific source construct to point at"
                    ),
                ),
            )
        )
        if not stream.tell():
            stream.write("No content rendered from RST source.")
        return None

    if sink.target is None and diagnostics is None:
        # Plain rendering keeps the historical fast path; no position markers
        # need scanning when nobody asked for a report.
        return clean(rendered)
    return clean(
        rendered,
        source=prepared,
        format="rst",
        diagnostics=sink,
    )


def render(
    raw: str,
    stream: IO[str] | None = None,
    **kwargs: Any
) -> str | None:
    diagnostics = kwargs.pop("diagnostics", None)
    source = kwargs.pop("source", None)
    prepared = SourceText(raw, source)
    return _render_with_diagnostics(
        prepared, stream=stream, diagnostics=diagnostics
    )
