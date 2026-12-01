"""Location-aware diagnostics shared by every README renderer entry point.

The renderers transform the author's text in several steps: bytes are decoded,
newlines are normalized, markup is parsed, highlighted, and finally embedded
HTML is sanitized.  A diagnostic that only contains the parser's rendered
fragment is therefore not enough to point a maintainer back at the submitted
README.

This module keeps one small, format-independent record type.  Each record
states:

* the pipeline stage that produced it (``decode``, ``parse``, ``render`` or
  ``sanitize``),
* the original source name and a one-based line/column,
* the exact original excerpt and, when the parser supplied a multi-line
  construct, the full source span,
* whether the location is traceable at all, together with the evidence limit
  that applies when it is not.

Both the library entry points and the command line use the same records, so
the two report paths cannot drift apart.
"""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, TextIO

__all__ = [
    "Diagnostic",
    "DiagnosticSink",
    "RenderResult",
    "SourceDecodeError",
    "SourceText",
    "as_sink",
    "check",
    "diagnose",
    "prepare_source",
    "severity_from_level",
]


#: Severity labels shared by every renderer.  ``warning`` and above halt the
#: RST publisher because docutils reaches its configured halt level there;
#: sanitizer findings are warnings and do not change the rendered output.
SEVERITIES = ("info", "warning", "error", "severe")

_LEVEL_BY_SEVERITY = {
    "info": 1,
    "warning": 2,
    "error": 3,
    "severe": 4,
}
_SEVERITY_BY_LEVEL = {
    0: "info",
    1: "info",
    2: "warning",
    3: "error",
    4: "severe",
}


def severity_from_level(level: int) -> str:
    """Map a docutils level (1-4) to the shared severity vocabulary."""
    return _SEVERITY_BY_LEVEL.get(max(0, min(level, 4)), "severe")


@dataclass(frozen=True)
class Diagnostic:
    """One location-aware diagnostic record.

    ``line``/``column`` are the primary position in the *decoded original
    text* (one-based; columns count Unicode characters).  The ``start_*`` and
    ``end_*`` fields describe the source span used for ``excerpt``.  End
    positions are inclusive, matching comrak's ``data-sourcepos`` convention.
    """

    format: str
    stage: str
    severity: str
    message: str
    level: int = 0
    source: str | None = None
    line: int | None = None
    column: int | None = None
    start_line: int | None = None
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    excerpt: str | None = None
    byte_offset: int | None = None
    byte_end_offset: int | None = None
    blocking: bool = False
    evidence: tuple[str, ...] = field(default_factory=tuple)

    @property
    def traceable(self) -> bool:
        return self.line is not None or self.byte_offset is not None

    @property
    def location(self) -> str:
        source = self.source or "<readme>"
        if self.line is None:
            return f"{source}:<unknown>"
        if self.column is None:
            return f"{source}:{self.line}"
        return f"{source}:{self.line}:{self.column}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "stage": self.stage,
            "severity": self.severity,
            "level": self.level,
            "message": self.message,
            "source": self.source,
            "line": self.line,
            "column": self.column,
            "start_line": self.start_line,
            "start_column": self.start_column,
            "end_line": self.end_line,
            "end_column": self.end_column,
            "excerpt": self.excerpt,
            "byte_offset": self.byte_offset,
            "byte_end_offset": self.byte_end_offset,
            "traceable": self.traceable,
            "blocking": self.blocking,
            "evidence": list(self.evidence),
        }

    def replace(self, **changes: Any) -> Diagnostic:
        values = {**self.to_dict(), **changes}
        values["evidence"] = tuple(values.get("evidence") or ())
        values.pop("traceable", None)
        return Diagnostic(**values)

    def explain(self) -> str:
        """Render a compact, human-readable report with the original text."""
        lines = [
            (
                f"{self.severity.upper()} {self.location} "
                f"[{self.format}/{self.stage}] {self.message}"
            ),
        ]
        if self.excerpt:
            first = self.start_line or self.line or 1
            for offset, text in enumerate(self.excerpt.splitlines() or [""]):
                number = first + offset
                lines.append(f"  {number:>4} | {text}")
                if (
                    offset == 0
                    and self.line is not None
                    and self.column is not None
                ):
                    lines.append(f"       | {' ' * (self.column - 1)}^")
        elif not self.traceable:
            lines.append("  location unavailable in the original text")
        lines.extend(f"  evidence: {note}" for note in self.evidence)
        return "\n".join(lines)


class DiagnosticSink:
    """Collect diagnostics and optionally forward them to a caller target.

    ``target`` may be a list (items are appended), a callable, or an object
    with a ``report()`` method.  Passing a list is the simplest library use::

        records = []
        rendered = render(raw, diagnostics=records)
    """

    def __init__(self, target: Any | None = None) -> None:
        self.target = target
        self.records: list[Diagnostic] = []

    def add(self, diagnostic: Diagnostic) -> Diagnostic:
        self.records.append(diagnostic)
        target = self.target
        if target is not None and target is not self:
            if hasattr(target, "append"):
                target.append(diagnostic)
            elif hasattr(target, "report"):
                target.report(diagnostic)
            elif callable(target):
                target(diagnostic)
        return diagnostic


def as_sink(target: Any | None) -> DiagnosticSink:
    if isinstance(target, DiagnosticSink):
        return target
    return DiagnosticSink(target)


class SourceDecodeError(Exception):
    def __init__(self, diagnostic: Diagnostic) -> None:
        super().__init__(diagnostic.message)
        self.diagnostic = diagnostic


# ---------------------------------------------------------------------------
# Original-source mapping


def normalize_newlines(text: str) -> tuple[str, list[int]]:
    """Normalize CRLF/CR to LF and return offsets back into ``text``.

    ``offsets[i]`` is the offset in ``text`` of normalized character ``i``;
    a final sentinel maps the end position.
    """
    normalized: list[str] = []
    offsets: list[int] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\r":
            normalized.append("\n")
            offsets.append(index)
            if index + 1 < length and text[index + 1] == "\n":
                index += 2
            else:
                index += 1
        else:
            normalized.append(char)
            offsets.append(index)
            index += 1
    offsets.append(length)
    return "".join(normalized), offsets


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(match.end() for match in re.finditer("\n", text))
    return starts


class SourceText:
    """Decoded README text plus a map back to its original line/columns."""

    def __init__(self, text: str, source: str | None = None) -> None:
        self.original = text
        self.source = source
        self.text, self._offsets = normalize_newlines(text)
        self._normalized_starts = _line_starts(self.text)
        self._original_starts = _line_starts(text)

    # -- basic lookup -----------------------------------------------------

    def line_text(self, line: int) -> str:
        """Return the normalized-text line (used by the parsers)."""
        return self._line_at(self.text, self._normalized_starts, line)

    def original_line_text(self, line: int) -> str:
        return self._line_at(self.original, self._original_starts, line).rstrip(
            "\r\n"
        )

    def normalized_line_for_original(self, line: int) -> int:
        """Best-effort original line -> normalized line for same-length cases."""
        if line < 1 or line > len(self._original_starts):
            return line
        offset = self._original_starts[line - 1]
        best = 1
        for candidate, start in enumerate(self._normalized_starts, start=1):
            if self._offsets[start] <= offset:
                best = candidate
            else:
                break
        return best

    @staticmethod
    def _line_at(text: str, starts: list[int], line: int) -> str:
        if line < 1 or line > len(starts):
            return ""
        start = starts[line - 1]
        end = text.find("\n", start)
        if end < 0:
            end = len(text)
        return text[start:end]

    # -- index conversion -------------------------------------------------

    def _normalized_index(self, line: int, column: int) -> int | None:
        if line < 1 or line > len(self._normalized_starts):
            return None
        start = self._normalized_starts[line - 1]
        line_end = self.text.find("\n", start)
        if line_end < 0:
            line_end = len(self.text)
        index = start + max(0, column - 1)
        return min(index, line_end, len(self.text))

    def _normalized_location(self, index: int) -> tuple[int, int, int]:
        index = max(0, min(index, len(self.text)))
        line = 0
        for candidate, start in enumerate(self._normalized_starts):
            if start <= index:
                line = candidate
            else:
                break
        return line + 1, index - self._normalized_starts[line] + 1, index

    def locate(self, line: int, column: int = 1) -> tuple[int, int, int]:
        """Map a normalized-text position to original line, column, offset."""
        index = self._normalized_index(line, column)
        if index is None:
            return line, column, 0
        return self._original_location(index)

    def _original_location(self, normalized_index: int) -> tuple[int, int, int]:
        normalized_index = max(0, min(normalized_index, len(self.text)))
        offset = self._offsets[normalized_index]
        line = 0
        for candidate, start in enumerate(self._original_starts):
            if start <= offset:
                line = candidate
            else:
                break
        column = offset - self._original_starts[line] + 1
        while (
            column > 1
            and offset > 0
            and self.original[offset - 1] in "\r\n"
        ):
            offset -= 1
            column -= 1
        return line + 1, column, offset

    def byte_offset(self, normalized_index: int) -> int:
        _, _, offset = self._original_location(normalized_index)
        return len(self.original[:offset].encode("utf-8"))

    def byte_offset_at(self, line: int, column: int = 1) -> int:
        index = self._normalized_index(line, column)
        return self.byte_offset(0 if index is None else index)

    # -- spans ------------------------------------------------------------

    def span_indices(
        self, start_line: int, start_column: int, end_line: int, end_column: int
    ) -> tuple[int, int] | None:
        start = self._normalized_index(start_line, start_column)
        end = self._normalized_index(end_line, end_column)
        if start is None or end is None:
            return None
        return start, min(len(self.text), end + 1)

    def excerpt_for_span(
        self, start_line: int, start_column: int, end_line: int, end_column: int
    ) -> str | None:
        indices = self.span_indices(start_line, start_column, end_line, end_column)
        if indices is None:
            return None
        start, end = indices
        original_start = self._offsets[start]
        original_end = self._offsets[min(end, len(self.text))]
        excerpt = self.original[original_start:original_end]
        if len(excerpt) > 4000:
            excerpt = excerpt[:4000] + "\n[... excerpt truncated ...]"
        return excerpt.replace("\r\n", "\n").replace("\r", "\n")

    def full_line_span(self, line: int) -> tuple[int, int, int, int]:
        """Return a span covering the whole normalized-text line."""
        text = self.line_text(line)
        return line, 1, line, max(1, len(text))

    def find_raw(
        self, raw: str, near_line: int = 1
    ) -> tuple[int, int, int, int] | None:
        """Find ``raw`` near ``near_line`` in the normalized text.

        Returns a normalized-coordinate span, or ``None`` when the rendered
        fragment is not present verbatim in the source.
        """
        if not raw:
            return None
        raw, _ = normalize_newlines(raw)
        start = self._normalized_starts[
            max(0, min(near_line - 1, len(self._normalized_starts) - 1))
        ]
        variants = (raw, raw.rstrip(), raw.rstrip("\n"))
        found = -1
        for candidate in variants:
            if not candidate:
                continue
            found = self.text.find(candidate, start)
            if found >= 0:
                break
        if found < 0:
            return None
        end = min(found + len(variants[0]), len(self.text))
        start_l, start_c, _ = self._normalized_location(found)
        end_l, end_c, _ = self._normalized_location(max(found, end - 1))
        return start_l, start_c, end_l, end_c


def _decode_bytes(
    data: bytes, encoding: str | None, source: str | None
) -> tuple[str, str, tuple[str, ...]]:
    evidence: list[str] = []
    chosen = encoding
    if chosen is None:
        for bom, candidate in (
            (codecs.BOM_UTF32_LE, "utf-32"),
            (codecs.BOM_UTF32_BE, "utf-32"),
            (codecs.BOM_UTF8, "utf-8-sig"),
            (codecs.BOM_UTF16_LE, "utf-16"),
            (codecs.BOM_UTF16_BE, "utf-16"),
        ):
            if data.startswith(bom):
                chosen = candidate
                break
        if chosen is None:
            chosen = "utf-8"
    try:
        text = data.decode(chosen)
    except (UnicodeDecodeError, LookupError) as error:
        start = getattr(error, "start", 0)
        reason = getattr(error, "reason", str(error))
        diagnostic = Diagnostic(
            format="",
            stage="decode",
            severity="error",
            message=f"cannot decode README as {chosen}: {reason} at byte {start}",
            level=4,
            source=source,
            byte_offset=start,
            blocking=True,
            evidence=(
                f"decoder={chosen}",
                (
                    "no decoded text exists at this position; "
                    "line/column are unavailable"
                ),
            ),
        )
        raise SourceDecodeError(diagnostic) from error
    if text.startswith("﻿"):
        text = text[1:]
        evidence.append("byte-order mark removed during decoding")
    return text, chosen, tuple(evidence)


def prepare_source(
    raw: str | bytes,
    *,
    source: str | None = None,
    encoding: str | None = None,
    diagnostics: DiagnosticSink | Any | None = None,
) -> SourceText | None:
    """Decode bytes (if needed) and return a mappable :class:`SourceText`."""
    sink = as_sink(diagnostics)
    if isinstance(raw, bytes):
        try:
            text, chosen, evidence = _decode_bytes(raw, encoding, source)
        except SourceDecodeError as error:
            sink.add(error.diagnostic)
            return None
        if evidence:
            sink.add(
                Diagnostic(
                    format="",
                    stage="decode",
                    severity="info",
                    message=f"README decoded as {chosen}",
                    source=source,
                    evidence=evidence,
                )
            )
    else:
        text = raw
    return SourceText(text, source)


# ---------------------------------------------------------------------------
# Diagnostic construction


def _classify(level: int) -> str:
    return severity_from_level(level)


def build_diagnostic(
    *,
    source: SourceText,
    format: str,
    stage: str,
    severity: str,
    message: str,
    span: tuple[int, int, int, int] | None = None,
    primary: tuple[int, int] | None = None,
    evidence: Iterable[str] = (),
    blocking: bool = False,
) -> Diagnostic:
    """Create a record from normalized-coordinate parser output.

    All positions are translated back to the decoded original text before the
    record is returned.  When no span or position is known the record keeps
    the message and adds the evidence limit.
    """
    notes = list(evidence)
    start_line = start_column = end_line = end_column = None
    line = column = byte_offset = byte_end_offset = None
    excerpt = None

    if span is not None:
        excerpt = source.excerpt_for_span(*span)
        if excerpt is not None:
            start_line, start_column, _ = source.locate(span[0], span[1])
            end_line, end_column, _ = source.locate(span[2], span[3])
            byte_offset = source.byte_offset_at(span[0], span[1])
            byte_end_offset = source.byte_offset_at(span[2], span[3])
            span = (start_line, start_column, end_line, end_column)

    if primary is not None:
        line, column, _ = source.locate(primary[0], primary[1])
    elif span is not None:
        line, column = start_line, start_column

    if excerpt is None and line is not None:
        excerpt = source.original_line_text(line)
        if span is None:
            start_line, start_column = line, column or 1
            end_line = line
            end_column = max(1, len(excerpt))

    if byte_offset is None and line is not None:
        byte_offset = sum(
            len(item) + 1 for item in source.original.splitlines()[: line - 1]
        )
    if byte_end_offset is None:
        byte_end_offset = byte_offset

    if line is None and span is None:
        # Some parsers know the line but cannot recover a text span.  Keep a
        # line-level position when it is available and state the limit.
        if primary is not None:
            line, column, _ = source.locate(primary[0], primary[1])
            excerpt = source.original_line_text(line)
            start_line, start_column = line, column
            end_line = line
            end_column = max(1, len(excerpt))
            byte_offset = sum(
                len(item) + 1
                for item in source.original.splitlines()[: line - 1]
            )
            byte_end_offset = byte_offset + len(excerpt.encode("utf-8"))
        else:
            notes.append(
                "the rendering stage did not retain a source position; "
                "the message text is authoritative and line/column are "
                "unavailable"
            )

    return Diagnostic(
        format=format,
        stage=stage,
        severity=severity,
        message=message,
        level=_LEVEL_BY_SEVERITY.get(severity, 0),
        source=source.source,
        line=line,
        column=column,
        start_line=start_line,
        start_column=start_column,
        end_line=end_line,
        end_column=end_column,
        excerpt=excerpt,
        byte_offset=byte_offset,
        byte_end_offset=byte_end_offset,
        blocking=blocking,
        evidence=tuple(notes),
    )


# ---------------------------------------------------------------------------
# HTML sanitizer evidence


_VOID_TAGS = {
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
}

_TAG_RE = re.compile(
    r"<(?P<close>/)?(?P<name>[A-Za-z][A-Za-z0-9:-]*)"
    r"(?P<attrs>[^<>]*?)(?P<selfclose>/?)>",
    re.DOTALL,
)
_ATTR_RE = re.compile(
    r"(?P<name>[^\s=/>]+)"
    r"(?:\s*=\s*(?:\"(?P<double>[^\"]*)\"|'(?P<single>[^']*)'|(?P<bare>[^\s>]+)))?"
)
_SOURCEPOS_RE = re.compile(r"^(?P<sl>\d+):(?P<sc>\d+)-(?P<el>\d+):(?P<ec>\d+)$")
_LOCATION_ATTRS = {"data-sourcepos", "data-rr-line", "data-rr-column"}


def _parse_location_span(attrs: Mapping[str, str]) -> tuple[int, int, int, int] | None:
    sourcepos = attrs.get("data-sourcepos")
    if sourcepos:
        match = _SOURCEPOS_RE.match(sourcepos.strip())
        if match:
            return (
                int(match.group("sl")),
                int(match.group("sc")),
                int(match.group("el")),
                int(match.group("ec")),
            )
    line = attrs.get("data-rr-line")
    if line:
        parts = line.split(":", 1)
        try:
            start_line = int(parts[0])
            start_column = int(parts[1]) if len(parts) > 1 else 1
        except ValueError:
            return None
        end_line = attrs.get("data-rr-end-line")
        end_column = attrs.get("data-rr-end-column")
        try:
            return (
                start_line,
                start_column,
                int(end_line) if end_line else start_line,
                int(end_column) if end_column else start_column,
            )
        except ValueError:
            return start_line, start_column, start_line, start_column
    return None


def _scheme(url: str) -> str | None:
    match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", url.strip())
    return match.group(1).lower() if match else None


def _span_region(
    source: SourceText, span: tuple[int, int, int, int] | None
) -> tuple[int, int, str] | None:
    if span is None:
        return None
    indices = source.span_indices(*span)
    if indices is None:
        return None
    start, end = indices
    return start, end, source.text[start:end]


def _attribute_span(
    source: SourceText,
    span: tuple[int, int, int, int] | None,
    tag: str,
    attribute: str,
    value: str | None,
    *,
    prefer_value: bool = False,
) -> tuple[int, int] | None:
    region_info = _span_region(source, span)
    if region_info is None:
        return None
    start, _, region = region_info
    candidates = []
    if prefer_value and value:
        candidates.append(value)
    candidates.extend((f"{attribute}=", f"{attribute} =", f"<{tag}", tag))
    if not prefer_value and value:
        candidates.append(value)
    for candidate in candidates:
        offset = region.find(candidate)
        if offset >= 0:
            found = start + offset
            line, column, _ = source._normalized_location(found)
            return line, column
    return None


def _appears_in_source(
    source: SourceText,
    span: tuple[int, int, int, int] | None,
    attribute: str,
    value: str | None,
    *,
    url_attribute: bool = False,
) -> bool:
    """Whether an attribute is written in the author's text.

    Attributes synthesized by a renderer (heading anchors, link rel/class)
    have no counterpart in the README and must not be reported as author
    errors.  URL values are matched by value because Markdown/ReST link syntax
    does not spell out the ``href``/``src`` attribute name.
    """
    region_info = _span_region(source, span)
    if region_info is None:
        return False
    _, _, region = region_info
    if attribute in region:
        return True
    return bool(url_attribute and value and value in region)


def scan_html(
    html: str,
    *,
    source: SourceText,
    format: str,
    allowed_tags: set[str],
    allowed_attributes: Mapping[str, set[str]],
    url_schemes: set[str],
    clean_content_tags: set[str] | None = None,
) -> list[Diagnostic]:
    """Find constructs the HTML sanitizer removes, with source positions.

    ``html`` is the pre-sanitizer renderer output.  Markdown blocks carry
    ``data-sourcepos`` from comrak; the RST translator adds ``data-rr-*``.
    Raw HTML blocks without a position are recovered by matching the rendered
    markup against the original text.
    """
    diagnostics: list[Diagnostic] = []
    clean_content_tags = clean_content_tags or {"script", "style"}
    stack: list[tuple[str, tuple[int, int, int, int] | None]] = []
    seen: set[tuple[str, str, int | None, int | None]] = set()

    def add(diagnostic: Diagnostic) -> None:
        key = (
            diagnostic.message,
            diagnostic.stage,
            diagnostic.line,
            diagnostic.column,
        )
        if key not in seen:
            seen.add(key)
            diagnostics.append(diagnostic)

    for match in _TAG_RE.finditer(html):
        name = match.group("name").lower()
        if match.group("close"):
            for index in range(len(stack) - 1, -1, -1):
                if stack[index][0] == name:
                    del stack[index:]
                    break
            continue

        attr_text = match.group("attrs") or ""
        attrs: dict[str, str] = {}
        for attr in _ATTR_RE.finditer(attr_text):
            key = attr.group("name").lower()
            value = attr.group("double")
            if value is None:
                value = attr.group("single")
            if value is None:
                value = attr.group("bare") or ""
            attrs[key] = value

        span = _parse_location_span(attrs)
        if (
            span is not None
            and span[0] == span[2]
            and span[1] == span[3]
            and "data-rr-line" in attrs
        ):
            # RST records a line marker, not a character span; cover the whole
            # source line so attribute searches operate on the author's text.
            span = source.full_line_span(span[0])
        if span is None and stack:
            span = stack[-1][1]
        notes: list[str] = []
        if span is None:
            recovered = source.find_raw(match.group(0))
            if recovered is not None:
                span = recovered
                notes.append(
                    "parser emitted no source position for this raw HTML block; "
                    "the span was recovered by matching the rendered markup "
                    "against the original text"
                )
            else:
                notes.append(
                    "parser emitted no source position and the rendered markup "
                    "could not be matched against the original text"
                )

        if name in clean_content_tags:
            add(
                build_diagnostic(
                    source=source,
                    format=format,
                    stage="sanitize",
                    severity="warning",
                    message=(
                        f"element <{name}> and its content are removed by the "
                        "HTML sanitizer"
                    ),
                    span=span,
                    evidence=[
                        *notes,
                        "span covers the element in the submitted text",
                    ],
                )
            )
        elif name not in allowed_tags:
            add(
                build_diagnostic(
                    source=source,
                    format=format,
                    stage="sanitize",
                    severity="warning",
                    message=(
                        f"element <{name}> is not allowed; the wrapper is removed "
                        "and its text is kept"
                    ),
                    span=span,
                    evidence=[
                        *notes,
                        "span covers the element in the submitted text",
                    ],
                )
            )

        allowed_for_tag = set(allowed_attributes.get(name, set()))
        allowed_for_tag |= set(allowed_attributes.get("*", set()))
        for attribute, value in attrs.items():
            if attribute in _LOCATION_ATTRS or attribute.startswith("data-rr-"):
                continue
            if not _appears_in_source(
                source,
                span,
                attribute,
                value,
                url_attribute=attribute in {"href", "src"},
            ):
                continue
            if attribute not in allowed_for_tag:
                add(
                    build_diagnostic(
                        source=source,
                        format=format,
                        stage="sanitize",
                        severity="warning",
                        message=(
                            f"attribute '{attribute}' on <{name}> is not allowed "
                            "and is removed"
                        ),
                        span=span,
                        primary=_attribute_span(
                            source, span, name, attribute, value
                        ),
                        evidence=[
                            *notes,
                            "the attribute value is not repeated",
                        ],
                    )
                )
                continue
            if attribute in {"href", "src"}:
                scheme = _scheme(value)
                if scheme is not None and scheme not in url_schemes:
                    add(
                        build_diagnostic(
                            source=source,
                            format=format,
                            stage="sanitize",
                            severity="warning",
                            message=(
                                f"URL scheme '{scheme}' in {attribute} on "
                                f"<{name}> is not allowed; the attribute is removed"
                            ),
                            span=span,
                            primary=_attribute_span(
                                source,
                                span,
                                name,
                                attribute,
                                value,
                                prefer_value=True,
                            ),
                            evidence=[
                                *notes,
                                (
                                    "allowed URL schemes: "
                                    + ", ".join(sorted(url_schemes))
                                ),
                            ],
                        )
                    )

        if name not in _VOID_TAGS and not match.group("selfclose"):
            stack.append((name, span))
    return diagnostics


def strip_location_attributes(html: str) -> str:
    """Remove synthetic position attributes before final sanitization."""
    html = re.sub(r'\s+data-sourcepos="[^"]*"', "", html)
    html = re.sub(r'\s+data-rr-[a-z-]+="[^"]*"', "", html)
    return html


# ---------------------------------------------------------------------------
# Public convenience API


@dataclass
class RenderResult:
    """Result of :func:`diagnose`, shared by CLI and library callers."""

    rendered: str | None
    diagnostics: list[Diagnostic]
    format: str
    source: str | None = None

    @property
    def ok(self) -> bool:
        return self.rendered is not None

    @property
    def blocking(self) -> list[Diagnostic]:
        return [item for item in self.diagnostics if item.blocking]

    def explain(self) -> str:
        return "\n".join(item.explain() for item in self.diagnostics)


def _normalize_format(format: str | None, source: str | None) -> str | None:
    if format is None and source and "." in source:
        format = source.rsplit(".", 1)[-1]
    if format is None:
        return None
    return {
        "rst": "rst",
        "rest": "rst",
        "restructuredtext": "rst",
        "md": "markdown",
        "markdown": "markdown",
        "gfm": "markdown",
        "commonmark": "markdown",
        "txt": "txt",
        "text": "txt",
        "plain": "txt",
    }.get(format.strip().lower())


def diagnose(
    raw: str | bytes,
    format: str | None = None,
    *,
    variant: str = "GFM",
    encoding: str | None = None,
    source: str | None = None,
    stream: TextIO | None = None,
) -> RenderResult:
    """Render ``raw`` and return both output and location-aware diagnostics.

    ``format`` accepts ``rst``, ``markdown``/``md``/``gfm``/``commonmark``, or
    ``txt``.  Bytes input is decoded using ``encoding`` (or a BOM/UTF-8
    default); decoding failures remain visible as ``stage="decode"`` records.
    """
    normalized = _normalize_format(format, source)
    sink = DiagnosticSink()
    if normalized is None:
        sink.add(
            Diagnostic(
                format=format or "unknown",
                stage="select",
                severity="error",
                message=(
                    f"unknown README format {format!r}; expected 'rst', "
                    "'markdown', or 'txt'"
                ),
                source=source,
                blocking=True,
                evidence=(
                    "supply the format explicitly or infer it from a file suffix",
                ),
            )
        )
        return RenderResult(None, sink.records, format or "unknown", source)

    prepared = prepare_source(
        raw, source=source, encoding=encoding, diagnostics=sink
    )
    if prepared is None:
        if sink.records:
            sink.records[-1] = sink.records[-1].replace(format=normalized)
        return RenderResult(None, sink.records, normalized, source)

    if normalized == "rst":
        from .rst import _render_with_diagnostics as render_rst

        rendered = render_rst(prepared, stream=stream, diagnostics=sink)
    elif normalized == "markdown":
        from .markdown import _render_with_diagnostics as render_markdown

        rendered = render_markdown(prepared, variant=variant, diagnostics=sink)
    else:
        from .txt import _render_with_diagnostics as render_txt

        rendered = render_txt(prepared, stream=stream, diagnostics=sink)
    return RenderResult(rendered, sink.records, normalized, source)


# ``check`` is a descriptive alias for callers that think in terms of a
# publishing gate rather than rendering.
check = diagnose
