"""Document transcoding service built on top of html5lib.

Each call to :func:`transcode` processes exactly one document with its own
:class:`~html5lib._diagnostics.DiagnosticCollector`, so diagnostics from two
documents can never be mixed.  Two processing modes are supported:

* full output - the whole input is read, parsed, walked and serialized in one
  go and the collector is marked ``complete``;
* chunked output - a bounded reader stops after a configured number of bytes.
  Whatever was received is still processed, but the collector stays
  ``incomplete`` so callers can recognize the partial result.

Warnings are split into the two public categories defined in
:mod:`html5lib._diagnostics`: tree traversal/coercion warnings and characters
that cannot be represented directly in the requested output encoding.
"""

from __future__ import absolute_import, division, unicode_literals

import warnings

from html5lib import html5parser, treewalkers, serializer
from html5lib._ihatexml import InfosetFilter
from html5lib._diagnostics import (
    DiagnosticCollector, WarningCapture,
    COMPLETE, INCOMPLETE,
)
from html5lib.constants import DataLossWarning


class LimitedStream(object):
    """File-like wrapper that yields at most ``limit`` bytes then EOF.

    The wrapper reports whether the underlying stream still held data when the
    limit was reached, which is exactly the "chunked read ended early" signal
    the diagnostics need.
    """

    def __init__(self, stream, limit):
        self._stream = stream
        self._remaining = limit
        self.truncated = False

    def read(self, size=-1):
        if self._remaining <= 0:
            self.truncated = True
            return b""
        if size is None or size < 0 or size > self._remaining:
            size = self._remaining
        data = self._stream.read(size)
        self._remaining -= len(data)
        if self._remaining == 0:
            extra = self._stream.read(1)
            if extra:
                self.truncated = True
        return data


def _check_encodable(text, encoding):
    """Warn once per unrepresentable character instead of failing serialization."""
    seen = set()
    for char in text:
        try:
            char.encode(encoding, "strict")
        except UnicodeEncodeError:
            if char in seen:
                continue
            seen.add(char)
            message = ("Character cannot be represented directly in encoding "
                       "%s: U+%04X" % (encoding, ord(char)))
            warnings.warn(message, DataLossWarning)


class DiagnosticsSerializer(serializer.HTMLSerializer):
    """HTML serializer that reports unrepresentable characters as warnings.

    The base serializer uses strict encoding for markup and comments and would
    raise :class:`UnicodeEncodeError` on non-ASCII content.  Here the strict
    path still records one warning per distinct unrepresentable character
    (classified as encoding-unrepresentable upstream) before falling back to
    entity replacement so the transcoding job can finish.
    """

    def encode(self, string):
        if self.encoding:
            _check_encodable(string, self.encoding)
            return string.encode(self.encoding, "htmlentityreplace")
        return string

    def encodeStrict(self, string):
        if self.encoding:
            _check_encodable(string, self.encoding)
            return string.encode(self.encoding, "htmlentityreplace")
        return string


def _safe_render(tokens, output_encoding, collector):
    """Render tokens to bytes, recording strict-encoding losses as warnings."""
    output = DiagnosticsSerializer(omit_optional_tags=False)
    with collector.at_step("serializing"), WarningCapture(collector):
        rendered = output.render(iter(tokens), encoding=output_encoding)
    return rendered


def _walk_tree(document, collector):
    """Walk the parsed tree, capturing infoset coercion warnings."""
    walker = treewalkers.getTreeWalker("etree")(document)
    with collector.at_step("tree-traversal"), WarningCapture(collector):
        # Driving the InfosetFilter over every text and name forces the same
        # coercions the XML builders rely on, surfacing their DataLossWarnings.
        infoset = InfosetFilter(preventDoubleDashComments=True,
                                preventDashAtCommentEnd=True,
                                preventSingleQuotePubid=True)
        tokens = []
        for token in walker:
            if token["type"] in ("Characters", "SpaceCharacters"):
                infoset.coerceCharacters(token["data"])
            elif token["type"] in ("StartTag", "EmptyTag"):
                infoset.coerceElement(token["name"])
                for attr_key in token["data"]:
                    infoset.coerceAttribute(attr_key[1])
            elif token["type"] == "Comment":
                infoset.coerceComment(token["data"])
            tokens.append(token)
    return tokens


def transcode(document_id, source, output_encoding="ascii", read_limit=None):
    """Transcode one HTML document.

    :arg document_id: caller supplied identifier copied into diagnostics;
    :arg source: bytes or a binary file-like object holding UTF-8 HTML;
    :arg output_encoding: encoding used for the serialized output;
    :arg read_limit: when set, at most this many input bytes are consumed.
        Remaining input marks the result as incomplete.

    :returns: a :class:`TranscodeResult`.
    """
    collector = DiagnosticCollector(document_id)

    if isinstance(source, bytes):
        from io import BytesIO
        stream = BytesIO(source)
    else:
        stream = source

    truncated = False
    if read_limit is not None:
        limited = LimitedStream(stream, read_limit)
        with collector.at_step("reading"):
            data = limited.read()
        truncated = limited.truncated
    else:
        with collector.at_step("reading"):
            data = stream.read()

    with collector.at_step("parsing"), WarningCapture(collector):
        parser = html5parser.HTMLParser()
        document = parser.parse(data, override_encoding="utf-8",
                                useChardet=False)

    tokens = _walk_tree(document, collector)

    output_bytes = _safe_render(tokens, output_encoding, collector)

    if truncated:
        collector.mark_incomplete()
    else:
        collector.mark_complete()

    return TranscodeResult(document_id, output_bytes, collector)


class TranscodeResult(object):
    """Outcome of a single transcoding job."""

    def __init__(self, document_id, output_bytes, collector):
        self.document_id = document_id
        self.output_bytes = output_bytes
        self._collector = collector

    @property
    def state(self):
        return self._collector.state

    @property
    def complete(self):
        return self._collector.state == COMPLETE

    @property
    def incomplete(self):
        return self._collector.state == INCOMPLETE

    def public_diagnostics(self):
        """Restricted diagnostics safe to return to the user."""
        return self._collector.snapshot()

    def internal_warnings(self):
        """Full warnings with node text for internal troubleshooting."""
        return self._collector.internal_warnings()

    def warning_texts(self):
        return [warning.text for warning in self.internal_warnings()]
