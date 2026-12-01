# mako/exceptions.py
# Copyright 2006-2026 the Mako authors and contributors <see AUTHORS file>
#
# This module is part of Mako and is released under
# the MIT License: http://www.opensource.org/licenses/mit-license.php

"""exception classes"""

import sys
import traceback

from mako import compat
from mako import util


class MakoException(Exception):
    pass


class RuntimeException(MakoException):
    pass


def _format_filepos(lineno, pos, filename):
    if filename is None:
        return " at line: %d char: %d" % (lineno, pos)
    else:
        return " in file '%s' at line: %d char: %d" % (filename, lineno, pos)


class CompileException(MakoException):
    def __init__(self, message, source, lineno, pos, filename, uri=None):
        MakoException.__init__(
            self, message + _format_filepos(lineno, pos, filename)
        )
        self.lineno = lineno
        self.pos = pos
        self.filename = filename
        self.source = source
        # Stable template identifier (the lookup URI when available), as
        # opposed to the filesystem path in ``filename``.
        self.uri = uri


class SyntaxException(MakoException):
    def __init__(self, message, source, lineno, pos, filename, uri=None):
        MakoException.__init__(
            self, message + _format_filepos(lineno, pos, filename)
        )
        self.lineno = lineno
        self.pos = pos
        self.filename = filename
        self.source = source
        self.uri = uri


class UnsupportedError(MakoException):
    """raised when a retired feature is used."""


class NameConflictError(MakoException):
    """raised when a reserved word is used inappropriately"""


class TemplateLookupException(MakoException):
    pass


class TopLevelLookupException(TemplateLookupException):
    pass


class TemplateLocation:
    """Verified attribution of a single stack frame to the exact version
    of a template that was compiled into the module executing the frame.

    Every field is derived from the :class:`~mako.template.ModuleInfo`
    pinned to the executing generated module, so a later replacement of a
    same-named template file (or a recompilation that reuses the same
    module/registry key) cannot change the template id, line number or
    source line reported for an already-running compiled result.

    Attributes:

        template_id: the public template identifier (the lookup URI when
            known, otherwise the template filename).
        template_uri: the URI recorded for the compiled template.
        template_filename: the filesystem path of the template source
            captured at compile time, if any.
        lineno: the line number within the template source version that
            was actually compiled.
        source_line: the text of that template line.
        function: the generated module function the frame was executing.
        module_filename: the generated module filename (or module id)
            appearing in the Python traceback.
        module_lineno: the line number within the generated module.
        source_digest: sha256 hex digest of the pinned template source.
        source_mtime: filesystem mtime of the template file when this
            version was compiled/loaded.
        compiled_time: the generated module's ``_modified_time`` (the
            compilation timestamp).

    """

    __slots__ = (
        "template_id",
        "template_uri",
        "template_filename",
        "lineno",
        "source_line",
        "function",
        "module_filename",
        "module_lineno",
        "source_digest",
        "source_mtime",
        "compiled_time",
    )

    def __init__(
        self,
        *,
        template_id,
        lineno,
        source_line=None,
        function=None,
        template_uri=None,
        template_filename=None,
        module_filename=None,
        module_lineno=None,
        source_digest=None,
        source_mtime=None,
        compiled_time=None,
    ):
        self.template_id = template_id
        self.template_uri = template_uri
        self.template_filename = template_filename
        self.lineno = lineno
        self.source_line = source_line
        self.function = function
        self.module_filename = module_filename
        self.module_lineno = module_lineno
        self.source_digest = source_digest
        self.source_mtime = source_mtime
        self.compiled_time = compiled_time

    @property
    def identifier(self):
        """The most public stable identifier available for the template."""

        return self.template_id or self.template_uri or self.template_filename

    def format(self, *, with_source=True):
        """Return a one-line, human-reviewable location description."""

        location = "%s line %d" % (self.identifier, self.lineno)
        if with_source and self.source_line:
            location = "%s: %s" % (location, self.source_line.strip())
        return location

    def as_dict(self):
        """Return the location as a plain, JSON-serializable dictionary."""

        return {name: getattr(self, name) for name in self.__slots__}

    def __repr__(self):
        return "TemplateLocation(%s)" % self.format(with_source=False)


def _template_source_line(source, lineno):
    """Return ``lineno`` (1-based) of ``source`` as text, or ``None``."""

    if not source or not lineno:
        return None
    if isinstance(source, bytes):
        source = source.decode("utf-8", "replace")
    lines = source.split("\n")
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1]
    return None


class RichTraceback:
    """Pull the current exception from the ``sys`` traceback and extracts
    Mako-specific template information.

    See the usage examples in :ref:`handling_exceptions`.

    """

    def __init__(self, error=None, traceback=None):
        self.source, self.lineno = "", 0

        # Structured, version-pinned source locations for the mapped frames.
        # ``_locations_by_index`` parallels ``self.records``; entries for
        # plain Python frames are ``None``.
        self._locations_by_index = []
        self.locations = []
        self.primary_location = None
        self.template_id = None
        self.template_filename = None

        if error is None or traceback is None:
            t, value, tback = sys.exc_info()

        if error is None:
            error = value or t

        if traceback is None:
            traceback = tback

        self.error = error
        self.records = self._init(traceback)

        if isinstance(self.error, (CompileException, SyntaxException)):
            self.source = self.error.source
            self.lineno = self.error.lineno
            self._has_source = True
            self.template_filename = self.error.filename
            self.template_id = (
                getattr(self.error, "uri", None) or self.error.filename
            )
            self.primary_location = TemplateLocation(
                template_id=self.template_id,
                template_uri=getattr(self.error, "uri", None),
                template_filename=self.error.filename,
                lineno=self.error.lineno,
                source_line=_template_source_line(
                    self.error.source, self.error.lineno
                ),
            )
            if self.primary_location is not None:
                self.locations = [self.primary_location]

        self._init_message()

    @property
    def errorname(self):
        return compat.exception_name(self.error)

    @property
    def reverse_locations(self):
        """Same structured locations as :attr:`locations`, deepest first."""

        return list(reversed(self.locations))

    def _init_message(self):
        """Find a unicode representation of self.error"""
        try:
            self.message = str(self.error)
        except UnicodeError:
            try:
                self.message = str(self.error)
            except UnicodeEncodeError:
                # Fallback to args as neither unicode nor
                # str(Exception(u'\xe6')) work in Python < 2.6
                self.message = self.error.args[0]
        if not isinstance(self.message, str):
            self.message = str(self.message, "ascii", "replace")

    def _get_reformatted_records(self, records):
        for rec in records:
            if rec[6] is not None:
                yield (rec[4], rec[5], rec[2], rec[6])
            else:
                yield tuple(rec[0:4])

    @property
    def traceback(self):
        """Return a list of 4-tuple traceback records (i.e. normal python
        format) with template-corresponding lines remapped to the originating
        template.

        """
        return list(self._get_reformatted_records(self.records))

    @property
    def reverse_records(self):
        return reversed(self.records)

    @property
    def reverse_traceback(self):
        """Return the same data as traceback, except in reverse order."""

        return list(self._get_reformatted_records(self.reverse_records))

    def _resolve_module_info(self, frame, filename):
        """Return the :class:`~mako.template.ModuleInfo pinned to the module
        executing ``frame``.

        The marker stamped into a generated module's globals points at the
        exact ``ModuleInfo`` created for that compiled version.  A frame
        from an already-running old compilation is therefore resolved
        against the old source snapshot and line map even when a later
        compilation of the same-named template reused the same module name
        or generated-file path in the process-wide registry.

        """

        import mako.template

        globals_ = getattr(frame, "f_globals", None) or {}
        marker = globals_.get(mako.template.MODULE_INFO_MARKER)
        if isinstance(marker, mako.template.ModuleInfo):
            return marker

        # Backwards-compatible fallback for modules that were not stamped
        # by this version (for example an externally supplied ModuleTemplate).
        name = globals_.get("__name__")
        for key in (filename, name):
            if not key:
                continue
            try:
                return mako.template._get_module_info(key)
            except KeyError:
                continue
        return None

    def _init(self, trcback):
        """format a traceback from sys.exc_info() into 8-item tuples,
        containing the regular four traceback tuple items, plus the original
        template filename, the line number adjusted relative to the template
        source, the code line from that line number of the template, and the
        pinned template source.

        """

        import mako.template

        rawrecords = traceback.extract_tb(trcback)
        frames = [frame for frame, _lineno in traceback.walk_tb(trcback)]
        new_trcback = []
        location_by_index = []
        meta_cache = {}

        for record, frame in zip(rawrecords, frames):
            filename, lineno, function, line = (
                record.filename,
                record.lineno,
                record.name,
                record.line,
            )
            if not line:
                line = ""

            info = self._resolve_module_info(frame, filename)
            if info is None:
                # A normal .py file (not a Template)
                new_trcback.append(
                    (
                        filename,
                        lineno,
                        function,
                        line,
                        None,
                        None,
                        None,
                        None,
                    )
                )
                location_by_index.append(None)
                continue

            meta = meta_cache.get(info)
            if meta is None:
                module_source = info.code
                template_source = info.source

                mtm = mako.template.ModuleInfo
                source_map = mtm.get_module_source_metadata(
                    module_source, full_line_map=True
                )
                line_map = source_map["full_line_map"]

                if isinstance(template_source, bytes):
                    encoding = info.module._source_encoding or "utf-8"
                    template_source = template_source.decode(
                        encoding, "replace"
                    )
                template_text = template_source
                template_lines = template_text.split("\n")
                template_filename = (
                    info.template_filename or info.template_uri or filename
                )
                template_id = (
                    info.template_uri or info.template_filename or filename
                )
                meta = (
                    line_map,
                    template_lines,
                    template_text,
                    template_filename,
                    template_id,
                    info,
                )
                meta_cache[info] = meta

            (
                line_map,
                template_lines,
                template_text,
                template_filename,
                template_id,
                info,
            ) = meta

            try:
                template_ln = line_map[lineno - 1]
            except IndexError:
                # The generated line is outside the stored full line map;
                # leave the frame unmapped rather than failing diagnosis.
                new_trcback.append(
                    (
                        filename,
                        lineno,
                        function,
                        line,
                        None,
                        None,
                        None,
                        None,
                    )
                )
                location_by_index.append(None)
                continue

            if template_ln <= len(template_lines):
                template_line = template_lines[template_ln - 1]
            else:
                template_line = None
            new_trcback.append(
                (
                    filename,
                    lineno,
                    function,
                    line,
                    template_filename,
                    template_ln,
                    template_line,
                    template_text,
                )
            )
            location_by_index.append(
                TemplateLocation(
                    template_id=template_id,
                    template_uri=info.template_uri,
                    template_filename=info.template_filename,
                    lineno=template_ln,
                    source_line=template_line,
                    function=function,
                    module_filename=filename,
                    module_lineno=lineno,
                    source_digest=getattr(info, "source_digest", None),
                    source_mtime=getattr(info, "source_mtime", None),
                    compiled_time=getattr(info, "compiled_time", None),
                )
            )

        self._locations_by_index = location_by_index
        self.locations = [
            location for location in location_by_index if location is not None
        ]

        if not self.source:
            primary_index = None
            for l in range(len(new_trcback) - 1, 0, -1):
                if new_trcback[l][5]:
                    primary_index = l
                    break
            if primary_index is not None:
                primary_record = new_trcback[primary_index]
                self.source = primary_record[7]
                self.lineno = primary_record[5]
                self.primary_location = location_by_index[primary_index]
                if self.primary_location is not None:
                    self.template_id = self.primary_location.template_id
                    self.template_filename = (
                        self.primary_location.template_filename
                    )
            elif new_trcback:
                try:
                    # A normal .py file (not a Template)
                    with open(new_trcback[-1][0], "rb") as fp:
                        encoding = util.parse_encoding(fp)
                        if not encoding:
                            encoding = "utf-8"
                        fp.seek(0)
                        self.source = fp.read()
                    if encoding:
                        self.source = self.source.decode(encoding)
                except IOError:
                    self.source = ""
                self.lineno = new_trcback[-1][1]
                self.template_filename = new_trcback[-1][0]
                self.template_id = new_trcback[-1][0]
        return new_trcback


def text_error_template(lookup=None):
    """Provides a template that renders a stack trace in a similar format to
    the Python interpreter, substituting source template filenames, line
    numbers and code for that of the originating source template, as
    applicable.

    """
    import mako.template

    return mako.template.Template(r"""
<%page args="error=None, traceback=None"/>
<%!
    from mako.exceptions import RichTraceback
%>\
<%
    tback = RichTraceback(error=error, traceback=traceback)
%>\
Traceback (most recent call last):
% for (filename, lineno, function, line) in tback.traceback:
  File "${filename}", line ${lineno}, in ${function or '?'}
    ${line | trim}
% endfor
${tback.errorname}: ${tback.message}
""")


def _install_pygments():
    global syntax_highlight, pygments_html_formatter
    from mako.ext.pygmentplugin import syntax_highlight  # noqa
    from mako.ext.pygmentplugin import pygments_html_formatter  # noqa


def _install_fallback():
    global syntax_highlight, pygments_html_formatter
    from mako.filters import html_escape

    pygments_html_formatter = None

    def syntax_highlight(filename="", language=None):
        return html_escape


def _install_highlighting():
    try:
        _install_pygments()
    except ImportError:
        _install_fallback()


_install_highlighting()


def html_error_template():
    """Provides a template that renders a stack trace in an HTML format,
    providing an excerpt of code as well as substituting source template
    filenames, line numbers and code for that of the originating source
    template, as applicable.

    The template's default ``encoding_errors`` value is
    ``'htmlentityreplace'``. The template has two options. With the
    ``full`` option disabled, only a section of an HTML document is
    returned. With the ``css`` option disabled, the default stylesheet
    won't be included.

    """
    import mako.template

    return mako.template.Template(
        r"""
<%!
    from mako.exceptions import RichTraceback, syntax_highlight,\
            pygments_html_formatter
%>
<%page args="full=True, css=True, error=None, traceback=None"/>
% if full:
<html>
<head>
    <title>Mako Runtime Error</title>
% endif
% if css:
    <style>
        body { font-family:verdana; margin:10px 30px 10px 30px;}
        .stacktrace { margin:5px 5px 5px 5px; }
        .highlight { padding:0px 10px 0px 10px; background-color:#9F9FDF; }
        .nonhighlight { padding:0px; background-color:#DFDFDF; }
        .sample { padding:10px; margin:10px 10px 10px 10px;
                  font-family:monospace; }
        .sampleline { padding:0px 10px 0px 10px; }
        .sourceline { margin:5px 5px 10px 5px; font-family:monospace;}
        .location { font-size:80%; }
        .highlight { white-space:pre; }
        .sampleline { white-space:pre; }

    % if pygments_html_formatter:
        ${pygments_html_formatter.get_style_defs()}
        .linenos { min-width: 2.5em; text-align: right; }
        pre { margin: 0; }
        .syntax-highlighted { padding: 0 10px; }
        .syntax-highlightedtable { border-spacing: 1px; }
        .nonhighlight { border-top: 1px solid #DFDFDF;
                        border-bottom: 1px solid #DFDFDF; }
        .stacktrace .nonhighlight { margin: 5px 15px 10px; }
        .sourceline { margin: 0 0; font-family:monospace; }
        .code { background-color: #F8F8F8; width: 100%; }
        .error .code { background-color: #FFBDBD; }
        .error .syntax-highlighted { background-color: #FFBDBD; }
    % endif

    </style>
% endif
% if full:
</head>
<body>
% endif

<h2>Error !</h2>
<%
    tback = RichTraceback(error=error, traceback=traceback)
    src = tback.source
    line = tback.lineno
    if src:
        lines = src.split('\n')
    else:
        lines = None
%>
<h3>${tback.errorname}: ${tback.message|h}</h3>

% if lines:
    <div class="sample">
    <div class="nonhighlight">
% for index in range(max(0, line-4),min(len(lines), line+5)):
    <%
       if pygments_html_formatter:
           pygments_html_formatter.linenostart = index + 1
    %>
    % if index + 1 == line:
    <%
       if pygments_html_formatter:
           old_cssclass = pygments_html_formatter.cssclass
           pygments_html_formatter.cssclass = 'error ' + old_cssclass
    %>
        ${lines[index] | syntax_highlight(language='mako')}
    <%
       if pygments_html_formatter:
           pygments_html_formatter.cssclass = old_cssclass
    %>
    % else:
        ${lines[index] | syntax_highlight(language='mako')}
    % endif
% endfor
    </div>
    </div>
% endif

<div class="stacktrace">
% for (filename, lineno, function, line) in tback.reverse_traceback:
    <div class="location">${filename}, line ${lineno}:</div>
    <div class="nonhighlight">
    <%
       if pygments_html_formatter:
           pygments_html_formatter.linenostart = lineno
    %>
      <div class="sourceline">${line | syntax_highlight(filename)}</div>
    </div>
% endfor
</div>

% if full:
</body>
</html>
% endif
""",
        output_encoding=sys.getdefaultencoding(),
        encoding_errors="htmlentityreplace",
    )
