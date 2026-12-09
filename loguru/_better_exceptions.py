import builtins
import inspect
import io
import keyword
import linecache
import os
import re
import sys
import sysconfig
import tokenize
import traceback

if sys.version_info >= (3, 11):

    def is_exception_group(exc):
        return isinstance(exc, ExceptionGroup)

else:
    try:
        from exceptiongroup import ExceptionGroup
    except ImportError:

        def is_exception_group(exc):
            return False

    else:

        def is_exception_group(exc):
            return isinstance(exc, ExceptionGroup)


# The stdlib helper is looked up dynamically so that monkeypatching
# ``traceback.format_exception_only`` (as Loguru's own tests do) keeps working.
_STDLIB_FORMAT_EXCEPTION_ONLY = traceback.format_exception_only

# Default number of chained exception nodes which may receive a full traceback
# in a single report. Ordinary chains are far shorter; longer associations are
# compacted into an explicit, bounded summary instead of being rendered whole.
DEFAULT_MAX_EXCEPTIONS = 64

# Hard cap on the number of one-line identities emitted by a compacted summary.
MAX_COMPACT_IDENTITIES = 128

# Recursion depth beyond which the recursive chain walk switches to the
# iterative compact summary, so an arbitrarily long chain cannot trigger a
# ``RecursionError`` while being formatted.
MAX_RECURSIVE_CHAIN_DEPTH = 256


def _get_string_tokens():
    strings = {tokenize.STRING}
    string_middles = set()

    if sys.version_info >= (3, 12):
        strings |= {tokenize.FSTRING_START, tokenize.FSTRING_END, tokenize.FSTRING_MIDDLE}
        string_middles.add(tokenize.FSTRING_MIDDLE)

    if sys.version_info >= (3, 14):
        strings |= {tokenize.TSTRING_START, tokenize.TSTRING_END, tokenize.TSTRING_MIDDLE}
        string_middles.add(tokenize.TSTRING_MIDDLE)

    return frozenset(strings), frozenset(string_middles)


class SyntaxHighlighter:
    _default_style = frozenset(
        {
            "comment": "\x1b[30m\x1b[1m{}\x1b[0m",
            "keyword": "\x1b[35m\x1b[1m{}\x1b[0m",
            "builtin": "\x1b[1m{}\x1b[0m",
            "string": "\x1b[36m{}\x1b[0m",
            "number": "\x1b[34m\x1b[1m{}\x1b[0m",
            "operator": "\x1b[35m\x1b[1m{}\x1b[0m",
            "punctuation": "\x1b[1m{}\x1b[0m",
            "constant": "\x1b[36m\x1b[1m{}\x1b[0m",
            "identifier": "\x1b[1m{}\x1b[0m",
            "other": "{}",
        }.items()
    )

    _builtins = frozenset(dir(builtins))
    _constants = frozenset({"True", "False", "None"})
    _punctuation = frozenset({"(", ")", "[", "]", "{", "}", ":", ",", ";"})

    _strings, _string_middles = _get_string_tokens()

    def __init__(self, style=None):
        self._style = style or dict(self._default_style)

    def highlight(self, source):
        style = self._style
        row, column = 0, 0
        output = ""

        for token in self.tokenize(source):
            type_, string, (start_row, start_column), (_, end_column), line = token

            if type_ in self._string_middles:
                # When an f-string contains "{{" or "}}", they appear as "{" or "}" in the "string"
                # attribute of the token. However, they do not count in the column position.
                end_column += string.count("{") + string.count("}")

            if type_ == tokenize.NAME:
                if string in self._constants:
                    color = style["constant"]
                elif keyword.iskeyword(string):
                    color = style["keyword"]
                elif string in self._builtins:
                    color = style["builtin"]
                else:
                    color = style["identifier"]
            elif type_ == tokenize.OP:
                if string in self._punctuation:
                    color = style["punctuation"]
                else:
                    color = style["operator"]
            elif type_ == tokenize.NUMBER:
                color = style["number"]
            elif type_ in self._strings:
                color = style["string"]
            elif type_ == tokenize.COMMENT:
                color = style["comment"]
            else:
                color = style["other"]

            if start_row != row:
                source = source[column:]
                row, column = start_row, 0

            if type_ != tokenize.ENCODING:
                output += line[column:start_column]
                output += color.format(line[start_column:end_column])

            column = end_column

        output += source[column:]

        return output

    @staticmethod
    def tokenize(source):
        # Worth reading: https://www.asmeurer.com/brown-water-python/
        source = source.encode("utf-8")
        source = io.BytesIO(source)

        try:
            yield from tokenize.tokenize(source.readline)
        except tokenize.TokenError:
            return


class ExceptionFormatter:
    _default_theme = frozenset(
        {
            "introduction": "\x1b[33m\x1b[1m{}\x1b[0m",
            "cause": "\x1b[1m{}\x1b[0m",
            "context": "\x1b[1m{}\x1b[0m",
            "dirname": "\x1b[32m{}\x1b[0m",
            "basename": "\x1b[32m\x1b[1m{}\x1b[0m",
            "line": "\x1b[33m{}\x1b[0m",
            "function": "\x1b[35m{}\x1b[0m",
            "exception_type": "\x1b[31m\x1b[1m{}\x1b[0m",
            "exception_value": "\x1b[1m{}\x1b[0m",
            "arrows": "\x1b[36m{}\x1b[0m",
            "value": "\x1b[36m\x1b[1m{}\x1b[0m",
        }.items()
    )

    def __init__(
        self,
        colorize=False,
        backtrace=False,
        diagnose=True,
        theme=None,
        style=None,
        max_length=128,
        encoding="ascii",
        hidden_frames_filename=None,
        prefix="",
        max_exceptions=DEFAULT_MAX_EXCEPTIONS,
    ):
        if max_exceptions is not None and (
            isinstance(max_exceptions, bool)
            or not isinstance(max_exceptions, int)
            or max_exceptions <= 0
        ):
            raise ValueError(
                "Invalid max_exceptions value, it should be a positive integer or None: %r"
                % (max_exceptions,)
            )

        self._colorize = colorize
        self._diagnose = diagnose
        self._theme = theme or dict(self._default_theme)
        self._backtrace = backtrace
        self._syntax_highlighter = SyntaxHighlighter(style)
        self._max_length = max_length
        self._encoding = encoding
        self._hidden_frames_filename = hidden_frames_filename
        self._prefix = prefix
        self._max_exceptions = max_exceptions
        self._lib_dirs = self._get_lib_dirs()
        self._pipe_char = self._get_char("\u2502", "|")
        self._cap_char = self._get_char("\u2514", "->")
        self._catch_point_identifier = " <Loguru catch point here>"

    @staticmethod
    def _get_lib_dirs():
        schemes = sysconfig.get_scheme_names()
        names = ["stdlib", "platstdlib", "platlib", "purelib"]
        paths = {sysconfig.get_path(name, scheme) for scheme in schemes for name in names}
        return [os.path.abspath(path).lower() + os.sep for path in paths if path in sys.path]

    @staticmethod
    def _indent(text, count, *, prefix="| "):
        if count == 0:
            yield text
            return
        for line in text.splitlines(True):
            indented = "  " * count + prefix + line
            yield indented.rstrip() + "\n"

    def _get_char(self, char, default):
        try:
            char.encode(self._encoding)
        except (UnicodeEncodeError, LookupError):
            return default
        else:
            return char

    def _is_file_mine(self, file):
        filepath = os.path.abspath(file).lower()
        if not filepath.endswith(".py"):
            return False
        return not any(filepath.startswith(d) for d in self._lib_dirs)

    def _should_include_frame(self, frame):
        return frame.f_code.co_filename != self._hidden_frames_filename

    def _extract_frames(self, tb, is_first, *, limit=None, from_decorator=False):
        frames, final_source = [], None

        if tb is None or (limit is not None and limit <= 0):
            return frames, final_source

        def get_info(frame, lineno):
            filename = frame.f_code.co_filename
            function = frame.f_code.co_name
            if lineno is None:  # Upstream bug, see python/cpython#89726.
                source = ""
                lineno = 0
            else:
                source = linecache.getline(filename, lineno).strip()
            return filename, lineno, function, source

        infos = []

        if self._should_include_frame(tb.tb_frame):
            infos.append((get_info(tb.tb_frame, tb.tb_lineno), tb.tb_frame))

        get_parent_only = from_decorator and not self._backtrace

        if (self._backtrace and is_first) or get_parent_only:
            frame = tb.tb_frame.f_back
            while frame:
                if self._should_include_frame(frame):
                    infos.insert(0, (get_info(frame, frame.f_lineno), frame))
                    if get_parent_only:
                        break
                frame = frame.f_back

            if infos and not get_parent_only:
                (filename, lineno, function, source), frame = infos[-1]
                function += self._catch_point_identifier
                infos[-1] = ((filename, lineno, function, source), frame)

        tb = tb.tb_next

        while tb:
            if self._should_include_frame(tb.tb_frame):
                infos.append((get_info(tb.tb_frame, tb.tb_lineno), tb.tb_frame))
            tb = tb.tb_next

        if limit is not None:
            infos = infos[-limit:]

        for (filename, lineno, function, source), frame in infos:
            final_source = source
            if source:
                colorize = self._colorize and self._is_file_mine(filename)
                lines = []
                if colorize:
                    lines.append(self._syntax_highlighter.highlight(source))
                else:
                    lines.append(source)
                if self._diagnose:
                    relevant_values = self._get_relevant_values(source, frame)
                    values = self._format_relevant_values(list(relevant_values), colorize)
                    lines += list(values)
                source = "\n    ".join(lines)
            frames.append((filename, lineno, function, source))

        return frames, final_source

    def _get_relevant_values(self, source, frame):
        value = None
        pending = None
        is_attribute = False
        is_valid_value = False
        is_assignment = True

        for token in self._syntax_highlighter.tokenize(source):
            type_, string, (_, col), *_ = token

            if pending is not None:
                # Keyword arguments are ignored
                if type_ != tokenize.OP or string != "=" or is_assignment:
                    yield pending
                pending = None

            if type_ == tokenize.NAME and not keyword.iskeyword(string):
                if not is_attribute:
                    for variables in (frame.f_locals, frame.f_globals):
                        try:
                            value = variables[string]
                        except KeyError:
                            continue
                        else:
                            is_valid_value = True
                            pending = (col, self._format_value(value))
                            break
                elif is_valid_value:
                    try:
                        value = inspect.getattr_static(value, string)
                    except AttributeError:
                        is_valid_value = False
                    else:
                        yield (col, self._format_value(value))
            elif type_ == tokenize.OP and string == ".":
                is_attribute = True
                is_assignment = False
            elif type_ == tokenize.OP and string == ";":
                is_assignment = True
                is_attribute = False
                is_valid_value = False
            else:
                is_attribute = False
                is_valid_value = False
                is_assignment = False

        if pending is not None:
            yield pending

    def _format_relevant_values(self, relevant_values, colorize):
        for i in reversed(range(len(relevant_values))):
            col, value = relevant_values[i]
            pipe_cols = [pcol for pcol, _ in relevant_values[:i]]
            pre_line = ""
            index = 0

            for pc in pipe_cols:
                pre_line += (" " * (pc - index)) + self._pipe_char
                index = pc + 1

            pre_line += " " * (col - index)
            value_lines = value.split("\n")

            for n, value_line in enumerate(value_lines):
                if n == 0:
                    arrows = pre_line + self._cap_char + " "
                else:
                    arrows = pre_line + " " * (len(self._cap_char) + 1)

                if colorize:
                    arrows = self._theme["arrows"].format(arrows)
                    value_line = self._theme["value"].format(value_line)

                yield arrows + value_line

    def _format_value(self, v):
        try:
            v = repr(v)
        except Exception:
            v = "<unprintable %s object>" % type(v).__name__

        max_length = self._max_length
        if max_length is not None and len(v) > max_length:
            v = v[: max_length - 3] + "..."
        return v

    def _truncate_text(self, text):
        max_length = self._max_length
        if max_length is not None and len(text) > max_length:
            return text[: max_length - 3] + "..."
        return text

    @staticmethod
    def _safe_exception_message(exc):
        try:
            message = str(exc)
        except Exception:
            message = "<unprintable %s object>" % type(exc).__name__
        return message.replace("\n", " ")

    def _format_exception_only(self, exc_type, exc_value):
        # ``traceback.format_exception_only`` builds a full ``TracebackException``
        # tree, eagerly walking every ``__cause__``/``__context__`` and group child.
        # Loguru already walks the hierarchy itself and only needs the current
        # node's final lines, so an untouched stdlib helper is replaced by a
        # root-only formatter. When the function is monkeypatched (for example by
        # Loguru's test-suite seam), the patched callable is invoked as-is.
        if traceback.format_exception_only is _STDLIB_FORMAT_EXCEPTION_ONLY:
            try:
                root = traceback.TracebackException(
                    exc_type, exc_value, None, compact=True, _seen=set()
                )
                # Passing ``_seen`` marks the construction as a recursive call,
                # which skips the queue that populates chain/group attributes.
                # The root-only ``format_exception_only`` only needs the group
                # container to be absent; chains are rendered by Loguru itself.
                root.exceptions = None
                return list(root.format_exception_only())
            except TypeError:
                # Older Python versions do not accept the ``compact``/``_seen``
                # keyword arguments; fall back to the public helper.
                pass
            except Exception:
                pass

        return traceback.format_exception_only(exc_type, exc_value)

    @staticmethod
    def _chain_successor(exc_value, seen):
        cause = getattr(exc_value, "__cause__", None)
        if cause is not None and id(cause) not in seen:
            return cause, "cause"

        context = getattr(exc_value, "__context__", None)
        if (
            context is not None
            and id(context) not in seen
            and not getattr(exc_value, "__suppress_context__", False)
        ):
            return context, "context"

        return None

    def _collect_chain_spine(self, value):
        # Iterative outer-to-inner walk of the cause/context spine, mirroring the
        # selection rules used by the recursive ``_format_exception`` renderer.
        spine = []
        seen = set()
        current = value
        relation = None

        while current is not None and id(current) not in seen:
            seen.add(id(current))
            spine.append((current, getattr(current, "__traceback__", None), relation))
            successor = self._chain_successor(current, seen)
            if successor is None:
                break
            current, relation = successor

        return spine

    def _relation_separator(self, relation, group_nesting=0):
        if relation == "cause":
            text = "The above exception was the direct cause of the following exception:"
            theme_key = "cause"
        else:
            text = "During handling of the above exception, another exception occurred:"
            theme_key = "context"

        if self._colorize:
            text = self._theme[theme_key].format(text)

        if self._diagnose:
            spacing = "\n\n" + text + "\n\n\n"
        else:
            spacing = "\n" + text + "\n\n"

        return self._indent(spacing, group_nesting)

    def _compact_identity_line(self, index, exc):
        type_name = type(exc).__name__
        message = self._truncate_text(self._safe_exception_message(exc))

        if self._colorize:
            type_part = self._theme["exception_type"].format(type_name)
            message_part = self._theme["exception_value"].format(message)
            line = "  [%d] %s: %s\n" % (index, type_part, message_part)
        else:
            line = "  [%d] %s: %s\n" % (index, type_name, message)

        return line

    def _format_compact_spine(self, spine, *, start_index=1, budget=None):
        # Bounded one-line attribution for a chain segment that cannot be fully
        # rendered. Every identity stays a single capped line so business numbers
        # and layer labels embedded in messages remain greppable.
        if budget is None:
            budget = self._max_exceptions
        total = len(spine)
        shown = min(total, MAX_COMPACT_IDENTITIES)

        yield ("  -- Loguru exception association boundary " "(chain limit=%s) --\n" % budget)
        yield (
            "  %d linked exception%s in this segment; compact identities follow "
            "(one line each, message capped at max_length=%s).\n"
            % (total, "s" if total > 1 else "", self._max_length)
        )

        for offset in range(shown):
            exc, _tb, _relation = spine[offset]
            yield self._compact_identity_line(start_index + offset, exc)

        if total > shown:
            remaining = total - shown
            plural = "s" if remaining > 1 else ""
            yield (
                "  ... and %d more linked exception%s not listed; raise "
                "``max_exceptions`` (or pass ``None``) to render the full chain.\n"
                % (remaining, plural)
            )

        yield "  -- end of Loguru exception association boundary --\n"

    def _format_long_chain_report(self, spine, *, from_decorator=False):
        # Windowed rendering for an oversized linear chain: keep full tracebacks
        # for the deepest (root cause) and outermost (business boundary) nodes,
        # and summarize the middle associations as compact identities. The walk
        # and the output size are both bounded by the configured budget.
        total = len(spine)
        budget = self._max_exceptions

        root_window = budget // 2
        outer_window = budget - root_window
        root_window = max(root_window, 1)
        outer_window = max(outer_window, 1)

        root_start = max(0, total - root_window)
        outer_end = min(total, outer_window)

        root_indices = list(range(root_start, total))
        outer_indices = list(range(0, outer_end))
        middle_indices = list(range(outer_end, root_start))

        # Root-most full window, rendered root-first (deepest node first).
        for index in reversed(root_indices):
            exc, tb, _relation = spine[index]
            yield from self._format_node(
                exc, tb, is_first=False, from_decorator=from_decorator, group_nesting=0
            )
            if index > root_start:
                yield from self._relation_separator(spine[index][2])

        # Compact summary of the middle associations, root-first order.
        if middle_indices:
            middle_spine = [spine[index] for index in reversed(middle_indices)]
            middle_count = len(middle_indices)
            shown = min(middle_count, MAX_COMPACT_IDENTITIES)

            yield ("\n  -- Loguru exception-chain boundary " "(max_exceptions=%d) --\n" % budget)
            yield (
                "  The chain contains %d linked exceptions. Full tracebacks are "
                "retained for the %d deepest and %d outermost nodes; the %d middle "
                "association%s are summarized below as one-line identities "
                "(message capped at max_length=%s).\n"
                % (
                    total,
                    len(root_indices),
                    len(outer_indices),
                    middle_count,
                    "s" if middle_count > 1 else "",
                    self._max_length,
                )
            )

            for offset, entry in enumerate(middle_spine[:shown]):
                exc, _tb, _relation = entry
                original_index = middle_indices[len(middle_indices) - 1 - offset]
                yield self._compact_identity_line(original_index + 1, exc)

            if middle_count > shown:
                remaining = middle_count - shown
                plural = "s" if remaining > 1 else ""
                yield (
                    "  ... and %d more middle association%s not listed; increase "
                    "``max_exceptions`` or set it to ``None`` to render the complete "
                    "chain.\n" % (remaining, plural)
                )

            yield "  -- end of Loguru exception-chain boundary --\n"

            if outer_end < total and spine[outer_end][2] is not None:
                yield from self._relation_separator(spine[outer_end][2])

        # Outermost full window, ending with the logged exception (index 0).
        for index in reversed(outer_indices):
            exc, tb, _relation = spine[index]
            yield from self._format_node(
                exc,
                tb,
                is_first=(index == 0),
                from_decorator=from_decorator,
                group_nesting=0,
            )
            if index > 0:
                yield from self._relation_separator(spine[index][2])

    def _format_locations(self, frames_lines, *, has_introduction):
        prepend_with_new_line = has_introduction
        regex = r'^  File "(?P<file>.*?)", line (?P<line>[^,]+)(?:, in (?P<function>.*))?\n'

        for frame in frames_lines:
            match = re.match(regex, frame)

            if match:
                file, line, function = match.group("file", "line", "function")

                is_mine = self._is_file_mine(file)

                if function is not None:
                    pattern = '  File "{}", line {}, in {}\n'
                else:
                    pattern = '  File "{}", line {}\n'

                if self._backtrace and function and function.endswith(self._catch_point_identifier):
                    function = function[: -len(self._catch_point_identifier)]
                    pattern = ">" + pattern[1:]

                if self._colorize and is_mine:
                    dirname, basename = os.path.split(file)
                    if dirname:
                        dirname += os.sep
                    dirname = self._theme["dirname"].format(dirname)
                    basename = self._theme["basename"].format(basename)
                    file = dirname + basename
                    line = self._theme["line"].format(line)
                    function = self._theme["function"].format(function)

                if self._diagnose and (is_mine or prepend_with_new_line):
                    pattern = "\n" + pattern

                location = pattern.format(file, line, function)
                frame = location + frame[match.end() :]
                prepend_with_new_line = is_mine

            yield frame

    def _format_node(self, value, tb, *, is_first=False, from_decorator=False, group_nesting=0):
        # Render a single exception node: its extracted frames, source context
        # and final "Type: message" lines. Chain and group traversal is handled
        # by the caller so that oversized hierarchies can be bounded.
        exc_type, exc_value, exc_traceback = type(value), value, tb

        try:
            traceback_limit = sys.tracebacklimit
        except AttributeError:
            traceback_limit = None

        frames, final_source = self._extract_frames(
            exc_traceback, is_first, limit=traceback_limit, from_decorator=from_decorator
        )
        exception_only = self._format_exception_only(exc_type, exc_value)

        # Determining the correct index for the "Exception: message" part in the formatted exception
        # is challenging. This is because it might be preceded by multiple lines specific to
        # "SyntaxError" or followed by various notes. However, we can make an educated guess based
        # on the indentation; the preliminary context for "SyntaxError" is always indented, while
        # the Exception itself is not. This allows us to identify the correct index for the
        # exception message.
        no_indented_indexes = (i for i, p in enumerate(exception_only) if not p.startswith(" "))
        error_message_index = next(no_indented_indexes, None)

        if error_message_index is not None:
            # Remove final new line temporarily.
            error_message = exception_only[error_message_index][:-1]

            if self._colorize:
                if ":" in error_message:
                    exception_type, exception_value = error_message.split(":", 1)
                    exception_type = self._theme["exception_type"].format(exception_type)
                    exception_value = self._theme["exception_value"].format(exception_value)
                    error_message = exception_type + ":" + exception_value
                else:
                    error_message = self._theme["exception_type"].format(error_message)

            if self._diagnose and frames:
                if issubclass(exc_type, AssertionError) and not str(exc_value) and final_source:
                    if self._colorize:
                        final_source = self._syntax_highlighter.highlight(final_source)
                    error_message += ": " + final_source

                error_message = "\n" + error_message

            exception_only[error_message_index] = error_message + "\n"

        if is_first:
            yield self._prefix

        has_introduction = bool(frames)

        if has_introduction:
            is_grouped = is_exception_group(value)
            if is_grouped:
                introduction = "Exception Group Traceback (most recent call last):"
            else:
                introduction = "Traceback (most recent call last):"
            if self._colorize:
                introduction = self._theme["introduction"].format(introduction)
            if group_nesting == 1:  # Implies we're processing the root ExceptionGroup.
                yield from self._indent(introduction + "\n", group_nesting, prefix="+ ")
            else:
                yield from self._indent(introduction + "\n", group_nesting)

        frames_lines = self._format_list(frames) + exception_only
        if self._colorize or self._backtrace or self._diagnose:
            frames_lines = self._format_locations(frames_lines, has_introduction=has_introduction)

        yield from self._indent("".join(frames_lines), group_nesting)

    def _format_exception(
        self,
        value,
        tb,
        *,
        seen=None,
        is_first=False,
        from_decorator=False,
        group_nesting=0,
        chain_depth=0,
    ):
        # Implemented from built-in traceback module:
        # https://github.com/python/cpython/blob/a5b76167/Lib/traceback.py#L468
        if seen is None:
            seen = set()

        seen.add(id(value))

        if value:
            successor = self._chain_successor(value, seen)

            if successor is not None:
                child, relation = successor
                chain_limit = (
                    self._max_exceptions
                    if self._max_exceptions is not None
                    else MAX_RECURSIVE_CHAIN_DEPTH
                )

                if chain_depth >= chain_limit:
                    # The remaining chain is too long to descend recursively: format
                    # it as a bounded, iterative compact attribution summary.
                    spine = self._collect_chain_spine(child)
                    yield from self._format_compact_spine(spine, budget=chain_limit)
                else:
                    yield from self._format_exception(
                        child,
                        child.__traceback__,
                        seen=seen,
                        group_nesting=group_nesting,
                        chain_depth=chain_depth + 1,
                    )

                yield from self._relation_separator(relation, group_nesting)

        is_grouped = is_exception_group(value)

        if is_grouped and group_nesting == 0:
            yield from self._format_exception(
                value,
                tb,
                seen=seen,
                group_nesting=1,
                is_first=is_first,
                from_decorator=from_decorator,
                chain_depth=chain_depth,
            )
            return

        yield from self._format_node(
            value,
            tb,
            is_first=is_first,
            from_decorator=from_decorator,
            group_nesting=group_nesting,
        )

        if is_grouped:
            # The closing ruler must be omitted only if the last formatted exception is itself a
            # group, since the nested call already took care of closing it.
            closed_by_nested_group = False
            for n, exc in enumerate(value.exceptions, start=1):
                closed_by_nested_group = False
                ruler = "+" + (" %s " % ("..." if n > 15 else n)).center(35, "-")
                yield from self._indent(ruler, group_nesting, prefix="+-" if n == 1 else "  ")
                if n > 15:
                    remaining = len(value.exceptions) - 15
                    plural = "s" if remaining > 1 else ""
                    message = "and %d more exception%s\n" % (remaining, plural)
                    yield from self._indent(message, group_nesting + 1)
                    break
                elif group_nesting == 10 and is_exception_group(exc):
                    message = "... (max_group_depth is 10)\n"
                    yield from self._indent(message, group_nesting + 1)
                else:
                    yield from self._format_exception(
                        exc,
                        exc.__traceback__,
                        seen=seen,
                        group_nesting=group_nesting + 1,
                    )
                    closed_by_nested_group = is_exception_group(exc)
            if not closed_by_nested_group:
                yield from self._indent("-" * 35, group_nesting + 1, prefix="+-")

    def _format_list(self, frames):

        def source_message(filename, lineno, name, line):
            message = '  File "%s", line %d, in %s\n' % (filename, lineno, name)
            if line:
                message += "    %s\n" % line.strip()
            return message

        def skip_message(count):
            plural = "s" if count > 1 else ""
            return "  [Previous line repeated %d more time%s]\n" % (count, plural)

        result = []
        count = 0
        last_source = None

        for *source, line in frames:
            if source != last_source and count > 3:
                result.append(skip_message(count - 3))

            if source == last_source:
                count += 1
                if count > 3:
                    continue
            else:
                count = 1

            result.append(source_message(*source, line))
            last_source = source

        # Add a final skip message if the iteration of frames ended mid-repetition.
        if count > 3:
            result.append(skip_message(count - 3))

        return result

    def format_exception(self, type_, value, tb, *, from_decorator=False):
        if self._max_exceptions is not None:
            spine = self._collect_chain_spine(value)
            if len(spine) > self._max_exceptions:
                yield from self._format_long_chain_report(spine, from_decorator=from_decorator)
                return

        yield from self._format_exception(value, tb, is_first=True, from_decorator=from_decorator)
