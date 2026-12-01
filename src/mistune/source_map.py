"""Optional source-position tracking for parsed tokens.

The feature is opt-in: when a :class:`~mistune.Markdown` instance is created
with ``source_map=True`` every token receives a private ``_position`` triple
``(start, end, direct)`` whose offsets address the *normalized* source (CRLF
and bare CR converted to LF, one trailing newline appended).

``direct`` distinguishes two kinds of provenance:

* ``True`` -- the token was produced by a grammar rule that matched a concrete
  span of the source, so ``start:end`` is its own range.
* ``False`` -- a structural token synthesized by a plugin (a table cell, a
  footnotes wrapper, ...) that has no text of its own. It inherits the range
  of the nearest enclosing container.

Nested blocks (block quotes, lists) parse a *derived* text, so their child
states carry a :class:`LineMap` that translates local offsets back to the
root document. Tab expansion and marker stripping can shift columns inside a
derived line; the mapping is therefore exact on line starts and stays
line-accurate for every nested token.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

POSITION_KEY = "_position"
INLINE_BASE_KEY = "_inline_base"
SOURCE_MAP_KEY = "__source_map__"


@dataclass(frozen=True, slots=True)
class TokenSource:
    """Resolved location of a token in the original document."""

    start: int
    end: int
    direct: bool
    line: int
    column: int

    def as_range(self) -> Tuple[int, int]:
        return self.start, self.end


@dataclass(slots=True)
class LineMap:
    """Map offsets of a derived block text back to root offsets.

    ``child_starts[i]`` is the offset at which derived line *i* starts while
    ``root_starts[i]`` is the offset where the corresponding source line (or
    its content column) starts in the root document.
    """

    child_starts: List[int]
    root_starts: List[int]

    def to_root(self, pos: int) -> int:
        if not self.child_starts or not self.root_starts:
            return pos
        index = bisect_right(self.child_starts, pos) - 1
        if index < 0:
            return self.root_starts[0] + pos
        if index >= len(self.root_starts):
            index = len(self.root_starts) - 1
        column = pos - self.child_starts[index]
        return self.root_starts[index] + column


def _line_starts(text: str) -> List[int]:
    starts = [0]
    for index, char in enumerate(text):
        if char == "\n":
            starts.append(index + 1)
    return starts


class SourceMap:
    """Query the source range recorded on a token tree.

    A fresh instance is attached to every parse, so two documents parsed one
    after another never share position state. Offsets stored on tokens address
    the normalized source; :meth:`text` and :meth:`original_range` translate
    them back to the string that was handed to the parser.
    """

    def __init__(self, raw_text: str, normalized: str) -> None:
        self.raw_text = raw_text
        self.normalized = normalized
        self._norm_lines = _line_starts(normalized)
        self._raw_lines = _line_starts(raw_text)

    def get(self, token: Dict[str, Any]) -> Optional[TokenSource]:
        position = token.get(POSITION_KEY)
        if position is None:
            return None
        start, end, direct = position
        line_index = bisect_right(self._norm_lines, start) - 1
        column = start - self._norm_lines[max(line_index, 0)]
        return TokenSource(start, end, direct, line_index + 1, column)

    def get_range(self, token: Dict[str, Any]) -> Optional[Tuple[int, int]]:
        position = token.get(POSITION_KEY)
        if position is None:
            return None
        return position[0], position[1]

    def is_direct(self, token: Dict[str, Any]) -> Optional[bool]:
        position = token.get(POSITION_KEY)
        return None if position is None else position[2]

    def text(self, token: Dict[str, Any]) -> Optional[str]:
        position = token.get(POSITION_KEY)
        if position is None:
            return None
        return self.normalized[position[0] : position[1]]

    def original_range(self, token: Dict[str, Any]) -> Optional[Tuple[int, int]]:
        """Return the range inside the original (un-normalized) string."""
        position = token.get(POSITION_KEY)
        if position is None:
            return None
        return self._to_original(position[0]), self._to_original(position[1])

    def original_text(self, token: Dict[str, Any]) -> Optional[str]:
        range_ = self.original_range(token)
        if range_ is None:
            return None
        return self.raw_text[range_[0] : range_[1]]

    def line_of(self, offset: int) -> int:
        return bisect_right(self._norm_lines, offset)

    def _to_original(self, pos: int) -> int:
        line_index = bisect_right(self._norm_lines, pos) - 1
        if line_index < 0:
            return pos
        if line_index >= len(self._raw_lines):
            return len(self.raw_text)
        column = pos - self._norm_lines[line_index]
        raw_line_start = self._raw_lines[line_index]
        raw_line_end = self.raw_text.find("\n", raw_line_start)
        if raw_line_end == -1:
            raw_line_end = len(self.raw_text)
        return min(raw_line_start + column, raw_line_end)

    def fill_inherited(self, tokens: List[Dict[str, Any]]) -> None:
        """Give every token without a direct range its container's range.

        Structural plugin tokens (table cells, footnotes wrappers, directive
        containers, ...) are not produced by a grammar match, so they are marked
        ``direct=False``. Containers first adopt the envelope of their located
        descendants; any token still without a range then inherits the nearest
        enclosing token that does have one.
        """
        self._adopt_descendant_ranges(tokens)
        self._fill(tokens, None)

    def _adopt_descendant_ranges(self, tokens: List[Dict[str, Any]]) -> Optional[Tuple[int, int, bool]]:
        starts: List[int] = []
        ends: List[int] = []
        for token in tokens:
            position = token.get(POSITION_KEY)
            children = token.get("children")
            if children:
                child_range = self._adopt_descendant_ranges(children)
                if position is None and child_range is not None:
                    token[POSITION_KEY] = (child_range[0], child_range[1], False)
                    position = token[POSITION_KEY]
            if position is not None:
                starts.append(position[0])
                ends.append(position[1])
        if not starts:
            return None
        return min(starts), max(ends), True

    def _fill(self, tokens: List[Dict[str, Any]], parent: Optional[Tuple[int, int, bool]]) -> None:
        for token in tokens:
            position = token.get(POSITION_KEY)
            if position is None and parent is not None:
                token[POSITION_KEY] = (parent[0], parent[1], False)
                position = token[POSITION_KEY]
            children = token.get("children")
            if children:
                self._fill(children, position)
