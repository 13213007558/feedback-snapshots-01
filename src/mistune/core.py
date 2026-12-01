import re
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    ClassVar,
    Dict,
    Generic,
    Iterable,
    List,
    Match,
    MutableMapping,
    Optional,
    Pattern,
    Self,
    Set,
    Tuple,
    Type,
    TypeVar,
    Union,
    cast,
)

from ._inline.delimiters import DelimiterScanner
from .source_map import INLINE_BASE_KEY, POSITION_KEY, SOURCE_MAP_KEY, LineMap

if TYPE_CHECKING:
    from ._inline.links import Bracket
    from .source_map import SourceMap

DEFAULT_MAX_NESTED_LEVEL = 20


class BlockState:
    """The state to save block parser's cursor and tokens."""

    src: str
    tokens: List[Dict[str, Any]]
    cursor: int
    cursor_max: int
    list_tight: bool
    parent: Any
    env: MutableMapping[str, Any]
    lazy_line_starts: Set[int]
    source_map: Optional["SourceMap"]
    line_map: Optional[LineMap]

    def __init__(self, parent: Optional[Any] = None) -> None:
        self.src = ""
        self.tokens = []

        # current cursor position
        self.cursor = 0
        self.cursor_max = 0

        # for list and block quote chain
        self.list_tight = True
        self.parent = parent
        self.lazy_line_starts = set()

        # optional source position tracking
        self.source_map = parent.source_map if parent else None
        self.line_map = None

        # for saving def references
        if parent:
            self.env = parent.env
        else:
            self.env = {"ref_links": {}}

    def child_state(
        self,
        src: str,
        lazy_line_starts: Optional[Set[int]] = None,
        line_map: Optional[LineMap] = None,
    ) -> "BlockState":
        child = self.__class__(self)
        child.process(src)
        child.line_map = line_map
        if lazy_line_starts:
            child.lazy_line_starts = lazy_line_starts
        return child

    def to_root(self, pos: int) -> int:
        """Translate a local offset to an offset in the root document."""
        state: Optional[BlockState] = self
        while state is not None and state.line_map is not None:
            pos = state.line_map.to_root(pos)
            state = state.parent
        return pos

    def stamp(
        self,
        token: Dict[str, Any],
        start: int,
        end: int,
        direct: bool = True,
        inline_base: Optional[int] = None,
    ) -> None:
        """Record the root-document range that produced ``token``."""
        if self.source_map is None:
            return
        token[POSITION_KEY] = (self.to_root(start), self.to_root(end), direct)
        if inline_base is not None:
            token[INLINE_BASE_KEY] = self.to_root(inline_base)

    def process(self, src: str) -> None:
        self.src = src
        self.cursor_max = len(src)

    def find_line_end(self) -> int:
        return self.find_line_end_at(self.cursor)

    def find_line_end_at(self, pos: int) -> int:
        end = self.src.find("\n", pos)
        if end < 0:
            return len(self.src)
        return end + 1

    def get_text(self, end_pos: int) -> str:
        return self.src[self.cursor : end_pos]

    def get_line(self, start_pos: int) -> str:
        return self.src[start_pos : self.find_line_end_at(start_pos)]

    def last_token(self) -> Any:
        if self.tokens:
            return self.tokens[-1]

    def prepend_token(self, token: Dict[str, Any]) -> None:
        """Insert token before the last token."""
        self.tokens.insert(len(self.tokens) - 1, token)

    def append_token(self, token: Dict[str, Any]) -> None:
        """Add token to the end of token list."""
        self.tokens.append(token)

    def add_paragraph(self, text: str) -> None:
        last_token = self.last_token()
        if last_token and last_token["type"] == "paragraph":
            start = self.cursor
            last_token["text"] += text
            self.stamp(last_token, start, start + len(text))
        else:
            token: Dict[str, Any] = {"type": "paragraph", "text": text}
            start = self.cursor
            self.stamp(token, start, start + len(text), inline_base=start)
            self.tokens.append(token)

    def append_paragraph(self) -> Optional[int]:
        last_token = self.last_token()
        if last_token and last_token["type"] == "paragraph":
            pos = self.find_line_end()
            last_token["text"] += self.get_text(pos)
            return pos
        return None

    def depth(self) -> int:
        d = 0
        parent = self.parent
        while parent:
            d += 1
            parent = parent.parent
        return d


class InlineState:
    """The state to save inline parser's tokens."""

    def __init__(self, env: MutableMapping[str, Any]):
        self.env = env
        self.src = ""
        self.tokens: List[Dict[str, Any]] = []
        self.in_image = False
        self.depth = 0
        self.in_link = False
        self.brackets: List["Bracket"] = []
        self.last_link: Optional["Bracket"] = None
        self._delimiters: Optional[DelimiterScanner] = None
        # optional source position tracking; ``base`` is the root offset of
        # src[0] and ``_pending_span`` is the local (src-relative) match range
        # of the rule currently emitting a token.
        self.base: Optional[int] = 0 if SOURCE_MAP_KEY in env else None
        self._pending_span: Optional[Tuple[int, int]] = None

    def stamp_token(self, token: Dict[str, Any], start: int, end: int, direct: bool = True) -> None:
        if self.base is None:
            return
        token[POSITION_KEY] = (self.base + start, self.base + end, direct)

    def set_pending_span(self, start: int, end: int) -> None:
        self._pending_span = (start, end)

    def prepend_token(self, token: Dict[str, Any]) -> None:
        """Insert token before the last token."""
        self.tokens.insert(len(self.tokens) - 1, token)

    def append_token(self, token: Dict[str, Any]) -> None:
        """Add token to the end of token list."""
        if POSITION_KEY not in token and self.base is not None and self._pending_span is not None:
            start, end = self._pending_span
            self.stamp_token(token, start, end)
        self.tokens.append(token)
        self._pending_span = None
        if self.brackets and "children" in token:
            bracket = self.brackets[-1]
            if "_autolink" not in token or bracket.image:
                bracket.child_depth = max(bracket.child_depth, token_depth([token]))

    def copy(self, src_start: Optional[int] = None) -> "InlineState":
        """Create a copy of current state.

        When a plugin parses a sub-string of ``src`` (e.g. the text inside
        ``~~...~~``), ``src_start`` is the offset of that sub-string within
        ``src`` so the child's ranges still resolve to the root document.
        """
        state = self.__class__(self.env)
        state.in_image = self.in_image
        state.depth = self.depth + 1
        state.in_link = self.in_link
        if self.base is not None:
            state.base = self.base + (src_start or 0)
        return state

    @property
    def delimiters(self) -> DelimiterScanner:
        if self._delimiters is None or self._delimiters.src is not self.src:
            self._delimiters = DelimiterScanner(self.src)
        return self._delimiters


def token_depth(tokens: List[Dict[str, Any]]) -> int:
    """Count all inline containers, including mixed plugin and core syntax."""
    maximum = 0
    stack = [(token, 0) for token in tokens]
    while stack:
        token, depth = stack.pop()
        if "children" in token:
            depth += 1
            maximum = max(maximum, depth)
            stack.extend((child, depth) for child in token["children"])
    return maximum


ST = TypeVar("ST", InlineState, BlockState)


class Parser(Generic[ST]):
    sc_flag: "re._FlagsType" = re.M
    state_cls: Type[ST]

    SPECIFICATION: ClassVar[Dict[str, str]] = {}
    DEFAULT_RULES: ClassVar[Iterable[str]] = []

    def __init__(self) -> None:
        self.specification = self.SPECIFICATION.copy()
        self.rules = list(self.DEFAULT_RULES)
        self._methods: Dict[
            str,
            Callable[[Match[str], ST], Optional[int]],
        ] = {}

        self.__sc: Dict[str, Pattern[str]] = {}

    def compile_sc(self, rules: Optional[List[str]] = None) -> Pattern[str]:
        if rules is None:
            key = "$"
            rules = self.rules
        else:
            key = "|".join(rules)

        sc = self.__sc.get(key)
        if sc:
            return sc

        regex = "|".join(r"(?P<%s>%s)" % (k, self.specification[k]) for k in rules)
        sc = re.compile(regex, self.sc_flag)
        self.__sc[key] = sc
        return sc

    def register(
        self,
        name: str,
        pattern: Union[str, None],
        func: Callable[[Self, Match[str], ST], Optional[int]],
        before: Optional[str] = None,
    ) -> None:
        """Register a new rule to parse the token. This method is usually used to
        create a new plugin.

        :param name: name of the new grammar
        :param pattern: regex pattern in string
        :param func: the parsing function
        :param before: insert this rule before a built-in rule
        """
        self._methods[name] = lambda m, state: func(self, m, state)
        self.__sc.clear()
        if pattern:
            self.specification[name] = pattern
        if name not in self.rules:
            self.insert_rule(self.rules, name, before=before)

    def register_rule(self, name: str, pattern: str, func: Any) -> None:
        raise DeprecationWarning("This plugin is not compatible with mistune v3.")

    @staticmethod
    def insert_rule(rules: List[str], name: str, before: Optional[str] = None) -> None:
        if before:
            try:
                index = rules.index(before)
                rules.insert(index, name)
            except ValueError:
                rules.append(name)
        else:
            rules.append(name)

    def parse_method(self, m: Match[str], state: ST) -> Optional[int]:
        lastgroup = m.lastgroup
        assert lastgroup
        func = self._methods[lastgroup]
        return func(m, state)


class BaseRenderer(object):
    NAME: ClassVar[str] = "base"

    def __init__(self) -> None:
        self.__methods: Dict[str, Callable[..., str]] = {}

    def register(self, name: str, method: Callable[..., str]) -> None:
        """Register a render method for the named token. For example::

        def render_wiki(renderer, key, title):
            return f'<a href="/wiki/{key}">{title}</a>'

        renderer.register('wiki', render_wiki)
        """
        # bind self into renderer method
        self.__methods[name] = lambda *arg, **kwargs: method(self, *arg, **kwargs)

    def _get_method(self, name: str) -> Callable[..., str]:
        try:
            return cast("Callable[..., str]", object.__getattribute__(self, name))
        except AttributeError:
            method = self.__methods.get(name)
            if not method:
                raise AttributeError('No renderer "{!r}"'.format(name))
            return method

    def render_token(self, token: Dict[str, Any], state: BlockState) -> str:
        func = self._get_method(token["type"])
        return func(token, state)

    def iter_tokens(self, tokens: Iterable[Dict[str, Any]], state: BlockState) -> Iterable[str]:
        for tok in tokens:
            yield self.render_token(tok, state)

    def render_tokens(self, tokens: Iterable[Dict[str, Any]], state: BlockState) -> str:
        return "".join(self.iter_tokens(tokens, state))

    def __call__(self, tokens: Iterable[Dict[str, Any]], state: BlockState) -> str:
        return self.render_tokens(tokens, state)
